//! One read-only check per rejected inference credential, including after leader handover.
use std::sync::Arc;
use std::time::Duration;

use futures_util::{StreamExt, stream};
use scheduler_core::{SchedulerEngine, health_shadow::ClaudeAuthCheck};
use serde_json::Value;
use vm2_jobs::{JobOutcome, JobRunner, JobSpec, job};
use vm2_oauth::worker::{WorkerCall, WorkerOp};
use vm2_slot::{jscompat_local::json::JsValue, json_bridge::to_serde};

use super::{refresh_record, slots::SlotPlane};

const CHECK_INTERVAL: Duration = Duration::from_millis(250);
const BATCH_BUDGET_MS: u64 = 2_200;
const INCIDENT_BUDGET_MS: u64 = 4_800;

fn remaining_ms(since: u64, now: u64) -> u64 {
    let Some(elapsed) = now.checked_sub(since) else {
        return 0;
    };
    INCIDENT_BUDGET_MS
        .saturating_sub(elapsed)
        .min(BATCH_BUDGET_MS)
}

fn classify(vm: &Value, response: &Value) -> ClaudeAuthCheck {
    let body = &response["body"];
    match response["status"].as_u64() {
        Some(200) if response["ok"] == true => {
            let identity = vm2_oauth::mode::flatten_oauth_identity(body);
            let account = vm["claude"]["account_uuid"]
                .as_str()
                .filter(|s| !s.is_empty());
            let org = vm["claude"]["org_uuid"].as_str().filter(|s| !s.is_empty());
            if account.is_some()
                && account == identity.account_uuid.as_deref()
                && org.is_none_or(|id| Some(id) == identity.org_uuid.as_deref())
            {
                ClaudeAuthCheck::ProfileAccepted
            } else {
                ClaudeAuthCheck::Inconclusive
            }
        }
        Some(400 | 401 | 403) if gateway_upstream::claude_oauth_revoked(body) => {
            ClaudeAuthCheck::Revoked
        }
        Some(401) => {
            let error = &body["error"];
            let code = error
                .as_str()
                .or_else(|| error["code"].as_str())
                .or_else(|| error["type"].as_str());
            match code {
                Some("authentication_error" | "invalid_token") => ClaudeAuthCheck::ProfileRejected,
                _ => ClaudeAuthCheck::Inconclusive,
            }
        }
        _ => ClaudeAuthCheck::Inconclusive,
    }
}

async fn read_vm(slots: &SlotPlane, id: &str) -> Option<Value> {
    if !vm2_slot::vm_file::is_valid_vm_id(id) {
        return None;
    }
    let store = Arc::clone(&slots.vm_store);
    let id = id.to_owned();
    tokio::task::spawn_blocking(move || {
        let record = store.read(&id).ok()??;
        let vm = JsValue::Object(record);
        if vm2_slot::kind::is_codex_vm(&vm) || vm.get("id")?.as_str()? != id {
            return None;
        }
        Some(to_serde(&vm))
    })
    .await
    .ok()
    .flatten()
}

async fn probe(
    slots: &SlotPlane,
    id: &str,
    since: u64,
    timeout_ms: u64,
) -> Option<ClaudeAuthCheck> {
    let vm = read_vm(slots, id).await?;
    // Await the lock inside the deadline, including while the exit configuration changes.
    let ipv6 = slots
        .proxies
        .ctl
        .lock()
        .await
        .pool
        .config
        .get("ipv6_enabled")
        == Some(&JsValue::Bool(true));
    let mode = vm
        .get("credential_mode")
        .or_else(|| vm.pointer("/claude/mode"))
        .or_else(|| vm.get("claude_mode"));
    if vm2_oauth::mode::normalize_mode_value(mode) != vm2_oauth::mode::CREDENTIAL_OAUTH
        || vm["claude"]["account_uuid"]
            .as_str()
            .is_none_or(str::is_empty)
        || [vm.get("created_at"), vm.pointer("/claude/refreshed_at")]
            .into_iter()
            .flatten()
            .filter_map(|v| {
                v.as_f64().or_else(|| {
                    v.as_str()
                        .and_then(vm2_core::jscompat_local::time::date_parse)
                })
            })
            .any(|ms| ms > since as f64)
    {
        return None;
    }
    if vm["unschedulable"]["detail"]["grant_rejected"] == true {
        return Some(ClaudeAuthCheck::Revoked);
    }
    if vm["status"] != "running"
        || vm["schedulable"] == false
        || !vm2_oauth::monitor::is_credential_refresh_target(&vm, ipv6)
    {
        return None;
    }
    let slot = refresh_record::refresh_slot_ref_with(&slots.project_root, id, &vm, ipv6);
    let call = WorkerCall {
        timeout_ms: Some(timeout_ms),
        ..Default::default()
    };
    let result = slots
        .refresh
        .run_oauth_op(&slot, WorkerOp::Profile, &call, false)
        .await;
    let current = read_vm(slots, id).await?;
    if !vm2_oauth::probe_one::failure_applies(&current, &vm, &Value::Null) {
        return None;
    }
    Some(classify(&current, &result))
}

// The job runner serializes batches and cancels the active batch on demotion. Bound a
// batch as well as each incident so a slow response can't hold up the following tick.
pub(super) fn register(
    runner: &Arc<JobRunner>,
    engine: Arc<SchedulerEngine>,
    slots: Arc<SlotPlane>,
    routing: Arc<dyn Fn() -> Value + Send + Sync>,
) {
    runner.register(
        JobSpec::leader("claude-auth-check", CHECK_INTERVAL).initial_delay(Duration::ZERO),
        job(move |_| {
            let engine = engine.clone();
            let slots = slots.clone();
            let routing = routing.clone();
            async move {
                let pending = engine.pending_claude_checks();
                if pending.is_empty() {
                    return Ok(JobOutcome::Done);
                }
                let config = vm2_oauth::monitor::normalize_credential_refresh_config(
                    routing().get("credential_refresh"),
                );
                let deadline = tokio::time::Instant::now() + Duration::from_millis(BATCH_BUDGET_MS);
                stream::iter(pending)
                    .for_each_concurrent(config.concurrency, |(key, since)| {
                        let engine = &engine;
                        let slots = &slots;
                        async move {
                            let Some(id) = key.strip_prefix("claude_vm:") else {
                                return;
                            };
                            let now = engine.now_ms();
                            let budget = remaining_ms(since, now);
                            let until = deadline
                                .min(tokio::time::Instant::now() + Duration::from_millis(budget));
                            let result = if config.enabled
                                && budget > 0
                                && engine.node_configured(&key)
                                && tokio::time::Instant::now() < until
                            {
                                tokio::time::timeout_at(until, probe(slots, id, since, budget))
                                    .await
                                    .ok()
                                    .flatten()
                            } else {
                                None
                            };
                            let result = result.unwrap_or(ClaudeAuthCheck::Inconclusive);
                            if let Some(result) = engine.finish_claude_check(&key, since, result) {
                                tracing::warn!(
                                    vm_id = id,
                                    check = result.label(),
                                    elapsed_ms = engine.now_ms().saturating_sub(since),
                                    "Claude inference authentication rejected"
                                );
                            }
                        }
                    })
                    .await;
                Ok(JobOutcome::Done)
            }
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn delayed_and_restored_incidents_share_the_original_deadline() {
        assert_eq!(remaining_ms(1_000, 1_250), 2_200);
        assert_eq!(remaining_ms(1_000, 5_700), 100);
        assert_eq!(remaining_ms(1_000, 5_800), 0);
        assert_eq!(remaining_ms(1_000, 999), 0);
    }

    #[test]
    fn only_structured_revocation_is_terminal_and_profile_success_requires_identity() {
        let vm = json!({"claude":{"account_uuid":"one", "org_uuid":"org"}});
        for (response, expected) in [
            (
                json!({"status":401,"body":{"error":{"code":"token_revoked"}}}),
                ClaudeAuthCheck::Revoked,
            ),
            (
                json!({"status":401,"body":{"error":{"type":"authentication_error","message":"invalid_grant"}}}),
                ClaudeAuthCheck::ProfileRejected,
            ),
            (
                json!({"status":503,"body":{"error":"invalid_grant"}}),
                ClaudeAuthCheck::Inconclusive,
            ),
            (
                json!({"status":200,"ok":true,"body":{"account_uuid":"other","org_uuid":"org"}}),
                ClaudeAuthCheck::Inconclusive,
            ),
            (
                json!({"status":200,"ok":true,"body":{"account_uuid":"one","org_uuid":"org"}}),
                ClaudeAuthCheck::ProfileAccepted,
            ),
        ] {
            assert_eq!(classify(&vm, &response), expected);
        }
    }
}
