//! What the slot list and detail show for a Docker Gemini slot.
//!
//! The shared projections ([`super::summary`], [`super::view`]) know Claude and Codex accounts.
//! A Gemini slot has neither, so its own fields are laid over their output. The account is under
//! `open_agy`; `gemini` stays reserved for environments of the host daemon.

use super::js::{at, coalesce, num, number_or0, or_null, path, truthy};
use serde_json::{Map, Value, json};

/// The limits a slot is created with.
pub(crate) const DEFAULT_CONCURRENCY: u32 = 2;
pub(crate) const DEFAULT_SESSIONS: u32 = 2;

pub fn is_gemini_vm_val(vm: &Value) -> bool {
    vm2_slot::kind::is_gemini_vm(&vm2_slot::json_bridge::from_serde(vm))
}

/// The account state of `vm.open_agy`, field by field: nothing else in the record's object (and
/// never a token) reaches an API answer.
pub fn public_open_agy(vm: &Value) -> Value {
    let agy = vm.get("open_agy");
    let mut out = Map::new();
    let state = at(agy, "auth_state").and_then(Value::as_str);
    let state = state.filter(|s| matches!(*s, "authorized" | "reauth_required"));
    out.insert("auth_state".into(), json!(state.unwrap_or("unverified")));
    out.insert("auth_method".into(), json!("oauth"));
    for key in [
        "email",
        "principal_email",
        "project_id",
        "plan",
        "authorized_at",
        "last_checked_at",
        "last_error",
    ] {
        let text = at(agy, key).filter(|v| v.is_string());
        out.insert(key.into(), text.cloned().unwrap_or(Value::Null));
    }
    let models = at(agy, "models").and_then(Value::as_array);
    let models = models.into_iter().flatten().filter(|m| m.is_string());
    out.insert("models".into(), models.cloned().collect());
    for key in ["models_discovered", "runtime_ready", "billing_ready"] {
        out.insert(key.into(), json!(at(agy, key) == Some(&json!(true))));
    }
    out.insert("kernel_backend".into(), json!("open_agy"));
    out.insert("docker_slot".into(), json!(true));
    let generation = at(agy, "credential_generation").filter(|v| v.is_number());
    out.insert(
        "credential_generation".into(),
        generation.cloned().unwrap_or(json!(0)),
    );
    Value::Object(out)
}

/// The first `PATCH /vms/:id` field that only means something to a Claude or Codex kernel.
pub(crate) fn unsupported_patch_field(body: &Map<String, Value>) -> Option<&'static str> {
    [
        "inference_engine",
        "persona_preset",
        "dataplane",
        "crag_kernel_version",
        "session_slots",
        "max_primary_sessions",
        "max_subagents_per_session",
        "quota_override",
        "auth_scheme",
        "authScheme",
    ]
    .into_iter()
    .find(|key| body.get(*key).is_some_and(|v| !v.is_null()))
}

fn authorized(vm: &Value) -> bool {
    path(Some(vm), &["open_agy", "auth_state"]) == Some(&json!("authorized"))
}

/// Lay the Gemini fields over `summarize_vm`'s output.
pub fn overlay_summary(out: &mut Value, vm: &Value) {
    let policy = vm.get("policy");
    let limit = |key: &str, default: u32| {
        coalesce(&[at(policy, key)])
            .filter(|v| v.is_number())
            .cloned()
            .unwrap_or(json!(default))
    };
    let set = |key: &str| at(policy, key) == Some(&json!(true));
    let fields = json!({
        "platform": "google",
        "family": "gemini",
        "dataplane": "open_agy",
        "email": or_null(&[path(Some(vm), &["open_agy", "email"]), vm.get("email")]),
        "has_token": authorized(vm),
        "has_refresh": authorized(vm),
        "oauth_source": "google",
        "oauth_registration": "oauth",
        "credential_mode": "oauth",
        "can_claude_reset": false,
        "account_uuid": null,
        "account_tier": null,
        "max_concurrency": limit("maxConcurrency", DEFAULT_CONCURRENCY),
        "max_concurrency_override": set("concurrencyOverride"),
        "max_sessions": limit("maxSessions", DEFAULT_SESSIONS),
        "max_sessions_override": set("sessionsOverride"),
        "session_slots": null,
        "session_slots_override": false,
        "max_subagents_per_session": null,
        "scheduling_inherited": {
            "max_concurrency": DEFAULT_CONCURRENCY,
            "max_rpm": 0,
            "max_sessions": DEFAULT_SESSIONS,
            "session_slots": null,
        },
        "warmup": null,
        "open_agy": public_open_agy(vm),
    });
    merge(out, fields);
}

/// Lay the Gemini fields over `enrich_vm`'s output. `v` is the summary, `live` the slot's
/// `gemini_env` seat row or live node.
pub fn overlay_view(out: &mut Value, v: &Value, live: Option<&Value>) {
    let active = number_or0(at(live, "active_sessions"));
    let max = number_or0(v.get("max_sessions"));
    let mut fields = json!({
        "main_pool": "google",
        "resolved_inference_engine": "open_agy",
        "resolved_persona_preset": null,
        "resolved_crag_print_persona": null,
        "concurrency_override": v.get("max_concurrency_override") == Some(&json!(true)),
        "account_tier": null,
        "account_tier_source": null,
        "plan_type": or_null(&[path(Some(v), &["open_agy", "plan"])]),
        "max_primary_sessions": null,
        "seats_used": null,
        "seats_max": null,
        "quota_policy": null,
        "quota_inherited": null,
        "circuit": null,
        "session_active": num(active),
        "session_max": num(max),
        "sessions": {
            "active": num(active),
            "max": num(max),
            "items": at(live, "sessions").filter(|s| s.is_array()).cloned().unwrap_or(json!([])),
        },
    });
    for key in [
        "platform",
        "family",
        "dataplane",
        "has_token",
        "has_refresh",
        "max_concurrency",
        "max_sessions",
        "max_sessions_override",
        "session_slots",
        "session_slots_override",
        "max_subagents_per_session",
        "scheduling_inherited",
        "warmup",
        "open_agy",
    ] {
        fields[key] = v.get(key).cloned().unwrap_or(Value::Null);
    }
    merge(out, fields);
    if let Some(inflight) = at(live, "inflight").filter(|v| truthy(Some(v))) {
        out["inflight"] = inflight.clone();
    }
}

/// A slot summary as the pool pages read a Gemini environment.
pub(crate) fn pool_env(vm: &Value) -> Value {
    let field = |key: &str| vm.get(key).cloned().unwrap_or(Value::Null);
    let level = field("schedule_level_manual");
    json!({
        "id": field("id"),
        "name": field("name"),
        "email": field("email"),
        "slot_code": field("slot_code"),
        "slot_seq": field("slot_seq"),
        "plan_tier": path(Some(vm), &["open_agy", "plan"]),
        "max_concurrency": field("max_concurrency"),
        "max_sessions": field("max_sessions"),
        "weight": field("weight"),
        "schedule_level_mode": if level.is_null() { "auto" } else { "manual" },
        "schedule_level": level,
        "docker_slot": true,
    })
}

fn merge(out: &mut Value, fields: Value) {
    if let (Value::Object(out), Value::Object(fields)) = (out, fields) {
        out.extend(fields);
        for key in ["claude", "codex", "codex_kernel", "gemini"] {
            out.shift_remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::summary::summarize_vm;
    use super::super::view::{ListInputs, enrich_vm};
    use super::*;

    fn slot() -> Value {
        json!({
            "id": "vm-7", "name": "agy", "platform": "google", "family": "gemini",
            "dataplane": "open_agy", "status": "running", "schedulable": true,
            "slot_code": "g-01", "slot_seq": 1, "runtime": {"type": "docker"},
            "policy": {"maxConcurrency": 3, "concurrencyOverride": true, "maxSessions": 4},
            "open_agy": {
                "auth_state": "authorized", "email": "a@example.org", "plan": "pro",
                "models": ["gemini-3-pro"], "models_discovered": true, "runtime_ready": true,
                "credential_generation": 2, "refresh_token": "secret-rt",
                "token": {"access_token": "secret-at"}
            }
        })
    }

    #[test]
    fn a_gemini_slot_is_listed_as_google_without_secrets() {
        let summary = summarize_vm(&slot(), 0.0);
        let inputs = ListInputs {
            pool: json!({"gemini_seats": {"vm-7": {"active_sessions": 2, "inflight": 1}}}),
            ..ListInputs::default()
        };
        let view = enrich_vm(&summary, &inputs, "admin", 0.0);
        for doc in [&summary, &view] {
            assert_eq!(doc["platform"], "google");
            assert_eq!(doc["family"], "gemini");
            assert_eq!(doc["dataplane"], "open_agy");
            assert_eq!(doc["runtime_type"], "docker");
            assert_eq!(doc["email"], "a@example.org");
            assert_eq!(doc["has_token"], true);
            assert_eq!(doc["max_concurrency"], 3);
            assert_eq!(doc["max_sessions"], 4);
            assert_eq!(doc["open_agy"]["models"], json!(["gemini-3-pro"]));
            assert_eq!(doc["open_agy"]["credential_generation"], 2);
            assert_eq!(doc["account_tier"], Value::Null);
            for key in ["claude", "codex", "codex_kernel", "gemini"] {
                assert!(doc.get(key).is_none(), "{key}");
            }
            assert!(!doc.to_string().contains("secret-"), "{doc}");
        }
        assert_eq!(view["main_pool"], "google");
        assert_eq!(view["slot_code"], "g-01");
        assert_eq!(view["sessions"]["active"], 2);
        assert_eq!(view["daily_sessions"], Value::Null);
    }

    #[test]
    fn a_slot_without_a_login_has_no_token() {
        let mut vm = slot();
        for state in ["unverified", "reauth_required", "bogus"] {
            vm["open_agy"] = json!({"auth_state": state});
            let summary = summarize_vm(&vm, 0.0);
            assert_eq!(summary["has_token"], false);
            assert_eq!(summary["email"], Value::Null);
            let shown = if state == "bogus" { "unverified" } else { state };
            assert_eq!(summary["open_agy"]["auth_state"], shown);
        }
    }
}
