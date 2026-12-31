//! Docker Open AGY slots (`vms/<id>.json`, `platform: "google"`) as `gemini_env` scheduler nodes.
//!
//! A host environment comes from the Gemini host's `/list`; a Docker slot comes from its own
//! record. Both end up in `TopologyInput::gemini_envs`, so the snapshot builder, the drift check
//! and the telemetry batch treat them alike.

use crate::js::{Js, coalesce, is_nullish, path, prop, to_js_string, to_number, truthy};
use serde_json::{Value, json};
use vm2_core::jscompat_local::string::js_trim;
use vm2_sched_helpers::slot::{json_bridge::from_serde, kind};

/// Bounds the kernel itself applies to `accounts[].max_concurrency`.
const KERNEL_MAX_CONCURRENCY: f64 = 64.0;
const DEFAULT_CONCURRENCY: f64 = 2.0;
const DEFAULT_SESSIONS: f64 = 2.0;
/// Largest finite window. The scheduler itself uses zero for unlimited sessions.
const MAX_SESSIONS: f64 = 256.0;

/// `isGeminiVm(vm)`.
pub fn is_gemini_vm(vm: &Value) -> bool {
    kind::is_gemini_vm(&from_serde(vm))
}

/// A slot record whose Gemini kernel runs in the slot's own container. A record that mirrors a
/// host environment (`gemini` object, `node_type: "gemini_env"`, host runtime) is not one.
pub fn is_docker_gemini_slot(vm: &Value) -> bool {
    let v = Some(vm);
    let runtime = coalesce(&[path(v, &["runtime", "type"]), prop(v, "runtime_type")])
        .map(|t| js_trim(&to_js_string(Some(t))).to_lowercase())
        .unwrap_or_default();
    !matches!(runtime.as_str(), "host" | "host-kernel")
        && !prop(v, "gemini").is_some_and(Value::is_object)
        && prop(v, "node_type").and_then(Value::as_str) != Some("gemini_env")
        && is_gemini_vm(vm)
}

/// An environment built by [`docker_gemini_env`].
pub fn is_docker_env(env: &Value) -> bool {
    prop(Some(env), "docker_slot") == Some(&Value::Bool(true))
}

/// `open_agy.auth_state`, `"unverified"` when unset.
pub fn auth_state(vm: &Value) -> &str {
    path(Some(vm), &["open_agy", "auth_state"])
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unverified")
}

/// The slot's bound exit (`vm.proxy.id ?? vm.proxy_id`).
pub fn proxy_id(vm: &Value) -> Option<&str> {
    [path(Some(vm), &["proxy", "id"]), prop(Some(vm), "proxy_id")]
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .find(|s| !s.is_empty())
}

/// Live facts a slot record does not carry.
#[derive(Clone, Copy, Debug, Default)]
pub struct DockerFacts<'a> {
    /// The bound exit is usable for Gemini.
    pub proxy_ready: bool,
    /// The slot's `run/kernel.sock` exists.
    pub socket_exists: bool,
    /// The kernel's last `/internal/health` answer, unless it is out of date.
    pub health: Option<&'a Value>,
    /// Current `routing.json` document so inherited capacity resolves before `build_gemini_node`.
    pub routing: Option<&'a Value>,
    pub memory_pressure: bool,
    pub now_ms: f64,
}

impl DockerFacts<'_> {
    /// `None` = the kernel was not probed lately.
    fn healthy(&self) -> Option<bool> {
        self.health.map(|h| {
            prop(Some(h), "ok") == Some(&Value::Bool(true))
                && prop(Some(h), "ready") != Some(&Value::Bool(false))
        })
    }

    fn kernel_up(&self) -> bool {
        self.healthy().unwrap_or(self.socket_exists)
    }

    /// The live load fields a host environment reports in `/list`.
    fn load(&self, env: &mut Value) {
        if self.memory_pressure {
            env["memory_pressure"] = Value::Bool(true);
        }
        let pool = path(self.health, &["pool"]);
        for (field, key) in [
            ("active_turns", "active_slots"),
            ("queued_turns", "queued_requests"),
            ("runtime_max_concurrency", "max_concurrency"),
        ] {
            if let Some(n @ Value::Number(_)) = prop(pool, key) {
                env[field] = n.clone();
            }
        }
        let accounts = path(self.health, &["accounts"]).and_then(Value::as_array);
        if accounts.is_some_and(|a| a.iter().any(|a| a["circuit_open"] == true)) {
            env["circuit_open"] = Value::Bool(true);
        }
    }
}

fn nonempty(v: Js<'_>) -> Value {
    v.filter(|v| truthy(Some(v)))
        .cloned()
        .unwrap_or(Value::Null)
}

fn limit(v: Js<'_>, default: f64, min: f64, max: f64) -> Value {
    let x = if is_nullish(v) {
        f64::NAN
    } else {
        to_number(v)
    };
    let x = if !x.is_finite() || x < 0.0 {
        default
    } else {
        x
    };
    crate::js::n(x.round().clamp(min, max))
}

/// The `gemini_envs` entry of one Docker Gemini slot; `None` for any other record.
pub fn docker_gemini_env(vm: &Value, facts: DockerFacts<'_>) -> Option<Value> {
    if !is_docker_gemini_slot(vm) {
        return None;
    }
    let v = Some(vm);
    let id = js_trim(prop(v, "id")?.as_str()?);
    if id.is_empty() {
        return None;
    }
    let agy = prop(v, "open_agy");
    let auth = auth_state(vm);
    let authorized = auth == "authorized";
    let status = prop(v, "status").and_then(Value::as_str).unwrap_or("");
    let running = status == "running";
    let switched_on = prop(v, "schedulable") == Some(&Value::Bool(true));
    let recorded = coalesce(&[
        path(v, &["unschedulable", "reason"]),
        prop(v, "schedule_disabled_reason"),
    ])
    .and_then(Value::as_str)
    .filter(|r| !r.is_empty());
    let reason = if auth == "reauth_required" {
        json!("auth_reauth_required")
    } else if !authorized {
        json!("no_credential")
    } else if prop(v, "schedule_off") == Some(&Value::Bool(true)) {
        json!("operator_disabled")
    } else if !switched_on {
        json!(recorded.unwrap_or("operator_disabled"))
    } else if !running {
        json!("vm_stopped")
    } else if !facts.proxy_ready {
        json!("proxy_unavailable")
    } else if facts.healthy() == Some(false) {
        json!("worker_unhealthy")
    } else if !facts.kernel_up() {
        json!("worker_unavailable")
    } else {
        Value::Null
    };
    let email = nonempty(coalesce(&[
        prop(agy, "email"),
        prop(agy, "principal_email"),
        prop(v, "email"),
    ]));
    let plan = nonempty(prop(agy, "plan"));
    let array_field = |key: &str| match prop(agy, key) {
        Some(Value::Array(items)) => Value::Array(items.clone()),
        _ => Value::Array(Vec::new()),
    };
    let models: Vec<Value> = match prop(agy, "models") {
        Some(Value::Array(models)) => models
            .iter()
            .filter(|m| m.as_str().is_some_and(|m| !m.trim().is_empty()))
            .cloned()
            .collect(),
        _ => Vec::new(),
    };
    // An empty list keeps the node open to the default Gemini catalog; never claim it was
    // discovered.
    let discovered =
        !models.is_empty() && prop(agy, "models_discovered") == Some(&Value::Bool(true));
    let level = coalesce(&[
        prop(v, "schedule_level_manual"),
        path(v, &["policy", "priority"]),
    ]);
    let account = json!({
        "state": if authorized { "ok" } else { "error" },
        "email": email,
        "principal_email": nonempty(prop(agy, "principal_email")),
        "project_id": nonempty(prop(agy, "project_id")),
        "plan": plan,
        "plan_id": nonempty(prop(agy, "plan_id")),
        "credits": array_field("credits"),
        "model_catalog": array_field("model_catalog"),
        "quotas": array_field("quotas"),
        "quota_groups": array_field("quota_groups"),
        "usage_groups": array_field("usage_groups"),
        "usage_source": nonempty(prop(agy, "usage_source")),
        "usage_probed_at": nonempty(prop(agy, "usage_probed_at")),
        "data_at": nonempty(prop(agy, "data_at")),
        "checked_at": nonempty(prop(agy, "last_checked_at")),
    });
    let limits = vm2_core::routing::capacity::Capacity::resolve_gemini(
        facts.routing.unwrap_or(&Value::Null),
        vm,
    );
    let mut env = json!({
        "id": id,
        "name": nonempty(prop(v, "name")),
        "slot_code": nonempty(prop(v, "slot_code")),
        "slot_seq": nonempty(prop(v, "slot_seq")),
        "owner_user_id": nonempty(prop(v, "owner_user_id")),
        "proxy_id": proxy_id(vm),
        "proxy_ready": facts.proxy_ready,
        "auth_method": "oauth",
        "auth_state": auth,
        "status": status,
        "enabled": true,
        "disabled": false,
        "oauth_imported": false,
        "runtime_ready": running && authorized && facts.kernel_up(),
        "billing_ready": authorized,
        "active_hours_ok": crate::telemetry::active_hours_ok(vm, facts.now_ms),
        "schedulable": reason.is_null(),
        "unschedulable_reason": reason,
        "models": models,
        "models_discovered": discovered,
        "max_concurrency": limit(
            Some(limits.max_concurrency()),
            DEFAULT_CONCURRENCY,
            1.0,
            KERNEL_MAX_CONCURRENCY,
        ),
        "concurrency_override": limits.concurrency.is_some(),
        "max_sessions": limit(
            Some(limits.max_sessions()),
            DEFAULT_SESSIONS,
            0.0,
            MAX_SESSIONS,
        ),
        "max_sessions_override": limits.sessions.is_some(),
        "schedule_level": level.cloned().unwrap_or(Value::Null),
        "schedule_level_mode": if level.is_some_and(|l| !l.is_null()) { "manual" } else { "auto" },
        "email": email,
        "plan": plan,
        "license_ok": true,
        "crag_license": { "valid": true, "status": "open_agy", "seat_required": false },
        "payload_mode": "open_agy",
        "docker_slot": true,
        "account": account,
    });
    if let Some(weight) = path(v, &["policy", "weight"]).filter(|w| !w.is_null()) {
        // Legacy policy.weight=1 is the unpinned default, as in the panel.
        env["weight"] = if weight == 1 && vm["policy"]["weightPinned"] != true {
            json!(10)
        } else {
            weight.clone()
        };
    }
    // An opaque string everywhere a generation is read.
    if let Some(generation) = prop(agy, "credential_generation").filter(|g| !g.is_null()) {
        env["credential_generation"] = json!(to_js_string(Some(generation)));
    }
    facts.load(&mut env);
    Some(env)
}

/// Merge Docker slots into the host's environments. A slot record owns its id: dispatch resolves
/// the id through the same record.
pub fn merge_docker_envs(host: &mut Vec<Value>, docker: Vec<Value>) {
    if docker.is_empty() {
        return;
    }
    let own: std::collections::HashSet<_> = docker
        .iter()
        .filter_map(|env| env["id"].as_str().map(str::to_owned))
        .collect();
    host.retain(|env| {
        env.get("id")
            .and_then(Value::as_str)
            .is_none_or(|id| !own.contains(id))
    });
    host.extend(docker);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TopologyInput, build_config_snapshot};

    fn slot() -> Value {
        json!({
            "id": "vm-7", "name": "agy", "platform": "google", "family": "gemini",
            "dataplane": "open_agy", "status": "running", "schedulable": true,
            "slot_code": "g-01", "slot_seq": 1, "owner_user_id": "u-1",
            "runtime": {"type": "docker"}, "proxy": {"id": "px-1"},
            "policy": {"maxConcurrency": 3, "concurrencyOverride": true, "maxSessions": 0, "weight": 20},
            "open_agy": {
                "auth_state": "authorized", "email": "a@example.org", "models": [],
                "models_discovered": false, "credential_generation": 4
            }
        })
    }

    const UP: DockerFacts<'static> = DockerFacts {
        proxy_ready: true,
        socket_exists: true,
        health: None,
        routing: None,
        memory_pressure: false,
        now_ms: 0.0,
    };

    #[test]
    fn docker_policy_wins_over_same_id_host_prefs_including_unlimited_sessions() {
        let mut vm = slot();
        let mut input = TopologyInput::default();
        input.gemini_prefs.insert(
            "vm-7".into(),
            json!({"schedule_level":4,"weight":42,"max_sessions":5}),
        );
        for level in [1, 10] {
            vm["policy"]["priority"] = json!(level);
            vm["policy"]["weight"] = json!(1);
            vm["policy"]["weightPinned"] = json!(true);
            vm["policy"]["active_hours"] = json!({"start":"11:00","end":"12:00","timezone":"UTC"});
            let env = docker_gemini_env(&vm, UP).unwrap();
            assert_eq!(env["active_hours_ok"], false);
            input.gemini_envs = vec![env];
            let out = build_config_snapshot(&input);
            let node = &out.snapshot["nodes"][0];
            assert_eq!(node["capacity"]["max_sessions"], 0);
            assert_eq!(node["weight_tier"], level);
            assert_eq!(node["sub_weight"], 1);
            out.config_snapshot().unwrap();
        }
        vm["policy"]["weightPinned"] = json!(false);
        assert_eq!(docker_gemini_env(&vm, UP).unwrap()["weight"], 10);
    }

    #[test]
    fn docker_slot_becomes_a_gemini_env_node_and_never_a_claude_node() {
        let env = docker_gemini_env(&slot(), UP).unwrap();
        assert_eq!(env["schedulable"], true);
        assert_eq!(env["unschedulable_reason"], Value::Null);
        assert_eq!(env["runtime_ready"], true);
        assert_eq!(env["credential_generation"], "4");
        assert_eq!(env["max_sessions"], 0);
        assert_eq!(env["crag_license"]["valid"], true);
        let input = TopologyInput {
            // A slot that slips into the Claude/Codex list must not turn into a second node.
            vms: vec![slot(), json!({"id": "cc", "platform": "anthropic"})],
            gemini_envs: vec![env],
            ..Default::default()
        };
        let out = build_config_snapshot(&input);
        let nodes = out.snapshot["nodes"].as_array().unwrap();
        let keys: Vec<_> = nodes
            .iter()
            .map(|n| n["node_key"].as_str().unwrap())
            .collect();
        assert_eq!(keys, ["claude_vm:cc", "gemini_env:vm-7"]);
        assert_eq!(nodes[1]["owner_id"], "u-1");
        assert_eq!(nodes[1]["capacity"]["max_concurrency"], 3);
        assert_eq!(nodes[1]["sub_weight"], 20);
        // Nothing discovered yet: the node stays open to every Gemini model.
        assert!(nodes[1].get("model_allowlist").is_none());
        let snap = out.config_snapshot().expect("typed snapshot");
        let node = snap
            .nodes
            .iter()
            .find(|n| n.node_key == "gemini_env:vm-7")
            .unwrap();
        assert_eq!(node.node_type, scheduler_proto::NodeType::GeminiEnv);
        // No host model test stands between the sign-in and the first request.
        assert!(snap.gemini_turn_bindings.is_empty());
        assert!(!crate::drift::needs_gemini_members_sync(
            Some(&out.gemini_members),
            &out.snapshot,
            &input.gemini_envs,
        ));
        let member = |pool: &str| {
            snap.pools
                .iter()
                .find(|p| p.id == pool)
                .map(|p| p.members.iter().any(|m| m.node_key == "gemini_env:vm-7"))
        };
        assert_eq!(member("__virtual_gemini__"), Some(true));
        assert_eq!(member("__virtual_claude__"), Some(false));
        let row = crate::telemetry::gemini_update(&input.gemini_envs[0], None).unwrap();
        assert_eq!(row["schedulable"], true);
        assert_eq!(row["crag_license_ok"], true);
        assert_eq!(row["model_allowlist"], json!([]));

        let host_open_agy_binding = crate::gemini::gemini_turn_binding(&json!({
            "id": "gemini-host-1",
            "kernel_backend": "open_agy",
        }));
        assert_eq!(host_open_agy_binding["kernel_backend"], json!("open_agy"));
        let host_crag_binding = crate::gemini::gemini_turn_binding(&json!({
            "id": "gemini-host-2",
            "inference_binding": { "mode": "crag_subscription" },
        }));
        assert!(host_crag_binding.get("kernel_backend").is_none());
    }

    #[test]
    fn unschedulable_reasons_name_the_first_missing_prerequisite() {
        let reason = |patch: Value, facts: DockerFacts<'_>| {
            let mut vm = slot();
            for (k, val) in patch.as_object().unwrap() {
                vm[k] = val.clone();
            }
            let env = docker_gemini_env(&vm, facts).unwrap();
            assert_eq!(env["schedulable"], env["unschedulable_reason"].is_null());
            env["unschedulable_reason"].clone()
        };
        let unverified = json!({"open_agy": {}, "schedulable": false});
        assert_eq!(reason(unverified, UP), "no_credential");
        let reauth = json!({"open_agy": {"auth_state": "reauth_required"}});
        assert_eq!(reason(reauth, UP), "auth_reauth_required");
        let off = json!({"schedule_off": true, "schedulable": false});
        assert_eq!(reason(off, UP), "operator_disabled");
        assert_eq!(reason(json!({"status": "stopped"}), UP), "vm_stopped");
        let no_proxy = DockerFacts {
            proxy_ready: false,
            ..UP
        };
        assert_eq!(reason(json!({}), no_proxy), "proxy_unavailable");
        let held = json!({"schedulable": false, "unschedulable": {"reason": "proxy_required"}});
        assert_eq!(reason(held, UP), "proxy_required");
        let down = json!({"ok": false, "status": 0});
        let dead = DockerFacts {
            health: Some(&down),
            ..UP
        };
        assert_eq!(reason(json!({}), dead), "worker_unhealthy");
    }

    #[test]
    fn kernel_health_supplies_the_live_load() {
        let health = json!({
            "ok": true, "ready": true, "engine": "open_agy",
            "pool": {"active_slots": 3, "queued_requests": 2, "max_concurrency": 3},
            "accounts": [{"account_id": "vm-7", "circuit_open": false}],
        });
        let facts = DockerFacts {
            socket_exists: false,
            health: Some(&health),
            ..UP
        };
        let env = docker_gemini_env(&slot(), facts).unwrap();
        assert_eq!(env["runtime_ready"], true);
        assert_eq!(env["active_turns"], 3);
        assert_eq!(env["queued_turns"], 2);
        assert_eq!(env["runtime_max_concurrency"], 3);
        assert!(env.get("circuit_open").is_none());
        // Never probed, never started.
        let cold = DockerFacts {
            socket_exists: false,
            ..UP
        };
        let cold_env = docker_gemini_env(&slot(), cold).unwrap();
        assert_eq!(cold_env["runtime_ready"], false);
        assert_eq!(cold_env["schedulable"], false);
        assert_eq!(cold_env["unschedulable_reason"], "worker_unavailable");
    }

    #[test]
    fn only_slot_records_with_their_own_container_are_docker_slots() {
        assert!(is_docker_gemini_slot(&slot()));
        for (key, val) in [
            ("runtime", json!({"type": "host"})),
            ("node_type", json!("gemini_env")),
            ("gemini", json!({"account_id": "x"})),
        ] {
            let mut vm = slot();
            vm[key] = val;
            assert!(!is_docker_gemini_slot(&vm), "{key}");
            assert!(docker_gemini_env(&vm, UP).is_none());
        }
        assert!(!is_docker_gemini_slot(
            &json!({"id": "a", "platform": "openai"})
        ));
        assert!(!is_docker_gemini_slot(&json!({"id": "a"})));
    }

    #[test]
    fn docker_slots_join_host_environments_without_duplicate_ids() {
        let mut envs = vec![
            json!({"id": "host-1"}),
            json!({"id": "vm-7", "name": "host"}),
        ];
        merge_docker_envs(&mut envs, vec![docker_gemini_env(&slot(), UP).unwrap()]);
        assert_eq!(envs.len(), 2);
        assert_eq!(envs[0]["id"], "host-1");
        assert_eq!(envs[1]["docker_slot"], true);
    }

    #[test]
    fn docker_slot_account_propagates_quotas_catalog_and_usage() {
        let now = vm2_core::jscompat_local::time::date_parse("2026-12-29T00:00:00Z").unwrap();
        let mut vm = slot();
        vm["open_agy"] = json!({
            "auth_state": "authorized",
            "email": "a@example.org",
            "plan": "Google AI Ultra",
            "plan_id": "g1-ultra-tier",
            "project_id": "proj-1",
            "credits": [{"type": "PRO", "amount": "2500"}],
            "models": ["gemini-3-pro", "gemini-3.1-flash-image", "claude-sonnet-4-6"],
            "models_discovered": true,
            "model_catalog": [
                {"id": "gemini-3-pro", "provider": "google", "quota_group": "gemini"},
                {"id": "gemini-3.1-flash-image", "provider": "google", "quota_group": "gemini"},
                {"id": "claude-sonnet-4-6", "provider": "anthropic", "quota_group": "3p"}
            ],
            "quotas": [
                {"model": "gemini-3-pro", "remaining_fraction": 0.6, "reset_at": "2030-01-01T00:00:00Z"},
                {"model": "claude-sonnet-4-6", "remaining_fraction": 0.2, "reset_at": "2030-01-01T00:00:00Z"}
            ],
            "quota_groups": [{
                "name": "Gemini",
                "windows": [
                    {"id": "gemini-5h", "period": "5h", "remaining_fraction": 0.8,
                     "reset_at": "2030-01-01T00:00:00Z"},
                    {"id": "gemini-weekly", "period": "weekly", "remaining_fraction": 0.9,
                     "reset_at": "2030-01-02T00:00:00Z"}
                ]
            }],
            "usage_groups": [{
                "name": "Gemini",
                "buckets": [{"id": "gemini-5h", "period": "5h", "remaining_fraction": 0.8,
                             "reset_at": "2030-01-01T00:00:00Z"}]
            }],
            "usage_source": "agy_usage",
            "usage_probed_at": "2026-12-29T00:00:00Z",
            "data_at": "2026-12-29T00:00:00Z",
            "last_checked_at": "2026-12-29T00:00:00Z",
            "refresh_token": "secret-rt"
        });
        let env = docker_gemini_env(&vm, UP).unwrap();
        let account = &env["account"];
        assert_eq!(account["plan_id"], "g1-ultra-tier");
        assert_eq!(
            account["credits"],
            json!([{"type": "PRO", "amount": "2500"}])
        );
        assert_eq!(
            account["model_catalog"][1],
            json!({"id": "gemini-3.1-flash-image", "provider": "google", "quota_group": "gemini"})
        );
        assert_eq!(account["quotas"].as_array().unwrap().len(), 2);
        assert_eq!(account["quotas"][0]["model"], "gemini-3-pro");
        assert_eq!(account["quota_groups"][0]["windows"][0]["id"], "gemini-5h");
        assert_eq!(account["usage_groups"][0]["name"], "Gemini");
        assert_eq!(account["usage_source"], "agy_usage");
        assert_eq!(account["usage_probed_at"], "2026-12-29T00:00:00Z");
        assert_eq!(account["data_at"], "2026-12-29T00:00:00Z");
        assert_eq!(account["checked_at"], "2026-12-29T00:00:00Z");
        assert!(!env.to_string().contains("secret-"));
        assert!(
            env["models"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m == "gemini-3.1-flash-image")
        );

        // Scheduler telemetry sees the shared 5h/7d utilization and per-group quotas.
        let input = TopologyInput {
            gemini_envs: vec![env],
            now_ms: now,
            ..Default::default()
        };
        let live_ctx = crate::telemetry::LiveCtx::default();
        let slot_live = |_: &Value| crate::telemetry::SlotLive::default();
        let gem_ext = |_: &str, _: &str| 0.0;
        let batch = crate::telemetry::build_telemetry_batch(
            &input,
            &crate::telemetry::BatchLive {
                ipv6_enabled: false,
                proxy_pool: None,
                ctx: &live_ctx,
                omit_codex_dynamic: true,
                slot_live: &slot_live,
                gemini_external: &gem_ext,
            },
        );
        let update = batch
            .iter()
            .find(|u| u["node_key"] == json!("gemini_env:vm-7"))
            .expect("gemini telemetry update");
        let u5 = update["quota_util_5h_pct"].as_f64().expect("5h util pct");
        assert!((u5 - 20.0).abs() < 1e-6, "{u5}");
        let u7 = update["quota_util_7d_pct"].as_f64().expect("7d util pct");
        assert!((u7 - 10.0).abs() < 1e-6, "{u7}");
        assert!(update["model_group_quotas"].is_object());
        assert!(!update["model_group_quotas"].as_object().unwrap().is_empty());
    }

    #[test]
    fn docker_slot_inherits_routing_plan_capacity_and_honors_overrides_up_to_64() {
        let mut table = vm2_core::routing::capacity::STANDARD.clone();
        table["gemini_pro"]["max_concurrency"] = json!(12);
        table["gemini_pro"]["max_sessions"] = json!(15);
        table["gemini_pro"]["sticky_overflow"] = json!(4);
        let routing = json!({"capacity_defaults": table});

        // Inherited Pro slot ignores stale policy numbers and follows routing.capacity_defaults.
        let mut inherited = slot();
        inherited["id"] = json!("vm-pro");
        inherited["policy"] = json!({
            "maxConcurrency": 2,
            "concurrencyOverride": false,
            "maxSessions": 2,
            "sessionsOverride": false,
            "weight": 10
        });
        inherited["open_agy"]["plan"] = json!("Google AI Pro");
        inherited["open_agy"]["plan_id"] = json!("g1-pro-tier");

        // Overridden slot keeps custom concurrency (> 8, up to 64) and unlimited max_sessions=0.
        let mut overridden = slot();
        overridden["id"] = json!("vm-custom");
        overridden["policy"] = json!({
            "maxConcurrency": 25,
            "concurrencyOverride": true,
            "maxSessions": 0,
            "sessionsOverride": true,
            "weight": 10
        });
        overridden["open_agy"]["plan"] = json!("Google AI Pro");
        overridden["open_agy"]["plan_id"] = json!("g1-pro-tier");

        let facts = DockerFacts {
            routing: Some(&routing),
            ..UP
        };
        let env_pro = docker_gemini_env(&inherited, facts).unwrap();
        let env_custom = docker_gemini_env(&overridden, facts).unwrap();
        assert_eq!(env_pro["concurrency_override"], false);
        assert_eq!(env_pro["max_sessions_override"], false);
        assert_eq!(env_pro["max_concurrency"], 12);
        assert_eq!(env_pro["max_sessions"], 15);
        assert_eq!(env_custom["concurrency_override"], true);
        assert_eq!(env_custom["max_sessions_override"], true);
        assert_eq!(env_custom["max_concurrency"], 25);
        assert_eq!(env_custom["max_sessions"], 0);

        let input = TopologyInput {
            routing: routing.clone(),
            gemini_envs: vec![env_pro, env_custom],
            ..Default::default()
        };
        let out = build_config_snapshot(&input);
        let nodes = out.snapshot["nodes"].as_array().unwrap();
        let by_key = |k: &str| nodes.iter().find(|n| n["node_key"] == k).unwrap();
        let pro = by_key("gemini_env:vm-pro");
        assert_eq!(pro["capacity"]["max_concurrency"], 12);
        assert_eq!(pro["capacity"]["max_sessions"], 15);
        assert_eq!(pro["capacity"]["sticky_overflow"], 4);
        let custom = by_key("gemini_env:vm-custom");
        assert_eq!(custom["capacity"]["max_concurrency"], 25);
        assert_eq!(custom["capacity"]["max_sessions"], 0);
        assert_eq!(custom["capacity"]["sticky_overflow"], 4);
    }
}
