//! What the slot list and detail show for a Docker Gemini slot.
//!
//! The shared projections ([`super::summary`], [`super::view`]) know Claude and Codex accounts.
//! A Gemini slot has neither, so its own fields are laid over their output. The account is under
//! `open_agy`; `gemini` stays reserved for environments of the host daemon.

use super::js::{at, num, number_or0, or_null, path, truthy};
use serde_json::{Map, Value, json};
use std::sync::LazyLock;
use vm2_catalog::gemini_policy::catalog::{
    collapse_antigravity_models, index_account_model_catalog,
};
use vm2_catalog::gemini_policy::quota_admission::{
    is_aux_tab_quota_model, is_gemini_quota_unprobeable, summarize_gemini_quota,
};

static MODEL_ID_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^[a-z0-9][a-z0-9._-]{0,99}$").expect("static regex"));
static PLAN_ID_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^[a-z0-9][a-z0-9._-]{0,63}$").expect("static regex"));
static DEDICATED_QUOTA_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(
        r"(?i)(?:^|[^a-z0-9])(?:3p|third[ _-]party|anthropic|openai|claude|gpt|argon)(?:[^a-z0-9]|$)",
    )
    .expect("static regex")
});
static SECRET_REDACT_RE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(concat!(
        r"(?i)https?://[^\s/@]+:[^\s/@]+@",
        r"|socks5h?://[^\s/@]+:[^\s/@]+@",
        r"|\b(?:AIza[\w-]{35}|ya29\.[\w.-]+|eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+)\b",
        r"|1//[\w.-]+",
        r"|\bbearer[ \t]+[a-z0-9._~+/=-]+"
    ))
    .expect("static regex")
});

pub fn is_gemini_vm_val(vm: &Value) -> bool {
    vm2_slot::kind::is_gemini_vm(&vm2_slot::json_bridge::from_serde(vm))
}

fn clean_text(v: Option<&Value>, max: usize) -> Option<String> {
    let raw = v?.as_str()?;
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let cleaned = SECRET_REDACT_RE.replace_all(cleaned.trim(), "[redacted]");
    let cleaned = cleaned.trim();
    (!cleaned.is_empty()).then(|| cleaned.chars().take(max).collect())
}

fn text_or_null(v: Option<&Value>, max: usize) -> Value {
    clean_text(v, max).map_or(Value::Null, Value::from)
}

fn model_id(v: Option<&Value>) -> Option<String> {
    let s = v?.as_str()?;
    MODEL_ID_RE.is_match(s).then(|| s.to_owned())
}

fn fraction(v: Option<&Value>) -> Option<f64> {
    let v = v?;
    if v.is_boolean() {
        return None;
    }
    let f = v.as_f64()?;
    (f.is_finite() && (0.0..=1.0).contains(&f)).then_some(f)
}

fn reset_value(v: Option<&Value>) -> Value {
    let Some(cleaned) = clean_text(v, 128) else {
        return Value::Null;
    };
    match vm2_core::jscompat_local::time::date_parse(&cleaned) {
        Some(ms) if ms <= 0.0 => Value::Null,
        _ => Value::from(cleaned),
    }
}

fn parse_reset_ms(v: Option<&Value>) -> Option<i64> {
    let s = v?.as_str()?;
    let ms = vm2_core::jscompat_local::time::date_parse(s)?;
    (ms.is_finite() && ms > 0.0).then_some(ms as i64)
}

fn sanitize_window(v: &Value, period_fallback: bool, allow_null_fraction: bool) -> Option<Value> {
    let period_raw = if period_fallback {
        v.get("period").or_else(|| v.get("window"))
    } else {
        v.get("period")
    };
    let period = match period_raw.and_then(Value::as_str) {
        Some("5h") => "5h",
        Some("weekly") => "weekly",
        _ => return None,
    };
    let id = model_id(v.get("id"))?;
    let remaining = match v.get("remaining_fraction") {
        Some(Value::Null) if allow_null_fraction => Value::Null,
        Some(_) => Value::from(fraction(v.get("remaining_fraction"))?),
        None if allow_null_fraction => Value::Null,
        None => return None,
    };
    let mut out = Map::new();
    out.insert("id".into(), Value::from(id));
    out.insert("period".into(), Value::from(period));
    out.insert("remaining_fraction".into(), remaining);
    out.insert("reset_at".into(), reset_value(v.get("reset_at")));
    Some(Value::Object(out))
}

fn sanitize_quota_groups(raw: Option<&Value>) -> Vec<Value> {
    let Some(groups) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for group in groups.iter().take(12) {
        let Some(name) = clean_text(group.get("name"), 128) else {
            continue;
        };
        let Some(windows) = group.get("windows").and_then(Value::as_array) else {
            continue;
        };
        let windows: Vec<Value> = windows
            .iter()
            .take(4)
            .filter_map(|w| sanitize_window(w, false, true))
            .collect();
        if windows.is_empty() {
            continue;
        }
        let mut g = Map::new();
        g.insert("name".into(), Value::from(name));
        g.insert("windows".into(), Value::Array(windows));
        out.push(Value::Object(g));
    }
    out
}

fn sanitize_usage_groups(raw: Option<&Value>) -> Vec<Value> {
    let Some(groups) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for group in groups.iter().take(12) {
        let Some(name) = clean_text(group.get("name"), 128) else {
            continue;
        };
        let mut g = Map::new();
        g.insert("name".into(), Value::from(name));
        if let Some(desc) = clean_text(group.get("description"), 512) {
            g.insert("description".into(), Value::from(desc));
        }
        let buckets: Vec<Value> = group
            .get("buckets")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .take(8)
                    .filter_map(|b| sanitize_window(b, true, true))
                    .collect()
            })
            .unwrap_or_default();
        g.insert("buckets".into(), Value::Array(buckets));
        out.push(Value::Object(g));
    }
    out
}

fn sanitize_model_catalog(raw: Option<&Value>) -> Vec<Value> {
    let Some(list) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in list.iter().take(128) {
        let Some(id) = model_id(entry.get("id")) else {
            continue;
        };
        let provider = match entry.get("provider").and_then(Value::as_str) {
            Some(p @ ("google" | "anthropic" | "openai")) => p,
            _ => continue,
        };
        let quota_group = match entry.get("quota_group").and_then(Value::as_str) {
            Some(q @ ("gemini" | "gemini-argon-wtu" | "3p")) => q,
            _ => continue,
        };
        out.push(json!({
            "id": id,
            "provider": provider,
            "quota_group": quota_group,
        }));
    }
    out
}

fn sanitize_quotas(raw: Option<&Value>) -> Vec<Value> {
    let Some(list) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for quota in list.iter().take(128) {
        let Some(model) = model_id(quota.get("model")) else {
            continue;
        };
        let Some(remaining) = fraction(quota.get("remaining_fraction")) else {
            continue;
        };
        out.push(json!({
            "model": model,
            "remaining_fraction": remaining,
            "reset_at": reset_value(quota.get("reset_at")),
        }));
    }
    out
}

fn sanitize_credits(raw: Option<&Value>) -> Vec<Value> {
    let Some(list) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in list.iter().take(16) {
        let Some(ty) = clean_text(entry.get("type"), 128) else {
            continue;
        };
        let Some(amount) = clean_text(entry.get("amount"), 128) else {
            continue;
        };
        out.push(json!({ "type": ty, "amount": amount }));
    }
    out
}

fn sanitize_usage_probe_error(raw: Option<&Value>) -> Value {
    let Some(obj) = raw.and_then(Value::as_object) else {
        return Value::Null;
    };
    let code = obj
        .get("code")
        .and_then(Value::as_str)
        .filter(|c| {
            !c.is_empty()
                && c.len() <= 64
                && c.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        })
        .map(Value::from);
    let message = clean_text(obj.get("message"), 240).map(Value::from);
    let at = clean_text(obj.get("at"), 128).map(Value::from);
    if code.is_none() && message.is_none() && at.is_none() {
        return Value::Null;
    }
    let mut out = Map::new();
    if let Some(code) = code {
        out.insert("code".into(), code);
    }
    if let Some(message) = message {
        out.insert("message".into(), message);
    }
    if let Some(at) = at {
        out.insert("at".into(), at);
    }
    Value::Object(out)
}

/// The account state of `vm.open_agy`, field by field: nothing else in the record's object (and
/// never a token) reaches an API answer.
pub fn public_open_agy(vm: &Value, now_ms: i64) -> Value {
    let agy = vm.get("open_agy");
    let mut out = Map::new();
    let state = at(agy, "auth_state").and_then(Value::as_str);
    let state = state.filter(|s| matches!(*s, "authorized" | "reauth_required"));
    let state = state.unwrap_or("unverified");
    out.insert("auth_state".into(), json!(state));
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
        out.insert(key.into(), text_or_null(text, if key == "email" { 254 } else { 600 }));
    }
    let plan_id = at(agy, "plan_id")
        .and_then(Value::as_str)
        .filter(|p| PLAN_ID_RE.is_match(p))
        .map_or(Value::Null, Value::from);
    out.insert("plan_id".into(), plan_id);
    out.insert(
        "credits".into(),
        Value::Array(sanitize_credits(at(agy, "credits"))),
    );
    let raw_models: Vec<String> = at(agy, "models")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| m.as_str().map(str::trim).filter(|s| !s.is_empty()))
        .map(str::to_owned)
        .collect();
    let catalog = sanitize_model_catalog(at(agy, "model_catalog"));
    let idx = index_account_model_catalog(Some(&json!({"model_catalog": &catalog})));
    let collapsed_models: Vec<Value> = collapse_antigravity_models(&raw_models, &idx)
        .into_iter()
        .map(|c| Value::String(c.public_id))
        .collect();
    out.insert("models".into(), Value::Array(collapsed_models));
    for key in ["models_discovered", "runtime_ready", "billing_ready"] {
        out.insert(key.into(), json!(at(agy, key) == Some(&json!(true))));
    }
    out.insert("model_catalog".into(), Value::Array(catalog));
    out.insert(
        "quotas".into(),
        Value::Array(sanitize_quotas(at(agy, "quotas"))),
    );
    out.insert(
        "quota_groups".into(),
        Value::Array(sanitize_quota_groups(at(agy, "quota_groups"))),
    );
    out.insert(
        "usage_groups".into(),
        Value::Array(sanitize_usage_groups(at(agy, "usage_groups"))),
    );
    let usage_source = at(agy, "usage_source")
        .and_then(Value::as_str)
        .filter(|s| *s == "agy_usage")
        .map_or(Value::Null, Value::from);
    out.insert("usage_source".into(), usage_source);
    out.insert(
        "usage_probed_at".into(),
        text_or_null(at(agy, "usage_probed_at"), 128),
    );
    out.insert("data_at".into(), text_or_null(at(agy, "data_at"), 128));
    out.insert(
        "usage_probe_error".into(),
        sanitize_usage_probe_error(at(agy, "usage_probe_error")),
    );
    out.insert("kernel_backend".into(), json!("open_agy"));
    out.insert("docker_slot".into(), json!(true));
    let generation = at(agy, "credential_generation").filter(|v| v.is_number());
    out.insert(
        "credential_generation".into(),
        generation.cloned().unwrap_or(json!(0)),
    );
    let mut out = Value::Object(out);
    let quota_status = if state == "unverified" {
        Value::Null
    } else {
        let mut account = out.clone();
        if let Value::Object(obj) = &mut account {
            obj.insert(
                "state".into(),
                json!(if state == "authorized" {
                    "ok"
                } else {
                    "reauth_required"
                }),
            );
            if let Some(checked) = obj.get("last_checked_at").cloned() {
                obj.insert("checked_at".into(), checked);
            }
        }
        summarize_gemini_quota(Some(&account), &raw_models, now_ms, None)
    };
    if let Value::Object(obj) = &mut out {
        obj.insert("quota_status".into(), quota_status);
    }
    out
}

#[derive(Clone, Debug, Default)]
struct WindowPick {
    utilization: Option<f64>,
    reset_at: Option<String>,
}

fn pick_tightest_window(entries: &[&Value], now_ms: i64) -> WindowPick {
    let current: Vec<&Value> = entries
        .iter()
        .copied()
        .filter(|entry| parse_reset_ms(entry.get("reset_at")).is_none_or(|ms| ms > now_ms))
        .collect();
    let mut min_remaining: Option<f64> = None;
    let mut reset_at: Option<String> = None;
    for entry in &current {
        let Some(frac) = fraction(entry.get("remaining_fraction")) else {
            continue;
        };
        let entry_reset = if parse_reset_ms(entry.get("reset_at")).is_some() {
            entry.get("reset_at").and_then(Value::as_str).map(str::to_owned)
        } else {
            None
        };
        match min_remaining {
            None => {
                min_remaining = Some(frac);
                reset_at = entry_reset;
            }
            Some(min) if frac < min => {
                min_remaining = Some(frac);
                reset_at = entry_reset;
            }
            Some(min) if frac == min && reset_at.is_none() && entry_reset.is_some() => {
                reset_at = entry_reset;
            }
            _ => {}
        }
    }
    let Some(min) = min_remaining else {
        let fallback = current.iter().find_map(|entry| {
            parse_reset_ms(entry.get("reset_at"))?;
            entry.get("reset_at").and_then(Value::as_str).map(str::to_owned)
        });
        return WindowPick {
            utilization: None,
            reset_at: fallback,
        };
    };
    WindowPick {
        utilization: Some((1.0 - min).clamp(0.0, 1.0)),
        reset_at,
    }
}

const LONG_HORIZON_WINDOW_MS: i64 = 6 * 60 * 60 * 1000;

/// `geminiQuotaWindows(environment, now)` over the public `open_agy` projection.
fn gemini_quota_windows(account: &Value, now_ms: i64) -> (WindowPick, WindowPick) {
    let empty = || (WindowPick::default(), WindowPick::default());
    if account.get("auth_method").and_then(Value::as_str) != Some("oauth") {
        return empty();
    }
    if account
        .pointer("/quota_status/snapshot_state")
        .and_then(Value::as_str)
        == Some("unknown")
        || is_gemini_quota_unprobeable(Some(account))
    {
        return empty();
    }
    let groups = account
        .get("quota_groups")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut shared: Vec<&Value> = Vec::new();
    for group in &groups {
        let group_name = group.get("name").and_then(Value::as_str).unwrap_or("");
        if let Some(windows) = group.get("windows").and_then(Value::as_array) {
            for window in windows {
                let period = window.get("period").and_then(Value::as_str).unwrap_or("");
                if !matches!(period, "5h" | "weekly") {
                    continue;
                }
                let id = window.get("id").and_then(Value::as_str).unwrap_or("");
                let canonical = id == format!("gemini-{period}");
                let dedicated = DEDICATED_QUOTA_RE.is_match(group_name)
                    || DEDICATED_QUOTA_RE.is_match(id);
                if canonical || !dedicated {
                    shared.push(window);
                }
            }
        }
    }
    let group_window = |period: &str| -> Option<WindowPick> {
        let entries: Vec<&Value> = shared
            .iter()
            .copied()
            .filter(|w| w.get("period").and_then(Value::as_str) == Some(period))
            .collect();
        if entries.is_empty() {
            return None;
        }
        let target = format!("gemini-{period}");
        if let Some(preferred) = entries
            .iter()
            .copied()
            .find(|w| w.get("id").and_then(Value::as_str) == Some(target.as_str()))
        {
            let reading = pick_tightest_window(&[preferred], now_ms);
            if reading.utilization.is_some() {
                return Some(reading);
            }
        }
        Some(pick_tightest_window(&entries, now_ms))
    };
    let five_hour = group_window("5h");
    let weekly = group_window("weekly");
    if let (Some(fh), Some(wk)) = (five_hour.clone(), weekly.clone()) {
        return (fh, wk);
    }
    let quotas_raw = account
        .get("quotas")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let catalog = account.get("model_catalog").and_then(Value::as_array);
    let quotas: Vec<&Value> = quotas_raw
        .iter()
        .filter(|quota| {
            let model = quota.get("model").and_then(Value::as_str).unwrap_or("");
            if is_aux_tab_quota_model(model) {
                return false;
            }
            if groups.is_empty() {
                return true;
            }
            if shared.is_empty() {
                return false;
            }
            if let Some(entry) = catalog.and_then(|list| {
                list.iter()
                    .find(|entry| entry.get("id").and_then(Value::as_str) == Some(model))
            }) {
                return entry.get("quota_group").and_then(Value::as_str) == Some("gemini");
            }
            let lower = model.to_ascii_lowercase();
            lower.starts_with("gemini-") && !DEDICATED_QUOTA_RE.is_match(model)
        })
        .collect();
    let weekly_quotas: Vec<&Value> = quotas
        .iter()
        .copied()
        .filter(|quota| {
            parse_reset_ms(quota.get("reset_at"))
                .is_some_and(|ms| ms - now_ms > LONG_HORIZON_WINDOW_MS)
        })
        .collect();
    let fh = five_hour.unwrap_or_else(|| pick_tightest_window(&quotas, now_ms));
    let wk = weekly.unwrap_or_else(|| pick_tightest_window(&weekly_quotas, now_ms));
    (fh, wk)
}

fn quota_window_fields(account: Option<&Value>, now_ms: i64) -> Value {
    let (five_hour, weekly) = match account {
        Some(account) => gemini_quota_windows(account, now_ms),
        None => (WindowPick::default(), WindowPick::default()),
    };
    json!({
        "utilization_5h": five_hour.utilization.map_or(Value::Null, |v| json!(v)),
        "reset_5h": five_hour.reset_at.map_or(Value::Null, Value::from),
        "utilization_7d": weekly.utilization.map_or(Value::Null, |v| json!(v)),
        "reset_7d": weekly.reset_at.map_or(Value::Null, Value::from),
    })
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
pub fn overlay_summary(out: &mut Value, vm: &Value, routing: Option<&Value>, now_ms: i64) {
    let routing = routing.unwrap_or(&Value::Null);
    let limits = vm2_core::routing::capacity::Capacity::resolve_gemini(routing, vm);
    let open_agy = public_open_agy(vm, now_ms);
    let windows = quota_window_fields(Some(&open_agy), now_ms);
    let mut fields = json!({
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
        "max_concurrency": limits.max_concurrency().clone(),
        "max_concurrency_override": limits.concurrency.is_some(),
        "weight_override": vm["policy"]["weightPinned"] == true || super::summary::effective_slot_weight(vm.get("policy")) != 10,
        "max_sessions": limits.max_sessions().clone(),
        "max_sessions_override": limits.sessions.is_some(),
        "session_slots": null,
        "session_slots_override": false,
        "max_subagents_per_session": null,
        "scheduling_inherited": {
            "max_concurrency": limits.defaults["max_concurrency"].clone(),
            "max_rpm": 0,
            "max_sessions": limits.defaults["max_sessions"].clone(),
            "session_slots": null,
        },
        "warmup": null,
        "open_agy": open_agy,
    });
    if let (Value::Object(fields), Value::Object(windows)) = (&mut fields, windows) {
        fields.extend(windows);
    }
    merge(out, fields);
}

/// Lay the Gemini fields over `enrich_vm`'s output. `v` is the summary, `live` the slot's
/// `gemini_env` seat row or live node.
pub fn overlay_view(out: &mut Value, v: &Value, live: Option<&Value>, now_ms: i64) {
    let active = number_or0(at(live, "active_sessions"));
    let max = number_or0(v.get("max_sessions"));
    let windows = quota_window_fields(v.get("open_agy"), now_ms);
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
    if let (Value::Object(fields), Value::Object(windows)) = (&mut fields, windows) {
        fields.extend(windows);
    }
    for key in [
        "platform",
        "family",
        "dataplane",
        "has_token",
        "has_refresh",
        "max_concurrency",
        "max_concurrency_override",
        "weight_override",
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

    fn now_ms() -> i64 {
        vm2_core::jscompat_local::time::date_parse("2026-12-29T00:00:00Z").unwrap() as i64
    }

    fn rich_slot() -> Value {
        let mut vm = slot();
        vm["open_agy"] = json!({
            "auth_state": "authorized",
            "email": "a@example.org",
            "principal_email": "a@example.org",
            "plan": "Google AI Ultra",
            "plan_id": "g1-ultra-tier",
            "project_id": "proj-1",
            "credits": [{"type": "PRO", "amount": "2500"}],
            "models": ["gemini-3-pro", "gemini-3.1-flash-image", "claude-sonnet-4-6"],
            "models_discovered": true,
            "runtime_ready": true,
            "billing_ready": true,
            "model_catalog": [
                {"id": "gemini-3-pro", "provider": "google", "quota_group": "gemini"},
                {"id": "gemini-3.1-flash-image", "provider": "google", "quota_group": "gemini"},
                {"id": "claude-sonnet-4-6", "provider": "anthropic", "quota_group": "3p"}
            ],
            "quotas": [
                {"model": "gemini-3-pro", "remaining_fraction": 0.6, "reset_at": "2030-01-01T00:00:00Z"}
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
            "usage_probe_error": {
                "code": "gemini_usage_probe_failed",
                "message": "Bearer secret-token failed",
                "at": "2026-12-29T00:00:00Z"
            },
            "data_at": "2026-12-29T00:00:00Z",
            "authorized_at": "2026-12-01T00:00:00Z",
            "last_checked_at": "2026-12-29T00:00:00Z",
            "last_error": null,
            "credential_generation": 3,
            "refresh_token": "secret-rt",
            "token": {"access_token": "secret-at"}
        });
        vm
    }

    #[test]
    fn rich_open_agy_projects_contract_quota_fields_and_computes_status() {
        let vm = rich_slot();
        let now = now_ms();
        let summary = summarize_vm(&vm, now as f64);
        let inputs = ListInputs::default();
        let view = enrich_vm(&summary, &inputs, "admin", now as f64);
        for doc in [&summary, &view] {
            let open = &doc["open_agy"];
            for key in [
                "auth_state",
                "auth_method",
                "email",
                "principal_email",
                "project_id",
                "plan",
                "plan_id",
                "credits",
                "models",
                "models_discovered",
                "model_catalog",
                "quotas",
                "quota_groups",
                "usage_groups",
                "usage_source",
                "usage_probed_at",
                "usage_probe_error",
                "quota_status",
                "runtime_ready",
                "billing_ready",
                "kernel_backend",
                "docker_slot",
                "credential_generation",
                "authorized_at",
                "last_checked_at",
                "last_error",
            ] {
                assert!(open.get(key).is_some(), "missing open_agy.{key}");
            }
            assert_eq!(open["plan"], "Google AI Ultra");
            assert_eq!(open["plan_id"], "g1-ultra-tier");
            assert_eq!(open["project_id"], "proj-1");
            assert_eq!(open["credits"], json!([{"type": "PRO", "amount": "2500"}]));
            assert_eq!(
                open["model_catalog"][1],
                json!({"id": "gemini-3.1-flash-image", "provider": "google", "quota_group": "gemini"})
            );
            assert!(open["models"].as_array().unwrap().iter().any(|m| m == "gemini-3.1-flash-image"));
            assert_eq!(open["quotas"][0]["model"], "gemini-3-pro");
            assert_eq!(open["quota_groups"][0]["windows"][0]["id"], "gemini-5h");
            assert_eq!(open["usage_groups"][0]["name"], "Gemini");
            assert_eq!(open["usage_source"], "agy_usage");
            assert_eq!(open["quota_status"]["snapshot_state"], "fresh");
            assert!(open["quota_status"]["model_count"].as_u64().unwrap() >= 3);
            assert_eq!(open["usage_probe_error"]["code"], "gemini_usage_probe_failed");
            let message = open["usage_probe_error"]["message"].as_str().unwrap();
            assert!(message.contains("[redacted]"), "{message}");
            let u5 = doc["utilization_5h"].as_f64().expect("5h utilization");
            assert!((u5 - 0.2).abs() < 1e-9, "{u5}");
            assert_eq!(doc["reset_5h"], "2030-01-01T00:00:00Z");
            let u7 = doc["utilization_7d"].as_f64().expect("7d utilization");
            assert!((u7 - 0.1).abs() < 1e-9, "{u7}");
            assert_eq!(doc["reset_7d"], "2030-01-02T00:00:00Z");
            let json = doc.to_string();
            assert!(!json.contains("secret-"), "{json}");
        }
        assert_eq!(view["open_agy"]["quota_status"]["snapshot_state"], "fresh");
    }

    #[test]
    fn quota_windows_hide_when_unknown_or_unprobeable() {
        let now = now_ms();
        // Authorized but never probed: snapshot_state unknown hides numeric readings.
        let mut vm = slot();
        vm["open_agy"] = json!({
            "auth_state": "authorized",
            "email": "a@example.org",
            "quotas": [{"model": "gemini-3-pro", "remaining_fraction": 0.5, "reset_at": "2030-01-01T00:00:00Z"}]
        });
        let summary = summarize_vm(&vm, now as f64);
        assert_eq!(summary["open_agy"]["quota_status"]["snapshot_state"], "unknown");
        assert_eq!(summary["utilization_5h"], Value::Null);
        assert_eq!(summary["utilization_7d"], Value::Null);
        assert_eq!(summary["reset_5h"], Value::Null);
        assert_eq!(summary["reset_7d"], Value::Null);

        // Workspace/Business plan with only empty usage groups is unprobeable.
        let mut ws = slot();
        ws["open_agy"] = json!({
            "auth_state": "authorized",
            "email": "ws@example.org",
            "plan": "Gemini Teams Premium",
            "plan_id": "ws-gemini-teams-premium-tier",
            "models": ["gemini-3-pro"],
            "quota_groups": [],
            "quotas": [],
            "usage_groups": [{"name": "Workspace", "buckets": []}],
            "usage_source": "agy_usage",
            "usage_probed_at": "2026-12-29T00:00:00Z"
        });
        let summary = summarize_vm(&ws, now as f64);
        assert_eq!(summary["open_agy"]["quota_status"]["state"], "unprobeable");
        assert_eq!(summary["open_agy"]["quota_status"]["probe_supported"], false);
        assert_eq!(summary["utilization_5h"], Value::Null);
        assert_eq!(summary["utilization_7d"], Value::Null);
    }

    #[test]
    fn quota_windows_fall_back_to_shared_gemini_model_quotas() {
        let now = now_ms();
        let mut vm = slot();
        vm["open_agy"] = json!({
            "auth_state": "authorized",
            "email": "a@example.org",
            "models": ["gemini-3-pro"],
            "model_catalog": [{"id": "gemini-3-pro", "provider": "google", "quota_group": "gemini"}],
            "quotas": [
                {"model": "gemini-3-pro", "remaining_fraction": 0.4, "reset_at": "2030-01-01T00:00:00Z"},
                {"model": "tab_flash_lite_preview", "remaining_fraction": 0.0, "reset_at": "2030-01-01T00:00:00Z"}
            ],
            "quota_groups": [],
            "usage_probed_at": "2026-12-29T00:00:00Z"
        });
        let summary = summarize_vm(&vm, now as f64);
        let u5 = summary["utilization_5h"].as_f64().expect("5h fallback");
        let u7 = summary["utilization_7d"].as_f64().expect("7d fallback");
        assert!((u5 - 0.6).abs() < 1e-9, "{u5}");
        assert!((u7 - 0.6).abs() < 1e-9, "{u7}");
        assert_eq!(summary["reset_5h"], "2030-01-01T00:00:00Z");
        // A short-horizon reset cannot feed the weekly fallback.
        let mut short = slot();
        short["open_agy"] = json!({
            "auth_state": "authorized",
            "email": "a@example.org",
            "models": ["gemini-3-pro"],
            "quotas": [{"model": "gemini-3-pro", "remaining_fraction": 0.4, "reset_at": "2026-12-29T02:00:00Z"}],
            "quota_groups": [],
            "usage_probed_at": "2026-12-29T00:00:00Z"
        });
        let summary = summarize_vm(&short, now as f64);
        assert!(summary["utilization_5h"].as_f64().is_some());
        assert_eq!(summary["utilization_7d"], Value::Null);

        // Code Assist `data_at` alone (without `usage_probed_at`) keeps the snapshot fresh.
        let mut ca_only = slot();
        ca_only["open_agy"] = json!({
            "auth_state": "authorized",
            "email": "a@example.org",
            "models": ["gemini-3-pro", "gemini-3.1-flash-image"],
            "quotas": [
                {"model": "gemini-3-pro", "remaining_fraction": 0.7, "reset_at": "2026-12-29T02:00:00Z"},
                {"model": "gemini-3.1-flash-image", "remaining_fraction": 0.5, "reset_at": "2030-01-01T00:00:00Z"}
            ],
            "quota_groups": [],
            "data_at": "2026-12-29T00:00:00Z"
        });
        let summary = summarize_vm(&ca_only, now as f64);
        assert_eq!(summary["open_agy"]["quota_status"]["snapshot_state"], "fresh");
        assert_eq!(summary["open_agy"]["data_at"], "2026-12-29T00:00:00Z");
        assert!((summary["utilization_5h"].as_f64().unwrap() - 0.5).abs() < 1e-9);
    }

    #[test]
    fn public_open_agy_collapses_tiered_models_for_panel_while_keeping_quota_raw() {
        let now = now_ms();
        let mut vm = slot();
        vm["open_agy"] = json!({
            "auth_state": "authorized",
            "email": "a@example.org",
            "models": [
                "gemini-4-neon-low",
                "gemini-4-neon-medium",
                "gemini-4-neon-high",
                "gemini-4-neon-xhigh",
                "gemini-3.1-flash-image",
                "tab_flash_lite_preview"
            ],
            "models_discovered": true,
            "model_catalog": [
                {"id": "gemini-4-neon-high", "provider": "google", "quota_group": "gemini"},
                {"id": "gemini-3.1-flash-image", "provider": "google", "quota_group": "image"}
            ],
            "quotas": [
                {"model": "gemini-4-neon-high", "remaining_fraction": 0.8, "reset_at": "2030-01-01T00:00:00Z"},
                {"model": "gemini-3.1-flash-image", "remaining_fraction": 0.6, "reset_at": "2030-01-01T00:00:00Z"}
            ],
            "data_at": "2026-12-29T00:00:00Z"
        });
        let summary = summarize_vm(&vm, now as f64);
        assert_eq!(
            summary["open_agy"]["models"],
            json!(["gemini-4-neon", "gemini-3.1-flash-image"])
        );
        assert_eq!(
            summary["open_agy"]["quota_status"]["snapshot_state"],
            "fresh"
        );
    }

    #[test]
    fn docker_gemini_summary_and_view_resolve_plan_capacity_from_routing() {
        let mut table = vm2_core::routing::capacity::STANDARD.clone();
        table["gemini_pro"]["max_concurrency"] = json!(9);
        table["gemini_pro"]["max_sessions"] = json!(11);
        let routing = json!({"capacity_defaults": table});

        let mut inherited = slot();
        inherited["open_agy"]["plan"] = json!("Google AI Pro");
        inherited["open_agy"]["plan_id"] = json!("g1-pro-tier");
        inherited["policy"] = json!({
            "maxConcurrency": 2,
            "concurrencyOverride": false,
            "maxSessions": 2,
            "sessionsOverride": false
        });
        let summary =
            super::super::summary::summarize_vm_with_routing(&inherited, 0.0, Some(&routing));
        let inputs = ListInputs {
            routing: routing.clone(),
            ..ListInputs::default()
        };
        let view = enrich_vm(&summary, &inputs, "admin", 0.0);
        for doc in [&summary, &view] {
            assert_eq!(doc["max_concurrency"], 9);
            assert_eq!(doc["max_concurrency_override"], false);
            assert_eq!(doc["max_sessions"], 11);
            assert_eq!(doc["max_sessions_override"], false);
            assert_eq!(doc["scheduling_inherited"]["max_concurrency"], 9);
            assert_eq!(doc["scheduling_inherited"]["max_sessions"], 11);
        }
        assert_eq!(view["concurrency_override"], false);

        // Explicit maxSessions = 0 (unlimited) stays overridden and shows plan default in inherited.
        let mut custom = inherited;
        custom["policy"]["maxConcurrency"] = json!(15);
        custom["policy"]["concurrencyOverride"] = json!(true);
        custom["policy"]["maxSessions"] = json!(0);
        custom["policy"]["sessionsOverride"] = json!(true);
        let summary =
            super::super::summary::summarize_vm_with_routing(&custom, 0.0, Some(&routing));
        let view = enrich_vm(&summary, &inputs, "admin", 0.0);
        assert_eq!(view["max_concurrency"], 15);
        assert_eq!(view["concurrency_override"], true);
        assert_eq!(view["max_concurrency_override"], true);
        assert_eq!(view["max_sessions"], 0);
        assert_eq!(view["max_sessions_override"], true);
        assert_eq!(view["scheduling_inherited"]["max_concurrency"], 9);
        assert_eq!(view["scheduling_inherited"]["max_sessions"], 11);
    }
}
