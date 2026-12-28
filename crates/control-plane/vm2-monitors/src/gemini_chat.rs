//! The Gemini half of `runVmTestChat`: one native `streamGenerateContent` turn through the gateway,
//! pinned to a Docker Gemini slot.

use std::borrow::Cow;

use serde_json::{Map, Value, json};

use crate::js::{number, path, trim, truthy};
use crate::test_chat::{
    ChatInputs, ChatReply, ChatRequest, ChatTransport, TEST_USER_AGENT, log_line,
};

/// Used when neither the caller, the account nor the catalog names a model.
pub const FALLBACK_MODEL: &str = "gemini-2.5-flash";
/// Thinking counts against the limit, so a few dozen tokens can end a turn before any text.
const DEFAULT_MAX_TOKENS: f64 = 1024.0;
const MAX_TOKENS_CAP: f64 = 65_536.0;

pub fn is_gemini_vm(vm: &Value) -> bool {
    vm2_slot::kind::is_gemini_vm(&vm2_slot::json_bridge::from_serde(vm))
}

/// The first text model the account was seen with, Gemini's own before the resold ones.
pub fn discovered_model(vm: &Value) -> Option<&str> {
    let models = path(Some(vm), &["open_agy", "models"])?.as_array()?;
    let text = || {
        models
            .iter()
            .filter_map(Value::as_str)
            .map(trim)
            .filter(|m| !m.is_empty() && !m.contains("image"))
    };
    text().find(|m| m.starts_with("gemini-")).or(text().next())
}

/// A model id as one path segment; `None` for anything that would change the route.
fn path_model(raw: &str) -> Option<&str> {
    let model = trim(raw);
    let model = model.strip_prefix("models/").unwrap_or(model);
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    (!model.is_empty() && model.len() <= 128 && model.bytes().all(plain)).then_some(model)
}

/// What one reply amounts to.
#[derive(Debug, PartialEq)]
struct Turn {
    text: String,
    usage: Value,
    stop_reason: Value,
    model: Value,
    error: Option<Value>,
}

/// The JSON documents of a reply: SSE `data:` lines, one object, or an array of chunks.
fn documents(reply: &ChatReply) -> Vec<Value> {
    let body = String::from_utf8_lossy(&reply.body);
    match serde_json::from_str::<Value>(&body) {
        Ok(Value::Array(chunks)) => chunks,
        Ok(doc) => vec![doc],
        Err(_) => body
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .filter_map(|data| serde_json::from_str(data.trim()).ok())
            .collect(),
    }
}

/// A Google RPC error (`{ code, message, status, details }`) or a gateway error object.
fn error_of(http_status: u16, err: &Value) -> Value {
    let text = |key: &str| {
        err.get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    };
    let code = text("status").or(text("code")).or(text("type"));
    let status = err.get("code").and_then(Value::as_u64);
    json!({
        "code": code.unwrap_or("upstream_error"),
        "type": text("type").or(text("status")).unwrap_or("upstream_error"),
        "message": text("message").unwrap_or("upstream error"),
        "status": status.unwrap_or(u64::from(http_status)),
        "details": err.get("details").cloned().unwrap_or(Value::Null),
    })
}

fn usage_of(meta: &Value) -> Value {
    let mut out = Map::new();
    for (key, field) in [
        ("input_tokens", "promptTokenCount"),
        ("output_tokens", "candidatesTokenCount"),
        ("total_tokens", "totalTokenCount"),
        ("cache_read_input_tokens", "cachedContentTokenCount"),
        ("thinking_tokens", "thoughtsTokenCount"),
    ] {
        if let Some(n) = meta.get(field).filter(|v| v.is_number()) {
            out.insert(key.into(), n.clone());
        }
    }
    Value::Object(out)
}

fn read_reply(reply: &ChatReply) -> Turn {
    let mut turn = Turn {
        text: String::new(),
        usage: Value::Null,
        stop_reason: Value::Null,
        model: Value::Null,
        error: None,
    };
    for doc in documents(reply) {
        if let Some(err) = doc.get("error").filter(|e| truthy(Some(e))) {
            let err = match err {
                Value::String(message) => json!({ "message": message }),
                other => other.clone(),
            };
            turn.error = Some(error_of(reply.status, &err));
        }
        // The usage of the last chunk covers the whole turn.
        if let Some(meta) = doc.get("usageMetadata").filter(|m| m.is_object()) {
            turn.usage = usage_of(meta);
        }
        if let Some(model) = doc.get("modelVersion").filter(|m| m.is_string()) {
            turn.model = model.clone();
        }
        if let Some(reason) = doc.pointer("/promptFeedback/blockReason") {
            turn.error = Some(json!({
                "code": "prompt_blocked",
                "type": "prompt_blocked",
                "message": format!("Gemini 拒绝了该提示词: {}", reason.as_str().unwrap_or("")),
                "status": reply.status,
            }));
        }
        let candidates = doc.get("candidates").and_then(Value::as_array);
        for candidate in candidates.into_iter().flatten() {
            if let Some(reason) = candidate.get("finishReason").filter(|r| r.is_string()) {
                turn.stop_reason = reason.clone();
            }
            let parts = candidate.pointer("/content/parts");
            for part in parts.and_then(Value::as_array).into_iter().flatten() {
                if part.get("thought") != Some(&Value::Bool(true)) {
                    turn.text
                        .push_str(part.get("text").and_then(Value::as_str).unwrap_or(""));
                }
            }
        }
    }
    if turn.error.is_none() && !(200..300).contains(&reply.status) {
        turn.error = Some(error_of(reply.status, &Value::Null));
    }
    if turn.error.is_none() && turn.text.is_empty() && turn.stop_reason.is_null() {
        turn.error = Some(json!({
            "code": "empty_response",
            "type": "empty_response",
            "message": "Gemini 没有返回内容",
            "status": reply.status,
        }));
    }
    turn
}

/// `run_vm_test_chat` for a Gemini slot.
pub(crate) async fn run(
    i: &ChatInputs<'_>,
    vm: &Value,
    vm_id: &str,
    api_key: &str,
    started: i64,
    mut log: Vec<Value>,
    transport: &dyn ChatTransport,
) -> Value {
    let now = || (i.now)();
    let refuse = |mut log: Vec<Value>, model: Option<&str>, code: &str, message: &str| {
        log_line(&mut log, now(), "error", message.to_owned());
        json!({
            "ok": false, "vm_id": vm_id, "model": model,
            "error": { "code": code, "message": message },
            "log": log, "duration_ms": now() - started,
        })
    };
    log_line(
        &mut log,
        now(),
        "info",
        "推理 open_agy / Gemini 原生入站".into(),
    );
    if path(Some(vm), &["open_agy", "auth_state"]) != Some(&json!("authorized")) {
        return refuse(log, None, "no_credential", "槽位尚未授权 Google 账号");
    }
    let proxy = vm.get("proxy").map(vm2_slot::json_bridge::from_serde);
    let has_proxy_id = vm
        .get("proxy_id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if !vm2_slot::naming::has_bound_exit(proxy.as_ref()) && !has_proxy_id {
        return refuse(
            log,
            None,
            "proxy_required",
            "当前实例未绑定代理，已拒绝测试，请先绑定代理后再试。",
        );
    }
    let wanted = [Some(i.model), discovered_model(vm), i.default_model]
        .into_iter()
        .flatten()
        .find(|m| !trim(m).is_empty())
        .unwrap_or(FALLBACK_MODEL);
    let Some(model) = path_model(wanted) else {
        return refuse(log, Some(wanted), "model_not_supported", "模型名称无效");
    };
    log_line(&mut log, now(), "info", format!("模型 {model}"));
    let prompt = match trim(i.prompt) {
        "" => "hello",
        prompt => prompt,
    };
    let max_tokens = match number(i.max_tokens) {
        n if n.is_finite() && n > 0.0 => n.floor().clamp(1.0, MAX_TOKENS_CAP),
        _ => DEFAULT_MAX_TOKENS,
    };
    let url = format!("/v1beta/models/{model}:streamGenerateContent?alt=sse");
    let mut headers: Vec<(String, String)> = [
        ("content-type", "application/json"),
        ("authorization", &format!("Bearer {api_key}")),
        ("x-goog-api-key", api_key),
        ("x-kin-vm", vm_id),
        ("x-kin-pin-vm", vm_id),
        ("user-agent", TEST_USER_AGENT),
    ]
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .to_vec();
    for (k, v) in i.extra_headers {
        let k = k.to_lowercase();
        headers.retain(|(h, _)| *h != k);
        headers.push((k, (*v).to_owned()));
    }
    let timeout = number(i.timeout_ms);
    let timeout = if timeout.is_finite() && timeout != 0.0 {
        timeout
    } else {
        90_000.0
    };
    log_line(&mut log, now(), "info", format!("入站请求 POST {url}（定向实例 {vm_id}）"));
    let req = ChatRequest {
        path: Cow::Owned(url.clone()),
        headers,
        body: json!({
            "contents": [{ "role": "user", "parts": [{ "text": prompt }] }],
            "generationConfig": { "maxOutputTokens": crate::js::num(max_tokens) },
        }),
        timeout_ms: timeout.clamp(10_000.0, 600_000.0) as u64,
    };
    let (status, turn) = match transport.send(&req).await {
        Ok(reply) => (reply.status, read_reply(&reply)),
        Err(e) => {
            let code = match (e.aborted, e.code.as_str()) {
                (true, _) => "aborted",
                (false, "") => "fetch_error",
                (false, code) => code,
            };
            let message = if e.aborted {
                format!("loopback {url} timed out")
            } else {
                vm2_core::jscompat_local::utf16_prefix(&e.message, 300).to_owned()
            };
            let error = json!({ "code": code, "type": "worker_error", "message": message });
            let turn = Turn {
                text: String::new(),
                usage: Value::Null,
                stop_reason: Value::Null,
                model: Value::Null,
                error: Some(error),
            };
            (0, turn)
        }
    };
    let duration = now() - started;
    let ok = turn.error.is_none();
    match &turn.error {
        None => {
            let stop = turn.stop_reason.as_str().unwrap_or("—");
            let line = format!("成功 status={status} stop={stop} {duration}ms");
            log_line(&mut log, now(), "ok", line);
            if !turn.text.is_empty() {
                let text = vm2_core::jscompat_local::utf16_prefix(&turn.text, 2000);
                log_line(&mut log, now(), "content", text.to_owned());
            }
        }
        Some(e) => {
            let message = e["message"].as_str().unwrap_or("");
            log_line(&mut log, now(), "error", format!("失败 status={status}: {message}"));
        }
    }
    let shown = vm2_core::jscompat_local::utf16_prefix(&turn.text, i.max_text_chars.unwrap_or(4000));
    json!({
        "ok": ok,
        "vm_id": vm_id,
        "vm_name": vm.get("name").filter(|v| truthy(Some(v))),
        "account_uuid": null,
        "model": model,
        "prompt": prompt,
        "max_tokens": crate::js::num(max_tokens),
        "status": status,
        "stop_reason": turn.stop_reason,
        "usage": turn.usage,
        "text": if turn.text.is_empty() { Value::Null } else { json!(shown) },
        "body": null,
        "error": turn.error,
        "duration_ms": duration,
        "latency_ms": duration,
        "via": "v1-loopback",
        "credential_mode": "gemini",
        "inference_engine": "open_agy",
        "dataplane": "open_agy",
        "debug": {
            "path": url,
            "pin_vm": vm_id,
            "inbound_ua": TEST_USER_AGENT,
            "inbound_class": "gemini_native",
            "upstream_model": turn.model,
            "inference_engine": "open_agy",
            "dataplane": "open_agy",
        },
        "log": log,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_chat::{TransportError, credential_mode, run_vm_test_chat};
    use std::sync::Mutex;
    use vm2_sched_helpers::dataplane::model_policy::ModelPolicy;
    use vm2_slotjobs::world::BoxFut;

    struct Fake {
        reply: Result<ChatReply, TransportError>,
        sent: Mutex<Vec<ChatRequest>>,
    }

    impl Fake {
        fn new(status: u16, body: &str) -> Self {
            Self {
                reply: Ok(ChatReply {
                    status,
                    headers: Map::new(),
                    content_type: "text/event-stream".into(),
                    body: body.as_bytes().to_vec(),
                }),
                sent: Mutex::default(),
            }
        }
    }

    impl ChatTransport for Fake {
        fn send<'a>(
            &'a self,
            req: &'a ChatRequest,
        ) -> BoxFut<'a, Result<ChatReply, TransportError>> {
            self.sent.lock().unwrap().push(req.clone());
            Box::pin(async { self.reply.clone() })
        }
    }

    fn slot() -> Value {
        json!({
            "id": "vm-7", "name": "agy", "platform": "google", "status": "running",
            "proxy": {"id": "px-1", "host": "203.0.113.4", "port": 1080},
            "open_agy": {"auth_state": "authorized",
                "models": ["claude-sonnet-4-6", "gemini-3-pro-image", "gemini-3-flash"]},
        })
    }

    async fn chat(fake: &Fake, vm: &Value, model: &str, extra: &[(&str, &str)]) -> Value {
        let max_tokens = json!(64);
        run_vm_test_chat(
            ChatInputs {
                vm: Some(vm),
                vm_id: "vm-7",
                routing: &json!({}),
                policy: &ModelPolicy::default(),
                gpt_policy: None,
                api_key: "master",
                model,
                prompt: "hi",
                max_tokens: Some(&max_tokens),
                reasoning_effort: None,
                timeout_ms: None,
                extra_headers: extra,
                now: &|| 1_000,
                default_model: None,
                codex_has_credential: None,
                codex_catalog_version: None,
                require_codex_terminal: false,
                extra_input_content: None,
                skip_model_policy_check: false,
                max_text_chars: None,
            },
            fake,
        )
        .await
    }

    const STREAM: &str = concat!(
        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"plan\",\"thought\":true}]}}]}\r\n\r\n",
        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hel\"}]}}],\"modelVersion\":\"gemini-3-flash\"}\r\n\r\n",
        "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"lo\"}]},\"finishReason\":\"STOP\"}],",
        "\"usageMetadata\":{\"promptTokenCount\":3,\"candidatesTokenCount\":2,\"totalTokenCount\":9,\"thoughtsTokenCount\":4}}\r\n\r\n",
    );

    #[tokio::test]
    async fn the_turn_is_a_pinned_native_stream() {
        let fake = Fake::new(200, STREAM);
        let vm = slot();
        assert_eq!(credential_mode(&vm), "gemini");
        let out = chat(&fake, &vm, "", &[("X-Kin-Health-Real", "1")]).await;
        assert_eq!(out["ok"], true, "{out}");
        assert_eq!(out["text"], "Hello");
        assert_eq!(out["model"], "gemini-3-flash");
        assert_eq!(out["stop_reason"], "STOP");
        assert_eq!(out["error"], Value::Null);
        assert_eq!(
            out["usage"],
            json!({"input_tokens": 3, "output_tokens": 2, "total_tokens": 9, "thinking_tokens": 4})
        );
        let sent = fake.sent.lock().unwrap();
        assert_eq!(
            sent[0].path,
            "/v1beta/models/gemini-3-flash:streamGenerateContent?alt=sse"
        );
        assert_eq!(
            sent[0].body,
            json!({
                "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
                "generationConfig": {"maxOutputTokens": 64},
            })
        );
        let header = |name: &str| {
            let found = sent[0].headers.iter().find(|(k, _)| k == name);
            found.map(|(_, v)| v.as_str())
        };
        assert_eq!(header("authorization"), Some("Bearer master"));
        assert_eq!(header("x-goog-api-key"), Some("master"));
        assert_eq!(header("x-kin-vm"), Some("vm-7"));
        assert_eq!(header("x-kin-pin-vm"), Some("vm-7"));
        assert_eq!(header("user-agent"), Some(TEST_USER_AGENT));
        assert_eq!(header("x-kin-health-real"), Some("1"));
    }

    #[tokio::test]
    async fn google_errors_and_empty_replies_are_failures() {
        let quota = r#"{"error":{"code":429,"message":"out of quota","status":"RESOURCE_EXHAUSTED"}}"#;
        let out = chat(&Fake::new(429, quota), &slot(), "gemini-3-flash", &[]).await;
        assert_eq!(out["ok"], false);
        assert_eq!(out["status"], 429);
        assert_eq!(out["error"]["code"], "RESOURCE_EXHAUSTED");
        assert_eq!(out["error"]["message"], "out of quota");
        // The stream had already started when the turn failed: the first chunk arrived whole,
        // the second one was cut off.
        let first = STREAM.split("\r\n\r\n").next().unwrap();
        let late = format!("{first}\n\ndata: {{\"candidates\":[\"cut\ndata: {quota}\n\n");
        let out = chat(&Fake::new(200, &late), &slot(), "", &[]).await;
        assert_eq!(out["ok"], false, "{out}");
        assert_eq!(out["error"]["code"], "RESOURCE_EXHAUSTED");
        // A stream that ends after a chunk with text and no error is a real answer.
        let chunks: Vec<&str> = STREAM.split("\r\n\r\n").filter(|c| !c.is_empty()).collect();
        let out = chat(&Fake::new(200, chunks[1]), &slot(), "", &[]).await;
        assert_eq!(out["ok"], true, "{out}");
        assert_eq!(out["text"], "Hel");
        assert_eq!(out["stop_reason"], Value::Null);
        let blocked = r#"{"promptFeedback":{"blockReason":"SAFETY"}}"#;
        let out = chat(&Fake::new(200, blocked), &slot(), "", &[]).await;
        assert_eq!(out["error"]["code"], "prompt_blocked");
        let out = chat(&Fake::new(200, ""), &slot(), "", &[]).await;
        assert_eq!(out["error"]["code"], "empty_response");
        let out = chat(&Fake::new(502, "<html>"), &slot(), "", &[]).await;
        assert_eq!(out["error"]["message"], "upstream error");
        // One JSON document instead of a stream.
        let whole = r#"[{"candidates":[{"content":{"parts":[{"text":"ok"}]},"finishReason":"STOP"}]}]"#;
        assert_eq!(chat(&Fake::new(200, whole), &slot(), "", &[]).await["text"], "ok");
    }

    #[tokio::test]
    async fn nothing_is_sent_without_a_login_an_exit_or_a_valid_model() {
        let fake = Fake::new(200, STREAM);
        let mut vm = slot();
        vm["open_agy"]["auth_state"] = json!("reauth_required");
        assert_eq!(chat(&fake, &vm, "", &[]).await["error"]["code"], "no_credential");
        let mut vm = slot();
        vm["proxy"] = Value::Null;
        assert_eq!(chat(&fake, &vm, "", &[]).await["error"]["code"], "proxy_required");
        // Records carrying only top-level `proxy_id` are accepted just like scheduling/config.
        let mut vm_proxy_id_only = slot();
        vm_proxy_id_only["proxy"] = Value::Null;
        vm_proxy_id_only["proxy_id"] = json!("px-legacy-1");
        assert_eq!(chat(&fake, &vm_proxy_id_only, "", &[]).await["ok"], true);
        let out = chat(&fake, &slot(), "../v1/messages?x=", &[]).await;
        assert_eq!(out["error"]["code"], "model_not_supported");
        assert_eq!(fake.sent.lock().unwrap().len(), 1);
        let mut vm = slot();
        vm["open_agy"]["models"] = json!([]);
        assert_eq!(chat(&fake, &vm, "", &[]).await["model"], FALLBACK_MODEL);
        assert_eq!(chat(&fake, &vm, "models/gemini-3-pro", &[]).await["model"], "gemini-3-pro");
    }
}
