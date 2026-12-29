mod common;

use agy_kernel::{
    fingerprint::{derive_hostname, derive_installation_id, derive_machine_id},
    isolation::{build_child_env, inspect_account_credential},
    server::{self, ServerState},
};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
    time::Duration,
};
use tower::ServiceExt;

use common::*;

fn b64url(raw: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

// Scenario 1: Health auth (missing, wrong, conflicting dual headers, valid) + real probed capabilities.
#[tokio::test]
async fn scenario_1_health_auth_and_probed_capabilities() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    state.probe_agy_capabilities().await;
    let app = server::router(state);

    let missing = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

    let conflict = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/health")
                .header("x-kin-internal-token", TOKEN)
                .header("x-internal-token", "other-token-999999")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::UNAUTHORIZED);

    let good = app
        .oneshot(
            Request::builder()
                .uri("/internal/health")
                .header("x-kin-internal-token", TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(good.status(), StatusCode::OK);
    let val: Value =
        serde_json::from_slice(&good.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(val["engine"], "open_agy");
    assert_eq!(val["agy_version"], "1.6.4");
    assert_eq!(val["agy_version_compatible"], true);
    assert_eq!(val["credential_ready"], true);
    assert_eq!(val["protocol_capabilities"]["mcp_http_tools_v1"], true);
    assert_eq!(val["protocol_capabilities"]["acp_custom_agent_v1"], false);
    assert_eq!(val["protocol_capabilities"]["provider_result_v2"], true);
}

// Scenario 2: Live streaming SSE text + thinking + finishReason + kin_provider_result (with & without usage).
#[tokio::test]
async fn scenario_2_streaming_sse_thinking_and_usage() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    let (status, sse) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({
            "request_id": "req-1",
            "stream": true,
            "conversation_id": "conv-1",
            "body": {"model": "gemini-4-neon", "contents": [{"role": "user", "parts": [{"text": "hello world"}]}]}
        }),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(sse.contains("\"thought\":true"));
    assert!(sse.contains("step-1-thought"));
    assert!(sse.contains("reply:turn=1:img=False:hello world"));
    assert!(sse.contains("\"finishReason\":\"STOP\""));
    assert!(sse.contains("event: kin_provider_result"));
    assert!(sse.contains("\"usage_complete\":true"));
    assert!(sse.contains("\"input_tokens\":15"));

    // Follow-up turn on same conversation reuses the warm ACP session (turn_count == 2)!
    let (status2, sse2) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({
            "request_id": "req-2",
            "stream": true,
            "conversation_id": "conv-1",
            "body": {"model": "gemini-4-neon", "contents": [
                {"role": "user", "parts": [{"text": "hello world"}]},
                model_message(&sse),
                {"role": "user", "parts": [{"text": "second turn"}]}
            ]}
        }),
        &[],
    )
    .await;
    assert_eq!(status2, StatusCode::OK);
    assert!(sse2.contains("reply:turn=2:img=False:second turn"));

    // Honest usage_complete: false when ACP emits no usage.
    let (status3, sse3) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({
            "request_id": "req-3",
            "stream": true,
            "conversation_id": "conv-no-usage",
            "body": {"model": "gemini-4-neon", "contents": [{"role": "user", "parts": [{"text": "MODE:NO_USAGE"}]}]}
        }),
        &[],
    )
    .await;
    assert_eq!(status3, StatusCode::OK);
    assert!(sse3.contains("hello-no-usage"));
    assert!(sse3.contains("\"usage_complete\":false"));

    // Empty upstream response fails closed as 502 empty_upstream_stream.
    let (status4, err4) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({
            "request_id": "req-4",
            "stream": true,
            "conversation_id": "conv-empty",
            "body": {"model": "gemini-4-neon", "contents": [{"role": "user", "parts": [{"text": "MODE:EMPTY"}]}]}
        }),
        &[],
    )
    .await;
    assert_eq!(status4, StatusCode::BAD_GATEWAY);
    assert!(err4.contains("empty_upstream_stream"));

    state.accounts.shutdown_all().await;
}

// Scenario 3: Multimodal inlineData image passes; invalid MIME fails closed 400.
#[tokio::test]
async fn scenario_3_multimodal_valid_and_invalid_mime() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    let (ok_status, sse) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({
            "request_id": "req-img-ok",
            "stream": true,
            "conversation_id": "conv-img",
            "body": {"model": "gemini-4-neon", "contents": [{"role": "user", "parts": [
                {"text": "describe"},
                {"inlineData": {"mimeType": "image/png", "data": "aGVsbG8="}}
            ]}]}
        }),
        &[],
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK);
    assert!(sse.contains("img=True"));

    let (bad_status, bad_body) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({
            "request_id": "req-img-bad",
            "stream": true,
            "conversation_id": "conv-img-bad",
            "body": {"model": "gemini-4-neon", "contents": [{"role": "user", "parts": [
                {"inlineData": {"mimeType": "image/svg+xml", "data": "aGVsbG8="}}
            ]}]}
        }),
        &[],
    )
    .await;
    assert_eq!(bad_status, StatusCode::BAD_REQUEST);
    assert!(bad_body.contains("gemini_invalid_request"));

    state.accounts.shutdown_all().await;
}

// Scenario 4: Full 2-turn HTTP MCP tool suspend -> functionCall SSE -> functionResponse resume
// + anti-replay 409 + cross-account isolation + tool_choice=none + zero MCP URL leak in prompt!
#[tokio::test]
async fn scenario_4_http_mcp_tool_continuation_antireplay_and_isolation() {
    let fx = TestFixture::new(&["acct1", "acct2"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    let tools = json!([{
        "functionDeclarations": [{
            "name": "fs.read / file",
            "description": "Read a file",
            "parameters": {
                "oneOf": [
                    {"type": "object", "properties": {"path": {"type": "string"}, "a": {"type": "number"}}, "required": ["path"]},
                    {"type": "object", "properties": {"path": {"type": "string"}, "b": {"type": "boolean"}}, "required": ["path"]}
                ]
            }
        }]
    }]);

    // Turn 1: triggers MCP tools/call, returns functionCall SSE + awaiting_tool_results: true
    let (s1, sse1) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({
            "request_id": "req-tool-1",
            "stream": true,
            "conversation_id": "conv-tool",
            "body": {
                "model": "gemini-4-neon",
                "tools": tools,
                "contents": [{"role": "user", "parts": [{"text": "MODE:TOOL_CALL"}]}]
            }
        }),
        &[],
    )
    .await;
    assert_eq!(s1, StatusCode::OK, "turn 1 failed: {sse1}");
    assert!(
        sse1.contains("\"finishReason\":\"STOP\""),
        "tool-call turn 1 must emit terminal finishReason: {sse1}"
    );
    assert!(
        sse1.contains("\"awaiting_tool_results\":true"),
        "sse1: {sse1}"
    );
    assert!(
        sse1.contains("\"name\":\"fs.read / file\""),
        "original name must be restored: {sse1}"
    );

    // Extract call_id from functionCall SSE frame
    let call_id = sse1
        .lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .filter_map(|d| serde_json::from_str::<Value>(d).ok())
        .find_map(|v| {
            v["candidates"][0]["content"]["parts"][0]["functionCall"]["id"]
                .as_str()
                .map(str::to_owned)
        })
        .expect("call_id in functionCall SSE");

    // Cross-account attempt on acct2 with acct1's call_id MUST be rejected (409)!
    let (s_cross, _) = post_json(
        &app,
        "/internal/v1/accounts/acct2/messages",
        json!({
            "request_id": "req-tool-cross",
            "stream": true,
            "conversation_id": "conv-tool",
            "body": {
                "model": "gemini-4-neon",
                "contents": [{"role": "user", "parts": [{"functionResponse": {"id": call_id, "name": "fs.read / file", "response": {"content": "stolen"}}}]}]
            }
        }),
        &[],
    )
    .await;
    assert_eq!(s_cross, StatusCode::CONFLICT);

    // Turn 2 on acct1: wakes parked MCP bridge with functionResponse -> model completes!
    let (s2, sse2) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({
            "request_id": "req-tool-2",
            "stream": true,
            "conversation_id": "conv-tool",
            "body": {
                "model": "gemini-4-neon",
                "contents": [{"role": "user", "parts": [{"functionResponse": {"id": call_id, "name": "fs.read / file", "response": {"text": "secret-42"}}}]}]
            }
        }),
        &[],
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "turn 2 failed: {sse2}");
    assert!(sse2.contains("TOOL_ANSWER:"), "sse2: {sse2}");
    assert!(sse2.contains("secret-42"), "sse2: {sse2}");
    assert!(sse2.contains("\"awaiting_tool_results\":false"));

    // Anti-replay: re-sending same call_id MUST fail with 409 gemini_session_conflict!
    let (s_replay, body_replay) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({
            "request_id": "req-tool-replay",
            "stream": true,
            "conversation_id": "conv-tool",
            "body": {
                "model": "gemini-4-neon",
                "contents": [{"role": "user", "parts": [{"functionResponse": {"id": call_id, "name": "fs.read / file", "response": {"text": "again"}}}]}]
            }
        }),
        &[],
    )
    .await;
    assert_eq!(s_replay, StatusCode::CONFLICT);
    assert!(body_replay.contains("replayed"));

    // tool_choice=none: tools remain offered to preserve prefix cache, but MCP returns error to model and client never sees functionCall!
    let (s_none, sse_none) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({
            "request_id": "req-tool-none",
            "stream": true,
            "conversation_id": "conv-tool-none",
            "body": {
                "model": "gemini-4-neon",
                "tools": tools,
                "tool_choice": "none",
                "contents": [{"role": "user", "parts": [{"text": "MODE:TOOL_CALL"}]}]
            }
        }),
        &[],
    )
    .await;
    assert_eq!(
        s_none,
        StatusCode::OK,
        "tool_choice=none failed: {sse_none}"
    );
    assert!(!sse_none.contains("functionCall"));
    assert!(sse_none.contains("TOOL_DENIED:"));

    state.accounts.shutdown_all().await;
}

// Scenario 5 & 6: Concurrent same-conversation 409 (sibling survives) + real /cancel ACK + Session-Reset!
#[tokio::test]
async fn scenario_5_and_6_conflict_cancel_and_session_reset() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    // Start slow turn on conv-race and await its committed HTTP 200 headers deterministically!
    let app_slow = app.clone();
    let (committed_tx, committed_rx) = tokio::sync::oneshot::channel::<StatusCode>();
    let slow_task = tokio::spawn(async move {
        let resp = app_slow
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/v1/accounts/acct1/messages")
                    .header("x-kin-internal-token", TOKEN)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "request_id": "req-slow-1",
                            "stream": true,
                            "conversation_id": "conv-race",
                            "body": {"model": "gemini-4-neon", "contents": [{"role": "user", "parts": [{"text": "MODE:SLOW"}]}]}
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let _ = committed_tx.send(status);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    });

    // Wait deterministically until slow_task has committed HTTP 200 live SSE headers.
    let committed_status = tokio::time::timeout(Duration::from_secs(5), committed_rx)
        .await
        .expect("slow turn should commit first byte promptly")
        .unwrap();
    assert_eq!(committed_status, StatusCode::OK);

    // Concurrent same-conversation request MUST get 409 gemini_session_conflict!
    let (s_conflict, body_conflict) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({
            "request_id": "req-slow-2",
            "stream": true,
            "conversation_id": "conv-race",
            "body": {"model": "gemini-4-neon", "contents": [{"role": "user", "parts": [{"text": "bump"}]}]}
        }),
        &[],
    )
    .await;
    assert_eq!(s_conflict, StatusCode::CONFLICT);
    assert!(body_conflict.contains("gemini_session_conflict"));

    // Real cancel MUST acknowledge {"cancelled": true} and terminate the slow process!
    let (s_cancel, body_cancel) = post_json(
        &app,
        "/internal/v1/accounts/acct1/cancel",
        json!({"request_id": "req-slow-1"}),
        &[],
    )
    .await;
    assert_eq!(s_cancel, StatusCode::OK);
    let cancel_json: Value = serde_json::from_str(&body_cancel).unwrap();
    assert_eq!(cancel_json["cancelled"], true);

    let (slow_status, slow_sse) = tokio::time::timeout(Duration::from_secs(5), slow_task)
        .await
        .expect("cancelled turn finishes quickly")
        .unwrap();
    assert_eq!(slow_status, StatusCode::OK);
    assert!(slow_sse.contains("partial_output_nonretryable"));

    // Session-Reset starts a fresh ACP session (turn_count resets to 1).
    let (s_reset, sse_reset) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({
            "request_id": "req-after-reset",
            "stream": true,
            "conversation_id": "conv-race",
            "body": {"model": "gemini-4-neon", "contents": [{"role": "user", "parts": [{"text": "fresh"}]}]}
        }),
        &[("x-craggemini-session-reset", "1")],
    )
    .await;
    assert_eq!(s_reset, StatusCode::OK);
    assert!(sse_reset.contains("reply:turn=1"));

    state.accounts.shutdown_all().await;
}

// Scenario 7: FIFO EligibilityDiagnostic extraction + Google validation_url allowlist.
#[tokio::test]
async fn scenario_7_fifo_eligibility_diagnostics() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    let (s_loc, b_loc) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({"request_id":"r-loc","stream":true,"conversation_id":"c-loc","body":{"model":"m","contents":[{"role":"user","parts":[{"text":"MODE:FIFO_LOC"}]}]}}),
        &[],
    )
    .await;
    assert_eq!(s_loc, StatusCode::FORBIDDEN);
    assert!(b_loc.contains("gemini_location_unsupported"));

    let (s_vg, b_vg) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({"request_id":"r-vg","stream":true,"conversation_id":"c-vg","body":{"model":"m","contents":[{"role":"user","parts":[{"text":"MODE:FIFO_VERIFY_GOOD"}]}]}}),
        &[],
    )
    .await;
    assert_eq!(s_vg, StatusCode::FORBIDDEN);
    let vg: Value = serde_json::from_str(&b_vg).unwrap();
    assert_eq!(vg["error"]["code"], "gemini_account_verification_required");
    assert_eq!(
        vg["error"]["details"]["validation_url"],
        "https://accounts.google.com/signin/v2/challenge"
    );

    let (s_ve, b_ve) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({"request_id":"r-ve","stream":true,"conversation_id":"c-ve","body":{"model":"m","contents":[{"role":"user","parts":[{"text":"MODE:FIFO_VERIFY_EVIL"}]}]}}),
        &[],
    )
    .await;
    assert_eq!(s_ve, StatusCode::FORBIDDEN);
    let ve: Value = serde_json::from_str(&b_ve).unwrap();
    assert_eq!(ve["error"]["code"], "gemini_account_verification_required");
    assert!(ve["error"].get("details").is_none());

    let (s_in, b_in) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({"request_id":"r-in","stream":true,"conversation_id":"c-in","body":{"model":"m","contents":[{"role":"user","parts":[{"text":"MODE:FIFO_INELIGIBLE"}]}]}}),
        &[],
    )
    .await;
    assert_eq!(s_in, StatusCode::FORBIDDEN);
    assert!(b_in.contains("gemini_account_ineligible"));

    state.accounts.shutdown_all().await;
}

// Scenario 8: Mid-stream crash after visible output emits partial_output_nonretryable, NEVER fake STOP.
#[tokio::test]
async fn scenario_8_post_commit_crash_emits_partial_output_nonretryable() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    let (status, sse) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({"request_id":"r-crash","stream":true,"conversation_id":"c-crash","body":{"model":"m","contents":[{"role":"user","parts":[{"text":"MODE:PARTIAL_CRASH"}]}]}}),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(sse.contains("partial-before-crash") || sse.contains("thinking..."));
    assert!(sse.contains("partial_output_nonretryable"));
    assert!(!sse.contains("\"finishReason\":\"STOP\""));

    state.accounts.shutdown_all().await;
}

// Scenario 9: Negative isolation & security tests (symlink cred, group-writable cred, existing socket,
// missing proxy, env scrubbing, HMAC installation_id & 32-hex machine_id & brand-free hostname).
#[tokio::test]
async fn scenario_9_isolation_security_and_fingerprint_invariants() {
    let fx = TestFixture::new(&["acct1"]);

    // 9a: Symlink credential rejected!
    let mut sym_acc = fx.config.accounts[0].clone();
    let app_dir = sym_acc.gemini_dir().join(&sym_acc.app_data_dir);
    let real_cred = app_dir.join("antigravity-oauth-token");
    let decoy = fx.root.join("decoy-token");
    fs::write(&decoy, r#"{"access_token":"decoy"}"#).unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&real_cred).unwrap();
    symlink(&decoy, &real_cred).unwrap();
    assert!(inspect_account_credential(&sym_acc).is_err());

    // 9b: Group-writable credential rejected; identity rules match gemini-host.py.
    fs::remove_file(&real_cred).unwrap();
    fs::write(&real_cred, r#"{"access_token":"tok"}"#).unwrap();
    fs::set_permissions(&real_cred, fs::Permissions::from_mode(0o660)).unwrap();
    assert!(inspect_account_credential(&sym_acc).is_err());
    fs::set_permissions(&real_cred, fs::Permissions::from_mode(0o600)).unwrap();
    // The official CLI drops host-written email hints when it refreshes the file, so an absent
    // identity is accepted while a conflicting one still fails closed.
    let bare = inspect_account_credential(&sym_acc).unwrap();
    assert!(bare.present && bare.email.is_none());
    fs::write(&real_cred, r#"{"access_token":"tok","email":"intruder@example.test"}"#).unwrap();
    let conflict = inspect_account_credential(&sym_acc).unwrap_err();
    assert_eq!(conflict.code, "gemini_oauth_required");
    // A signed id_token claim outranks a stale matching hint (payload: other@example.test).
    fs::write(
        &real_cred,
        json!({
            "principal_email": "acct1@example.test",
            "token": {"access_token": "tok", "id_token": format!("h.{}.s", b64url(r#"{"email":"other@example.test"}"#))}
        })
        .to_string(),
    )
    .unwrap();
    assert!(inspect_account_credential(&sym_acc).is_err());
    // Restore matching email for subsequent turn check.
    fs::write(
        &real_cred,
        r#"{"access_token":"tok-acct1","email":"acct1@example.test"}"#,
    )
    .unwrap();
    fs::set_permissions(&real_cred, fs::Permissions::from_mode(0o600)).unwrap();

    // 9c: Missing proxy when oauth_proxy_required && !netns_transparent_egress fails closed!
    sym_acc.netns_transparent_egress = false;
    sym_acc.oauth_proxy_required = true;
    sym_acc.proxy_url = None;
    assert!(sym_acc.validate().is_err());

    // 9d: Refusing to replace existing socket!
    let existing_sock = fx.config.socket_path.clone().unwrap();
    fs::write(&existing_sock, b"existing").unwrap();
    let err = server::serve(fx.config.clone()).await.unwrap_err();
    assert!(err.message.contains("existing kernel socket"));
    fs::remove_file(&existing_sock).unwrap();

    // 9e: Child env scrubbing verified in real child process + installation_id seeded on disk!
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    let (s_env, sse_env) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({"request_id":"r-env","stream":true,"conversation_id":"c-env","body":{"model":"m","contents":[{"role":"user","parts":[{"text":"MODE:ENV_CHECK"}]}]}}),
        &[],
    )
    .await;
    assert_eq!(s_env, StatusCode::OK);
    assert!(
        sse_env.contains("ENV:ssh=True;dbus=False;gkey=False;proxy=False"),
        "unexpected env in child: {sse_env}"
    );
    let inst_file = app_dir.join("installation_id");
    assert!(inst_file.is_file());
    let inst_text = fs::read_to_string(&inst_file).unwrap();
    let expected_inst = derive_installation_id(
        &hex::decode("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef").unwrap(),
        "acct1",
    );
    assert_eq!(inst_text.trim(), expected_inst);
    assert_eq!(derive_machine_id(b"0123456789abcdef", "acct1").len(), 32);
    assert!(!derive_hostname(b"0123456789abcdef", "acct1").contains("vm2api"));
    let env_map = build_child_env(&fx.config.accounts[0]);
    assert!(!env_map.contains_key("DBUS_SESSION_BUS_ADDRESS"));
    assert!(!env_map.contains_key("HTTP_PROXY"));

    state.accounts.shutdown_all().await;
}

// Scenario 10: Dynamic /scale, /proxy, /lifecycle (pause/resume/recycle/reset_circuit),
// /policy, /accounts, /responses/compact, and honest /images capability gate.
#[tokio::test]
async fn scenario_10_dynamic_controls_compact_and_images_gate() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    // /scale updates max_concurrency live and reflects in /internal/health
    let (s_scale, _) = post_json(
        &app,
        "/internal/v1/accounts/acct1/scale",
        json!({"max_concurrency": 7}),
        &[],
    )
    .await;
    assert_eq!(s_scale, StatusCode::OK);

    // /lifecycle pause rejects new turns with 503 kernel_busy
    let (s_pause, _) = post_json(
        &app,
        "/internal/v1/accounts/acct1/lifecycle",
        json!({"action": "pause"}),
        &[],
    )
    .await;
    assert_eq!(s_pause, StatusCode::OK);
    let (s_blocked, b_blocked) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({"request_id":"r-paused","stream":true,"conversation_id":"c-p","body":{"model":"m","contents":[{"role":"user","parts":[{"text":"hi"}]}]}}),
        &[],
    )
    .await;
    assert_eq!(s_blocked, StatusCode::SERVICE_UNAVAILABLE);
    assert!(b_blocked.contains("paused"));

    // Verify /internal/health reflects paused: true and max_concurrency: 7
    let health_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/internal/health")
                .header("x-kin-internal-token", TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let health_json: Value =
        serde_json::from_slice(&health_resp.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(health_json["accounts"][0]["max_concurrency"], 7);
    assert_eq!(health_json["accounts"][0]["paused"], true);

    // /lifecycle resume restores service; /responses/compact executes ephemeral turn
    let (s_resume, _) = post_json(
        &app,
        "/internal/v1/accounts/acct1/lifecycle",
        json!({"action": "resume"}),
        &[],
    )
    .await;
    assert_eq!(s_resume, StatusCode::OK);

    let (s_compact, sse_compact) = post_json(
        &app,
        "/internal/v1/accounts/acct1/responses/compact",
        json!({"request_id":"r-compact","stream":true,"conversation_id":"c-compact","body":{"model":"m","contents":[{"role":"user","parts":[{"text":"summarize"}]}]}}),
        &[],
    )
    .await;
    assert_eq!(s_compact, StatusCode::OK);
    assert!(sse_compact.contains("reply:turn=1"));

    // /images endpoints honestly fail closed until verified
    let (s_img, b_img) = post_json(
        &app,
        "/internal/v1/accounts/acct1/images/generations",
        json!({"prompt": "cat"}),
        &[],
    )
    .await;
    assert_eq!(s_img, StatusCode::BAD_REQUEST);
    assert!(b_img.contains("gemini_unsupported_turn"));

    // /proxy update recycles idle sessions; /lifecycle recycle & reset_circuit succeed
    let (s_px, _) = post_json(
        &app,
        "/internal/v1/accounts/acct1/proxy",
        json!({"proxy_id": "px-new", "proxy_url": "socks5h://127.0.0.1:1080", "proxy_sha256": "b".repeat(64)}),
        &[],
    )
    .await;
    assert_eq!(s_px, StatusCode::OK);

    let (s_rec, _) = post_json(
        &app,
        "/internal/v1/accounts/acct1/lifecycle",
        json!({"action": "recycle"}),
        &[],
    )
    .await;
    assert_eq!(s_rec, StatusCode::OK);

    // /policy PUT updates limits cleanly
    let put_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/v1/policy")
                .header("x-kin-internal-token", TOKEN)
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({"timeout_ms": 45000, "idle_timeout_ms": 20000}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_resp.status(), StatusCode::OK);

    // DELETE account drains & removes it
    let del_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/internal/v1/accounts/acct1")
                .header("x-kin-internal-token", TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::OK);

    state.accounts.shutdown_all().await;
}

// Scenario 11: Adversarial audit hardening regressions:
// - Stateless multi-turn history with prior functionResponse does not falsely trigger 409
// - Warm-session model change updates reported_model cleanly
// - config::load rejects group/world-readable kernel.json; load_from_bytes accepts stdin payload
#[tokio::test]
async fn scenario_11_audit_hardening_regressions() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    // 11a: Multi-turn stateless history containing an old functionResponse followed by a fresh
    // user message must NOT falsely trigger anti-replay or Branch A continuation 409!
    let (s_hist, sse_hist) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({
            "request_id": "req-hist-1",
            "stream": true,
            "conversation_id": "conv-hist",
            "body": {
                "model": "gemini-4-neon",
                "contents": [
                    {"role": "user", "parts": [{"text": "run tool"}]},
                    {"role": "user", "parts": [{"functionResponse": {"id": "call_old_1", "name": "lookup", "response": {"ok": true}}}]},
                    {"role": "model", "parts": [{"text": "done"}]},
                    {"role": "user", "parts": [{"text": "follow up question"}]}
                ]
            }
        }),
        &[],
    )
    .await;
    assert_eq!(
        s_hist,
        StatusCode::OK,
        "stateless history failed: {sse_hist}"
    );
    assert!(sse_hist.contains("follow up question"));

    // 11b: Warm session model switch on same conversation succeeds and reports the new model.
    let (s_switch, sse_switch) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        json!({
            "request_id": "req-hist-2",
            "stream": true,
            "conversation_id": "conv-hist",
            "body": {
                "model": "gemini-4-pro",
                "contents": [{"role": "user", "parts": [{"text": "switched model"}]}]
            }
        }),
        &[],
    )
    .await;
    assert_eq!(
        s_switch,
        StatusCode::OK,
        "model switch failed: {sse_switch}"
    );
    assert!(sse_switch.contains("\"reported_model\":\"gemini-4-pro\""));

    // 11c: config::load rejects world/group-readable/writable kernel.json (0644),
    // while accepting 0600 and load_from_bytes (--config-stdin).
    let cfg_path = fx.root.join("perm-test-kernel.json");
    let raw_cfg = json!({
        "run_dir": fx.root.join("perm-run"),
        "agy_bin": fx.config.agy_bin,
        "internal_token": TOKEN,
        "accounts": []
    })
    .to_string();
    fs::write(&cfg_path, &raw_cfg).unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(agy_kernel::config::load(&cfg_path).is_err());
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(agy_kernel::config::load(&cfg_path).is_ok());
    assert!(agy_kernel::config::load_from_bytes(raw_cfg.as_bytes()).is_ok());

    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_h3a_parked_cap_evicts_oldest_and_preserves_newest() {
    let mut fx = TestFixture::new(&["acct1"]);
    fx.config.accounts[0].max_concurrency = 1;
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    let mut call_ids = Vec::new();
    let mut records = Vec::new();

    for index in 1..=3 {
        let conversation = format!("conv-cap-{index}");
        let mut request =
            turn_request(&format!("req-cap-{index}"), &conversation, "MODE:TOOL_CALL");
        request["body"]["tools"] = client_tools();
        let (status, sse) =
            post_json(&app, "/internal/v1/accounts/acct1/messages", request, &[]).await;
        assert_eq!(status, StatusCode::OK, "{sse}");
        assert!(sse.contains("\"awaiting_tool_results\":true"), "{sse}");
        let call_id = sse_data(&sse)
            .find_map(|value| {
                value["candidates"][0]["content"]["parts"][0]["functionCall"]["id"]
                    .as_str()
                    .map(str::to_owned)
            })
            .expect("parked turn must expose a functionCall id");
        call_ids.push(call_id);
        records.push(mock_record(&fx, ".mock-tool.json"));
        let health = health_json(&app).await;
        assert_eq!(health["pool"]["active_slots"], 0);
        assert_eq!(health["pool"]["parked_continuations"], index.min(2));
        assert_eq!(health["accounts"][0]["parked_continuations"], index.min(2));
    }
    assert_mock_stopped(&records[0]).await;

    let (evicted_status, evicted_body) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        continuation_request("req-cap-evicted", "conv-cap-1", &call_ids[0]),
        &[],
    )
    .await;
    assert_eq!(evicted_status, StatusCode::CONFLICT, "{evicted_body}");
    assert!(evicted_body.contains("no suspended tool continuation"));

    let (resumed_status, resumed_body) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        continuation_request("req-cap-resume", "conv-cap-3", &call_ids[2]),
        &[],
    )
    .await;
    assert_eq!(resumed_status, StatusCode::OK, "{resumed_body}");
    assert!(resumed_body.contains("TOOL_ANSWER:"));
    assert!(resumed_body.contains("resumed-cleanly"));
    assert!(resumed_body.contains("\"awaiting_tool_results\":false"));
    wait_for_pool_counts(&app, 0, 1).await;

    state.accounts.shutdown_all().await;
    for record in &records {
        assert_mock_stopped(record).await;
    }
}

#[tokio::test]
async fn audit_h3b_phase2_disconnect_aborts_instead_of_parking() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    let mut request = turn_request("req-disconnect", "conv-disconnect", "MODE:TEXT_THEN_TOOL");
    request["body"]["tools"] = client_tools();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/v1/accounts/acct1/messages")
                .header("x-kin-internal-token", TOKEN)
                .header("content-type", "application/json")
                .body(Body::from(request.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let first = tokio::time::timeout(Duration::from_secs(3), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert!(String::from_utf8_lossy(&first).contains("phase2-before-tool"));
    drop(body);

    wait_for_pool_counts(&app, 0, 0).await;
    // The disconnect is noticed while the model is still silent, before it reaches tools/call.
    assert_mock_stopped(&mock_record(&fx, ".mock-turn.json")).await;
    assert!(!fx.config.accounts[0].work_dir.join(".mock-tool.json").exists());
    let health = health_json(&app).await;
    assert_eq!(health["pool"]["parked_continuations"], 0);
    assert_eq!(health["accounts"][0]["live_sessions"], 0);
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_m7_oversized_stdout_line_preserves_following_messages() {
    let mut fx = TestFixture::new(&["acct1"]);
    fx.config.first_byte_timeout_ms = 1_000;
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    let (status, sse) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        turn_request("req-oversized", "conv-oversized", "MODE:OVERSIZED_LINE"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sse}");
    assert!(sse.contains("after-oversized-line"), "{sse}");
    assert!(sse.contains("\"finishReason\":\"STOP\""), "{sse}");
    assert!(sse.len() < 4096, "oversized event must be discarded");
    wait_for_pool_counts(&app, 0, 0).await;
    let record = mock_record(&fx, ".mock-turn.json");
    state.accounts.shutdown_all().await;
    assert_mock_stopped(&record).await;
}

#[tokio::test]
async fn audit_m7_event_and_response_limits_reject_precommit_output() {
    for (max_event_bytes, max_response_bytes) in [(512, 4096), (4096, 512)] {
        let mut fx = TestFixture::new(&["acct1"]);
        fx.config.max_event_bytes = max_event_bytes;
        fx.config.max_response_bytes = max_response_bytes;
        let state = ServerState::new(fx.config.clone());
        let app = server::router(state.clone());
        let (status, body) = post_json(
            &app,
            "/internal/v1/accounts/acct1/messages",
            turn_request("req-large", "conv-large", "MODE:LARGE_EVENT"),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        assert!(body.contains("gemini_inference_invalid_output"), "{body}");
        assert!(!body.contains("large-event:"));
        wait_for_pool_counts(&app, 0, 0).await;
        assert_mock_stopped(&mock_record(&fx, ".mock-turn.json")).await;
        state.accounts.shutdown_all().await;
    }
}

#[tokio::test]
async fn audit_m7_cumulative_response_limit_terminates_postcommit_output() {
    let mut fx = TestFixture::new(&["acct1"]);
    fx.config.max_event_bytes = 4096;
    fx.config.max_response_bytes = 512;
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    let (status, sse) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        turn_request("req-cumulative", "conv-cumulative", "MODE:BOUNDED_CHUNKS"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sse}");
    assert!(sse.contains("bounded-start"));
    assert!(sse.contains("bounded-chunk-0"));
    assert!(sse.contains("partial_output_nonretryable"), "{sse}");
    assert!(!sse.contains("\"finishReason\":\"STOP\""));
    let visible_bytes: usize = sse
        .split_inclusive("\n\n")
        .filter(|frame| frame.starts_with("data: "))
        .map(str::len)
        .sum();
    assert!(visible_bytes <= 512, "emitted {visible_bytes} bytes");
    wait_for_pool_counts(&app, 0, 0).await;
    assert_mock_stopped(&mock_record(&fx, ".mock-turn.json")).await;
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_m7_total_timeout_fires_while_chunks_reset_idle_timeout() {
    let mut fx = TestFixture::new(&["acct1"]);
    fx.config.idle_timeout_ms = 200;
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    let first = turn_request("req-warm-timeout", "conv-total-timeout", "MODE:NO_USAGE");
    let (warm_status, warm_sse) = post_json(&app, ACCT1, first.clone(), &[]).await;
    assert_eq!(warm_status, StatusCode::OK, "{warm_sse}");
    wait_for_pool_counts(&app, 0, 0).await;
    // Exclude interpreter startup from the deliberately short streaming deadline.
    let policy = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/v1/policy")
                .header("x-kin-internal-token", TOKEN)
                .header("content-type", "application/json")
                .body(Body::from(json!({"timeout_ms": 250}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(policy.status(), StatusCode::OK);
    let started = std::time::Instant::now();
    let (status, sse) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        next_turn(&first, &warm_sse, "req-total-timeout", "MODE:TOTAL_TIMEOUT"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sse}");
    assert!(sse.contains("timeout-tick-0"));
    assert!(
        sse.contains("timeout-tick-1"),
        "idle timeout must reset on chunks: {sse}"
    );
    assert!(sse.contains("partial_output_nonretryable"), "{sse}");
    assert!(!sse.contains("\"finishReason\":\"STOP\""));
    assert!(started.elapsed() < Duration::from_secs(2));
    wait_for_pool_counts(&app, 0, 0).await;
    assert_mock_stopped(&mock_record(&fx, ".mock-turn.json")).await;
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_l7_duplicate_inflight_request_id_conflicts_without_losing_cancel() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/v1/accounts/acct1/messages")
                .header("x-kin-internal-token", TOKEN)
                .header("content-type", "application/json")
                .body(Body::from(
                    turn_request("dup-req-1", "conv-a", "MODE:SLOW").to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let record = mock_record(&fx, ".mock-turn.json");
    let (duplicate_status, duplicate_body) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        turn_request("dup-req-1", "conv-b", "duplicate"),
        &[],
    )
    .await;
    assert_eq!(duplicate_status, StatusCode::CONFLICT, "{duplicate_body}");
    assert!(duplicate_body.contains("duplicate active request_id"));
    assert_eq!(health_json(&app).await["pool"]["active_slots"], 1);

    let (cancel_status, cancel_body) = post_json(
        &app,
        "/internal/v1/accounts/acct1/cancel",
        json!({"request_id": "dup-req-1"}),
        &[],
    )
    .await;
    assert_eq!(cancel_status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&cancel_body).unwrap()["cancelled"],
        true
    );
    let body = tokio::time::timeout(Duration::from_secs(3), response.into_body().collect())
        .await
        .unwrap()
        .unwrap()
        .to_bytes();
    let sse = String::from_utf8_lossy(&body);
    assert!(sse.contains("slow-start"));
    assert!(sse.contains("partial_output_nonretryable"));
    wait_for_pool_counts(&app, 0, 0).await;
    assert_mock_stopped(&record).await;

    let (retry_status, retry_sse) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        turn_request("dup-req-1", "conv-b", "after-cancel"),
        &[],
    )
    .await;
    assert_eq!(retry_status, StatusCode::OK, "{retry_sse}");
    assert!(retry_sse.contains("after-cancel"));
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_h1_h2_live_permission_callback_rejects_spoof_and_selects_allow_once() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    for (mode, expected) in [
        (
            "MODE:PERMISSION_SPOOF",
            // `cancelled` would tell agy the whole prompt turn was cancelled.
            json!({"outcome": {"outcome": "selected", "optionId": "reject_once"}}),
        ),
        (
            "MODE:PERMISSION_BRIDGED",
            json!({"outcome": {"outcome": "selected", "optionId": "allow_once"}}),
        ),
    ] {
        let mut request = turn_request(mode, mode, mode);
        request["body"]["tools"] = client_tools();
        let (status, sse) =
            post_json(&app, "/internal/v1/accounts/acct1/messages", request, &[]).await;
        assert_eq!(status, StatusCode::OK, "{mode}: {sse}");
        let result = sse_data(&sse)
            .find_map(|value| {
                value["candidates"][0]["content"]["parts"][0]["text"]
                    .as_str()?
                    .strip_prefix("permission-result:")
                    .map(|text| serde_json::from_str::<Value>(text).unwrap())
            })
            .expect("mock must echo the live ACP permission reply");
        assert_eq!(result, expected, "{mode}");
        assert!(!sse.contains("allow_always"), "{sse}");
        assert!(sse.contains("\"finishReason\":\"STOP\""));
    }
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_r2_n1_n3_n4_n5_n6_regressions() {
    // N1: Host default timeout_ms == 0 (unlimited) validates and PUT /policy preserves 0.
    let mut fx = TestFixture::new(&["acct1"]);
    fx.config.timeout_ms = 0;
    fx.config.validate().expect("timeout_ms=0 must be accepted");
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    let put_zero = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/v1/policy")
                .header("x-kin-internal-token", TOKEN)
                .header("content-type", "application/json")
                .body(Body::from(json!({"timeout_ms": 0}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_zero.status(), StatusCode::OK);
    assert_eq!(state.config.lock().await.timeout_ms, 0);

    // N3: Credential containing ONLY `principal_email` (real gemini-host.py shape) passes expected_email!
    let app_dir = fx.config.accounts[0]
        .gemini_dir()
        .join(&fx.config.accounts[0].app_data_dir);
    let cred_path = app_dir.join("antigravity-oauth-token");
    fs::write(
        &cred_path,
        json!({
            "principal_email": "acct1@example.test",
            "token": {"access_token": "tok-principal-1"}
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600)).unwrap();
    let inspected = inspect_account_credential(&fx.config.accounts[0]).unwrap();
    assert!(inspected.present);
    assert_eq!(inspected.email.as_deref(), Some("acct1@example.test"));

    // N4: Changing systemInstruction after warm session expires must NOT resume stale ACP session.
    let mut sys1 = turn_request("req-sys-1", "conv-sys", "hello-sys-1");
    sys1["body"]["systemInstruction"] = json!({"parts": [{"text": "SYS-ONE"}]});
    let (s1, sse1) = post_json(&app, "/internal/v1/accounts/acct1/messages", sys1, &[]).await;
    assert_eq!(s1, StatusCode::OK, "{sse1}");
    assert!(sse1.contains("reply:turn=1:"));
    // Drop warm session while keeping known_acp_sessions populated (simulating warm TTL expiry).
    let pool = state.accounts.get("acct1").unwrap();
    let _ = pool.take_warm_session(&agy_kernel::fingerprint::scoped_conversation_key(
        &fx.config.accounts[0],
        "conv-sys",
        0,
    ))
    .await;
    let mut sys2 = turn_request("req-sys-2", "conv-sys", "hello-sys-2");
    sys2["body"]["systemInstruction"] = json!({"parts": [{"text": "SYS-TWO"}]});
    let (s2, sse2) = post_json(&app, "/internal/v1/accounts/acct1/messages", sys2, &[]).await;
    assert_eq!(s2, StatusCode::OK, "{sse2}");
    // Fresh session/new means turn=1 (not resumed warm turn=2!).
    assert!(sse2.contains("reply:turn=1:"), "stale session resumed: {sse2}");

    // N5: Pre-commit HTTP disconnect (dropping infer future before first byte) cleans up active_key & child!
    let wait_record_path = fx.config.accounts[0].work_dir.join(".mock-wait.json");
    let _ = fs::remove_file(&wait_record_path);
    let mut pre_drop_req = turn_request("req-n5-drop", "conv-n5", "MODE:WAIT_ONLY");
    pre_drop_req["gateway_policy"] = json!({"first_byte_timeout_ms": 5000});
    let app_clone = app.clone();
    let drop_task = tokio::spawn(async move {
        let _ = post_json(
            &app_clone,
            "/internal/v1/accounts/acct1/messages",
            pre_drop_req,
            &[],
        )
        .await;
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while !wait_record_path.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("mock WAIT_ONLY child must start");
    let record = mock_record(&fx, ".mock-wait.json");
    drop_task.abort();
    let _ = drop_task.await;
    wait_for_pool_counts(&app, 0, 0).await;
    assert_mock_stopped(&record).await;
    // Reusing the exact same request_id immediately succeeds (no leaked active_key 409!).
    let (s_reuse, sse_reuse) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        turn_request("req-n5-drop", "conv-n5-retry", "after-precommit-drop"),
        &[],
    )
    .await;
    assert_eq!(s_reuse, StatusCode::OK, "{sse_reuse}");

    // N6: Slow client tool lasting longer than idle_timeout_ms still resumes cleanly while parked!
    let mut tool_req = turn_request("req-n6-1", "conv-n6", "MODE:TOOL_CALL");
    tool_req["gateway_policy"] = json!({"stream_idle_timeout_ms": 300});
    tool_req["body"]["tools"] = client_tools();
    let (st1, sse_t1) =
        post_json(&app, "/internal/v1/accounts/acct1/messages", tool_req, &[]).await;
    assert_eq!(st1, StatusCode::OK, "{sse_t1}");
    let call_id = sse_data(&sse_t1)
        .find_map(|v| {
            v["candidates"][0]["content"]["parts"][0]["functionCall"]["id"]
                .as_str()
                .map(str::to_owned)
        })
        .expect("call_id in functionCall SSE");
    // Sleep 700ms (> 300ms idle_timeout_ms, < 5000ms mcp_tool_timeout_ms).
    tokio::time::sleep(Duration::from_millis(700)).await;
    let cont_req = continuation_request("req-n6-2", "conv-n6", &call_id);
    let (st2, sse_t2) =
        post_json(&app, "/internal/v1/accounts/acct1/messages", cont_req, &[]).await;
    assert_eq!(st2, StatusCode::OK, "slow tool should outlive idle_timeout: {sse_t2}");
    assert!(sse_t2.contains("TOOL_ANSWER:"), "{sse_t2}");

    // M1 residual: explicit session/set_model rejection fails closed with 404 (never lies 200).
    let mut bad_model_req = turn_request("req-bad-model", "conv-bad-model", "hello");
    bad_model_req["body"]["model"] = json!("rejected-model");
    let (s_bad_model, body_bad_model) =
        post_json(&app, "/internal/v1/accounts/acct1/messages", bad_model_req, &[]).await;
    assert_eq!(s_bad_model, StatusCode::NOT_FOUND, "{body_bad_model}");
    assert!(body_bad_model.contains("gemini_model_unavailable"));

    // Oversized final JSON-RPC response fails fast (does not hang until 5s idle_timeout).
    let started = std::time::Instant::now();
    let (s_over_resp, body_over_resp) = post_json(
        &app,
        "/internal/v1/accounts/acct1/messages",
        turn_request("req-over-resp", "conv-over-resp", "MODE:OVERSIZED_RESPONSE"),
        &[],
    )
    .await;
    assert_eq!(s_over_resp, StatusCode::SERVICE_UNAVAILABLE, "{body_over_resp}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "oversized final response must fail fast, took {:?}",
        started.elapsed()
    );

    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_r3_acp_agent_requests_are_always_answered() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    let (status, sse) = post_json(
        &app,
        ACCT1,
        turn_request("r3-collide", "r3-collide", "MODE:R3_ID_COLLISION"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sse}");
    assert!(text_of(&sse).contains("collision-reply:"), "{sse}");
    assert!(text_of(&sse).contains("\"optionId\": \"no\""), "{sse}");

    let started = std::time::Instant::now();
    let (status, sse) = post_json(
        &app,
        ACCT1,
        turn_request("r3-unknown", "r3-unknown", "MODE:R3_UNKNOWN_REQUEST"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sse}");
    assert_eq!(text_of(&sse), "unknown-reply:q1:-32601");
    assert!(started.elapsed() < Duration::from_secs(3));
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_r3_output_never_leaks_across_turns_or_roles() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    let late = turn_request("r3-late-1", "r3-late", "MODE:R3_LATE_UPDATE");
    let (_, first) = post_json(&app, ACCT1, late.clone(), &[]).await;
    assert_eq!(text_of(&first), "first-turn");
    tokio::time::sleep(Duration::from_millis(150)).await;
    let second = next_turn(&late, &first, "r3-late-2", "next");
    let (status, second) = post_json(&app, ACCT1, second, &[]).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert!(second.contains("reply:turn=2"), "must reuse the warm session: {second}");
    assert!(!second.contains("STALE-OUTPUT"), "{second}");

    let (_, echoed) = post_json(
        &app,
        ACCT1,
        turn_request("r3-echo", "r3-echo", "MODE:R3_ECHO_USER"),
        &[],
    )
    .await;
    assert_eq!(text_of(&echoed), "model-output");

    let (_, cancelled) = post_json(
        &app,
        ACCT1,
        turn_request("r3-cancelled", "r3-cancelled", "MODE:R3_CANCELLED"),
        &[],
    )
    .await;
    assert!(cancelled.contains("partial_output_nonretryable"), "{cancelled}");
    assert!(!cancelled.contains("finishReason"), "{cancelled}");
    state.accounts.shutdown_all().await;
}

/// agy 1.6.4 ends a failed turn with chat text + `end_turn`; that must never become HTTP 200.
#[tokio::test]
async fn audit_r3_upstream_failures_are_not_streamed_as_successful_answers() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    let (status, body) = post_json(&app, ACCT1, turn_request("n1", "n1", "MODE:R3_NOTICE"), &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("permission_denied") && body.contains("simulated"), "{body}");

    let (status, sse) = post_json(&app, ACCT1, turn_request("n2", "n2", "MODE:R3_NOTICE AFTER_TEXT"), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(sse.contains("partial_output_nonretryable"), "{sse}");
    assert!(!sse.contains("finishReason") && !sse.contains("executor error"), "{sse}");

    // Genuine model text of the same shape is delivered intact and in order.
    let (status, sse) = post_json(&app, ACCT1, turn_request("n3", "n3", "MODE:R3_NOTICE LOOKALIKE"), &[]).await;
    assert_eq!(status, StatusCode::OK, "{sse}");
    assert_eq!(text_of(&sse), "\n\u{26a0} mind the gap\nand more\n\u{26a0} final warning\n");
    assert!(sse.contains("\"finishReason\":\"STOP\""));

    let mut request = turn_request("n4", "n4", "MODE:R3_SILENT_RETRY");
    request["gateway_policy"] = json!({"first_byte_timeout_ms": 600});
    let (status, body) = post_json(&app, ACCT1, request, &[]).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(body.contains("gemini_quota_exhausted") && body.contains("slow down"), "{body}");
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_r3_child_that_stops_reading_stdin_cannot_pin_a_slot() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    let first = turn_request("r3-deaf-1", "r3-deaf", "MODE:R3_STOP_READING");
    let (status, sse) = post_json(&app, ACCT1, first.clone(), &[]).await;
    assert_eq!(status, StatusCode::OK);
    let record = mock_record(&fx, ".mock-turn.json");

    // Larger than any pipe buffer: the prompt write blocks while holding the stdin lock.
    let mut request = next_turn(&first, &sse, "r3-deaf-2", &"x".repeat(180_000));
    request["gateway_policy"] = json!({"first_byte_timeout_ms": 300});
    let started = std::time::Instant::now();
    let (status, body) = post_json(&app, ACCT1, request, &[]).await;
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "{body}");
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    wait_for_pool_counts(&app, 0, 0).await;
    assert_mock_stopped(&record).await;
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_r3_bodies_above_two_mib_reach_the_kernel() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    let mut request = turn_request("r3-big", "r3-big", "describe");
    request["body"]["contents"][0]["parts"]
        .as_array_mut()
        .unwrap()
        .push(json!({"inlineData": {"mimeType": "image/png", "data": "QUFB".repeat(768 * 1024)}}));
    let (status, sse) = post_json(&app, ACCT1, request, &[]).await;
    assert_eq!(status, StatusCode::OK, "{sse}");
    assert!(sse.contains("img=True"));

    // Above max_request_bytes (4 MiB here) the kernel answers with its own structured 413.
    let oversized = turn_request("r3-big-2", "r3-big-2", &"x".repeat(5 * 1024 * 1024));
    let (status, body) = post_json(&app, ACCT1, oversized, &[]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(body.contains("gemini_invalid_request"), "{body}");
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_r3_tool_turns_preserve_order_media_and_mcp_protocol() {
    let mut fx = TestFixture::new(&["acct1"]);
    fx.config.max_event_bytes = 4 * 1024 * 1024;
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    let mut request = turn_request("r3-mcp", "r3-mcp", "MODE:R3_MCP_PROTOCOL");
    request["body"]["tools"] = client_tools();
    let (status, sse) = post_json(&app, ACCT1, request, &[]).await;
    assert_eq!(status, StatusCode::OK, "{sse}");
    assert_eq!(text_of(&sse), "mcp:202:'':200:{}");

    let mut request = turn_request("r3-burst-1", "r3-burst", "MODE:R3_BURST_TOOL BIG_ARGS");
    request["body"]["tools"] = client_tools();
    let (status, sse) = post_json(&app, ACCT1, request, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        sse.len() > 3 * 1024 * 1024 && sse.contains("\"awaiting_tool_results\":true"),
        "3 MiB tool arguments must survive the MCP transport"
    );

    let mut request = turn_request("r3-burst-2", "r3-burst-b", "MODE:R3_BURST_TOOL");
    request["body"]["tools"] = client_tools();
    let (status, sse) = post_json(&app, ACCT1, request, &[]).await;
    assert_eq!(status, StatusCode::OK, "{sse}");
    let expected: String = (0..60).map(|i| format!("lead-{i:02};")).collect();
    assert_eq!(text_of(&sse), expected, "all text must precede the tool call");
    assert!(sse.rfind("lead-59").unwrap() < sse.find("functionCall").unwrap());

    let mut resume = continuation_request("r3-burst-3", "r3-burst-b", &call_id_of(&sse));
    let parts = resume["body"]["contents"][0]["parts"].as_array_mut().unwrap();
    parts[0]["functionResponse"]["response"] = json!("plain string");
    parts.push(json!({"inlineData": {"mimeType": "image/png", "data": "aGVsbG8="}}));
    let (status, sse) = post_json(&app, ACCT1, resume, &[]).await;
    assert_eq!(status, StatusCode::OK, "{sse}");
    assert_eq!(text_of(&sse), "tool-content:text,image:structured=False");
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_r3_lost_tool_continuations_rebuild_from_complete_history() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    let history = |request_id: &str, conversation: &str, call_id: &str| {
        json!({
            "request_id": request_id, "stream": true, "conversation_id": conversation,
            "body": {"model": "gemini-4-neon", "tools": client_tools(), "contents": [
                {"role": "user", "parts": [{"text": "original question"}]},
                {"role": "model", "parts": [{"functionCall": {"id": call_id, "name": "fs.read / file", "args": {"path": "a"}}}]},
                {"role": "user", "parts": [{"functionResponse": {"id": call_id, "name": "fs.read / file", "response": {"text": "RESULT-42"}}}]}
            ]}
        })
    };

    // No parked turn exists (kernel restart / slot switch): replay instead of a permanent 409.
    for headers in [&[][..], &[("x-craggemini-session-reset", "1")][..]] {
        let (status, sse) = post_json(
            &app,
            ACCT1,
            history("r3-lost", "r3-lost", "call_from_elsewhere"),
            headers,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{sse}");
        let text = text_of(&sse);
        assert!(text.contains("reply:turn=1"), "{text}");
        assert!(text.contains("original question"), "{text}");
        assert!(text.contains("RESULT-42"), "{text}");
    }

    // A consumed call id is still a replay for a bare result, but not for a full transcript.
    let mut request = turn_request("r3-live-1", "r3-live", "MODE:TOOL_CALL");
    request["body"]["tools"] = client_tools();
    let (_, sse) = post_json(&app, ACCT1, request, &[]).await;
    let call_id = call_id_of(&sse);
    let (status, sse) = post_json(
        &app,
        ACCT1,
        continuation_request("r3-live-2", "r3-live", &call_id),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sse}");
    let (status, body) = post_json(
        &app,
        ACCT1,
        continuation_request("r3-live-3", "r3-live", &call_id),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, sse) = post_json(&app, ACCT1, history("r3-live-4", "r3-live", &call_id), &[]).await;
    assert_eq!(status, StatusCode::OK, "{sse}");
    assert!(text_of(&sse).contains("RESULT-42"));

    // Moving on without answering the call must not leave the parked child running.
    let mut request = turn_request("r3-move-1", "r3-move", "MODE:TOOL_CALL");
    request["body"]["tools"] = client_tools();
    let _ = post_json(&app, ACCT1, request, &[]).await;
    let parked = mock_record(&fx, ".mock-tool.json");
    wait_for_pool_counts(&app, 0, 1).await;
    let (status, _) = post_json(&app, ACCT1, turn_request("r3-move-2", "r3-move", "never mind"), &[]).await;
    assert_eq!(status, StatusCode::OK);
    wait_for_pool_counts(&app, 0, 0).await;
    assert_mock_stopped(&parked).await;
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_r3_warm_sessions_are_reused_only_when_still_equivalent() {
    let mut fx = TestFixture::new(&["acct1"]);
    fx.config.accounts[0].session_idle_ttl_secs = 0; // panel semantics: never expire
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    // Continues `chat` by one turn, resending the whole history like every real client.
    let mut chats: std::collections::HashMap<&str, (Value, String)> = Default::default();
    async fn say(
        app: &axum::Router,
        chats: &mut std::collections::HashMap<&'static str, (Value, String)>,
        chat: &'static str,
        id: &str,
        edit: &dyn Fn(&mut Value),
    ) -> String {
        let mut request = match chats.get(chat) {
            Some((previous, sse)) => next_turn(previous, sse, id, "hi"),
            None => turn_request(id, chat, "hi"),
        };
        for key in ["tools", "reasoning_effort"] {
            request["body"].as_object_mut().unwrap().remove(key);
        }
        edit(&mut request["body"]);
        let (status, sse) = post_json(app, ACCT1, request.clone(), &[]).await;
        assert_eq!(status, StatusCode::OK, "{sse}");
        let text = text_of(&sse);
        chats.insert(chat, (request, sse));
        text
    }

    assert!(say(&app, &mut chats, "w", "w1", &|_| {}).await.contains("turn=1"));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(say(&app, &mut chats, "w", "w2", &|_| {}).await.contains("turn=2"), "ttl 0 must not expire");
    // The tool list is read once per session, so a different set needs a new process.
    let with_tools = |body: &mut Value| body["tools"] = client_tools();
    assert!(say(&app, &mut chats, "w", "w3", &with_tools).await.contains("turn=1"));
    assert!(say(&app, &mut chats, "w", "w4", &with_tools).await.contains("turn=2"));
    // Tools withdrawn by the client must disappear from the model too.
    assert!(say(&app, &mut chats, "w", "w5", &|_| {}).await.contains("turn=1"));

    // The thinking level is applied to the live session, with a fallback for unsupported ones.
    let effort = |level: &'static str| move |body: &mut Value| body["reasoning_effort"] = json!(level);
    for (id, level, expected) in [
        ("e1", "low", "turn=1:img=False:hi:level=low"),
        ("e2", "xhigh", "turn=2:img=False:hi:level=xhigh"),
        ("e3", "medium", "turn=3:img=False:hi:level=high"),
        ("e4", "minimal", "turn=4:img=False:hi:level=low"),
    ] {
        let text = say(&app, &mut chats, "effort", id, &effort(level)).await;
        assert!(text.contains(expected), "{level}: {text}");
    }

    // A recycle (proxy change, token rotation) also retires processes that were mid-turn.
    let mut slow = turn_request("g1", "g", "MODE:BOUNDED_CHUNKS");
    slow["body"]["model"] = json!("gemini-4-neon");
    let running = tokio::spawn({
        let app = app.clone();
        async move { post_json(&app, ACCT1, slow, &[]).await }
    });
    wait_for_pool_counts(&app, 1, 0).await;
    let (status, _) = post_json(
        &app,
        "/internal/v1/accounts/acct1/lifecycle",
        json!({"action": "recycle"}),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, sse) = running.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{sse}");
    assert!(sse.contains("\"finishReason\":\"STOP\""), "{sse}");
    assert_eq!(health_json(&app).await["pool"]["idle_slots"], 0);

    // /scale applies the idle TTL it is sent.
    let (status, _) = post_json(
        &app,
        "/internal/v1/accounts/acct1/scale",
        json!({"max_concurrency": 2, "idle_ttl_secs": 1}),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(say(&app, &mut chats, "t", "t1", &|_| {}).await.contains("turn=1"));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(say(&app, &mut chats, "t", "t2", &|_| {}).await.contains("turn=1"));
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_r3_failed_turn_is_replayed_with_full_history() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    let (_, crashed) = post_json(
        &app,
        ACCT1,
        turn_request("f1", "f", "MODE:PARTIAL_CRASH"),
        &[],
    )
    .await;
    assert!(crashed.contains("partial_output_nonretryable"));
    let mut retry = turn_request("f2", "f", "unused");
    retry["body"]["contents"] = json!([
        {"role": "user", "parts": [{"text": "EARLIER-QUESTION"}]},
        {"role": "model", "parts": [{"text": "EARLIER-ANSWER"}]},
        {"role": "user", "parts": [{"text": "NOW"}]}
    ]);
    let (status, sse) = post_json(&app, ACCT1, retry, &[]).await;
    assert_eq!(status, StatusCode::OK, "{sse}");
    let text = text_of(&sse);
    assert!(text.contains("EARLIER-QUESTION") && text.contains("NOW"), "{text}");
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn audit_r3_health_and_busy_errors_are_honest() {
    let mut fx = TestFixture::new(&["acct1"]);
    fx.config.accounts[0].max_concurrency = 1;
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());
    assert_eq!(health_json(&app).await["protocol_capabilities"]["acp_admission_v1"], false);
    state.probe_agy_capabilities().await;
    assert_eq!(health_json(&app).await["protocol_capabilities"]["acp_admission_v1"], true);

    let _held = state.accounts.get("acct1").unwrap().acquire("other").unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ACCT1)
                .header("x-kin-internal-token", TOKEN)
                .body(Body::from(turn_request("busy", "busy", "hi").to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["x-kernel-error-scope"], "local_capacity");
}

// Bonus: Real Unix Domain Socket round-trip confirming chmod 0660 & HTTP/1.1 framing over UDS.
#[tokio::test]
async fn real_uds_socket_bind_permissions_and_health() {
    let fx = TestFixture::new(&["acct1"]);
    let sock = PathBuf::from(format!(
        "/tmp/ak-{}-{}.sock",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let mut cfg = fx.config.clone();
    cfg.socket_path = Some(sock.clone());
    let server_task = tokio::spawn(async move {
        let _ = server::serve(cfg).await;
    });

    for _ in 0..50 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(sock.exists(), "kernel.sock was not created");
    let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660, "kernel.sock mode must be 0660");

    // Connect over real UnixStream and send raw HTTP/1.1 GET /internal/health
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let req = format!(
        "GET /internal/health HTTP/1.1\r\nHost: localhost\r\nx-kin-internal-token: {TOKEN}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "unexpected UDS response: {resp}"
    );
    assert!(resp.contains("\"engine\":\"open_agy\""));
    assert!(resp.contains("\"agy_version\":\"1.6.4\""));

    server_task.abort();
    let _ = fs::remove_file(&sock);
}

#[tokio::test]
async fn bounded_queue_smooths_burst_enforces_cap_conflict_and_scale_wakeup() {
    let mut fx = TestFixture::new(&["acct1"]);
    fx.config.accounts[0].max_concurrency = 1;
    fx.config.max_queue = 2;
    fx.config.queue_timeout_ms = 5_000;
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    let held = state.accounts.get("acct1").unwrap().acquire("conv-held").unwrap();

    // Enqueue 2 distinct conversations up to max_queue=2.
    let app1 = app.clone();
    let waiter1 = tokio::spawn(async move {
        post_json(&app1, ACCT1, turn_request("q-req-1", "conv-q1", "hello queued 1"), &[]).await
    });
    let app2 = app.clone();
    let waiter2 = tokio::spawn(async move {
        post_json(&app2, ACCT1, turn_request("q-req-2", "conv-q2", "hello queued 2"), &[]).await
    });

    // Wait until both waiters are queued.
    let mut observed_queued = 0;
    for _ in 0..40 {
        let h = health_json(&app).await;
        observed_queued = h["accounts"][0]["queued_requests"].as_u64().unwrap_or(0);
        if observed_queued == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(observed_queued, 2, "expected 2 queued requests in /internal/health");

    // Duplicate conversation already waiting in queue MUST fail immediately with 409 Conflict.
    let (dup_status, dup_body) =
        post_json(&app, ACCT1, turn_request("q-dup", "conv-q1", "dup"), &[]).await;
    assert_eq!(dup_status, StatusCode::CONFLICT, "{dup_body}");

    // 3rd distinct conversation exceeds max_queue=2 -> immediate 503 kernel_busy (local_capacity).
    let started = std::time::Instant::now();
    let overflow_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ACCT1)
                .header("x-kin-internal-token", TOKEN)
                .body(Body::from(
                    turn_request("q-overflow", "conv-overflow", "overflow").to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(overflow_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(overflow_resp.headers()["x-kernel-error-scope"], "local_capacity");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "queue-full rejection must be immediate"
    );

    // Abort waiter2 (simulating client disconnect while queued) -> waiter1 still receives slot
    // seamlessly when held permit drops, with zero leaked active_slots or conversations.
    waiter2.abort();
    let _ = waiter2.await;
    drop(held);

    let (s1, b1) = waiter1.await.unwrap();
    assert_eq!(s1, StatusCode::OK, "{b1}");
    assert!(text_of(&b1).contains("hello queued 1"), "{b1}");
    wait_for_pool_counts(&app, 0, 0).await;
    assert_eq!(health_json(&app).await["pool"]["idle_slots"], 1);

    // Live /scale from 1 -> 2 wakes a queued waiter immediately without dropping the held slot.
    let held2 = state.accounts.get("acct1").unwrap().acquire("conv-held-2").unwrap();
    let app3 = app.clone();
    let waiter3 = tokio::spawn(async move {
        post_json(&app3, ACCT1, turn_request("q-scale", "conv-scale", "woken by scale"), &[]).await
    });
    for _ in 0..40 {
        if health_json(&app).await["accounts"][0]["queued_requests"] == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (scale_status, scale_body) = post_json(
        &app,
        "/internal/v1/accounts/acct1/scale",
        json!({"max_concurrency": 2}),
        &[],
    )
    .await;
    assert_eq!(scale_status, StatusCode::OK, "{scale_body}");

    let (s3, b3) = waiter3.await.unwrap();
    assert_eq!(s3, StatusCode::OK, "{b3}");
    assert!(text_of(&b3).contains("woken by scale"), "{b3}");
    drop(held2);
    wait_for_pool_counts(&app, 0, 0).await;
    assert_eq!(health_json(&app).await["pool"]["idle_slots"], 2);
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn antiban_queue_drain_on_account_lock_and_timed_circuit_breaker() {
    let mut fx = TestFixture::new(&["acct1"]);
    fx.config.accounts[0].max_concurrency = 1;
    fx.config.max_queue = 4;
    fx.config.queue_timeout_ms = 5_000;
    // Even with circuit_failure_threshold=0 (host default), a 429 must drain queued waiters
    // immediately so queued turns never stampede Google with retries.
    fx.config.circuit_failure_threshold = 0;
    fx.config.circuit_open_ms = 10_000;
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    let app_lead = app.clone();
    let lead = tokio::spawn(async move {
        let mut req = turn_request("ab-429-lead", "conv-429-lead", "MODE:R3_SILENT_RETRY");
        req["gateway_policy"] = json!({"first_byte_timeout_ms": 500});
        post_json(&app_lead, ACCT1, req, &[]).await
    });

    // Wait until the leading turn holds the single concurrency slot, then enqueue a follower.
    for _ in 0..40 {
        if health_json(&app).await["accounts"][0]["active_slots"] == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let app_follow = app.clone();
    let follow_started = std::time::Instant::now();
    let follower = tokio::spawn(async move {
        post_json(&app_follow, ACCT1, turn_request("ab-429-follow", "conv-429-follow", "should drain"), &[]).await
    });

    let (s_lead, b_lead) = lead.await.unwrap();
    let (s_follow, b_follow) = follower.await.unwrap();
    assert_eq!(s_lead, StatusCode::TOO_MANY_REQUESTS, "{b_lead}");
    assert_eq!(s_follow, StatusCode::TOO_MANY_REQUESTS, "{b_follow}");
    assert!(b_follow.contains("gemini_quota_exhausted"), "{b_follow}");
    assert!(
        follow_started.elapsed() < Duration::from_secs(2),
        "queued follower must drain immediately on 429 instead of waiting for queue_timeout"
    );

    // Enable timed circuit breaker via PUT /internal/v1/policy and verify eligibility lock opens
    // circuit preserving validation_url, ignores client 404s, and clears via reset_circuit.
    let pol_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/internal/v1/policy")
                .header("content-type", "application/json")
                .header("x-kin-internal-token", TOKEN)
                .body(Body::from(
                    json!({"circuit_failure_threshold": 2, "circuit_open_ms": 15_000}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pol_resp.status(), StatusCode::OK);

    // Client 404 (rejected model) must NOT trip the breaker even when repeated.
    for idx in 1..=3 {
        let mut req = turn_request(&format!("ab-404-{idx}"), &format!("conv-404-{idx}"), "hi");
        req["body"]["model"] = json!("rejected-model");
        let (st, body) = post_json(&app, ACCT1, req, &[]).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
    }
    assert_eq!(health_json(&app).await["accounts"][0]["circuit_open"], false);

    // Account verification lock opens circuit immediately with preserved validation_url.
    let (s_v1, b_v1) = post_json(
        &app,
        ACCT1,
        turn_request("ab-verify-1", "conv-verify-1", "MODE:FIFO_VERIFY_GOOD"),
        &[],
    )
    .await;
    assert_eq!(s_v1, StatusCode::FORBIDDEN, "{b_v1}");

    let h_open = health_json(&app).await;
    assert_eq!(h_open["accounts"][0]["circuit_open"], true);
    assert_eq!(
        h_open["accounts"][0]["circuit_code"],
        "gemini_account_verification_required"
    );

    let fast_started = std::time::Instant::now();
    let (s_v2, b_v2) = post_json(
        &app,
        ACCT1,
        turn_request("ab-verify-2", "conv-verify-2", "normal prompt blocked by circuit"),
        &[],
    )
    .await;
    assert_eq!(s_v2, StatusCode::FORBIDDEN, "{b_v2}");
    let v2_json: Value = serde_json::from_str(&b_v2).unwrap();
    assert_eq!(
        v2_json["error"]["code"],
        "gemini_account_verification_required"
    );
    assert_eq!(
        v2_json["error"]["details"]["validation_url"],
        "https://accounts.google.com/signin/v2/challenge"
    );
    assert!(
        fast_started.elapsed() < Duration::from_millis(250),
        "open circuit must fast-reject without spawning agy"
    );

    // reset_circuit clears the breaker immediately and normal turns succeed again.
    let (rc_status, rc_body) = post_json(
        &app,
        "/internal/v1/accounts/acct1/lifecycle",
        json!({"action": "reset_circuit"}),
        &[],
    )
    .await;
    assert_eq!(rc_status, StatusCode::OK, "{rc_body}");
    assert_eq!(health_json(&app).await["accounts"][0]["circuit_open"], false);

    let (ok_status, ok_body) = post_json(
        &app,
        ACCT1,
        turn_request("ab-recovered", "conv-recovered", "back online"),
        &[],
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK, "{ok_body}");
    assert!(text_of(&ok_body).contains("back online"), "{ok_body}");
    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn phase2_tool_call_after_visible_text_emits_finish_reason_and_resumes() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    let mut req1 = turn_request("req-p2-tool-1", "conv-p2-tool", "MODE:TEXT_THEN_TOOL");
    req1["body"]["tools"] = client_tools();
    let (s1, sse1) = post_json(&app, ACCT1, req1, &[]).await;
    assert_eq!(s1, StatusCode::OK, "phase2 turn 1 failed: {sse1}");
    assert!(sse1.contains("phase2-before-tool"), "sse1: {sse1}");
    assert!(sse1.contains("\"functionCall\""), "sse1: {sse1}");
    assert!(
        sse1.contains("\"finishReason\":\"STOP\""),
        "phase2 tool-call turn must emit terminal finishReason: {sse1}"
    );
    assert!(
        sse1.contains("\"awaiting_tool_results\":true"),
        "sse1: {sse1}"
    );
    let finish_pos = sse1.find("\"finishReason\":\"STOP\"").unwrap();
    let fc_pos = sse1.find("\"functionCall\"").unwrap();
    let meta_pos = sse1.find("event: kin_provider_result").unwrap();
    assert!(
        fc_pos < finish_pos && finish_pos < meta_pos,
        "finishReason must follow functionCall and precede kin_provider_result: {sse1}"
    );

    let call_id = sse_data(&sse1)
        .find_map(|v| {
            v["candidates"][0]["content"]["parts"][0]["functionCall"]["id"]
                .as_str()
                .map(str::to_owned)
        })
        .expect("call_id in phase2 functionCall SSE");
    let (s2, sse2) = post_json(
        &app,
        ACCT1,
        continuation_request("req-p2-tool-2", "conv-p2-tool", &call_id),
        &[],
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "phase2 turn 2 failed: {sse2}");
    assert!(sse2.contains("TOOL_ANSWER:"), "sse2: {sse2}");
    assert!(sse2.contains("\"finishReason\":\"STOP\""), "sse2: {sse2}");
    assert!(
        sse2.contains("\"awaiting_tool_results\":false"),
        "sse2: {sse2}"
    );

    state.accounts.shutdown_all().await;
}

fn extract_call_id(sse: &str) -> String {
    sse_data(sse)
        .find_map(|v| {
            v["candidates"][0]["content"]["parts"][0]["functionCall"]["id"]
                .as_str()
                .map(str::to_owned)
        })
        .expect("call_id in functionCall SSE")
}

fn extract_usage_meta(sse: &str) -> Option<Value> {
    sse_data(sse).find_map(|v| v.get("usageMetadata").cloned())
}

fn extract_provider_result(sse: &str) -> Value {
    let block = sse
        .split("\n\n")
        .find(|b| b.contains("event: kin_provider_result"))
        .expect("kin_provider_result block");
    let data = block
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .expect("data line");
    serde_json::from_str(data).unwrap()
}

#[tokio::test]
async fn per_step_usage_update_emits_exact_deltas_without_double_counting() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    // Turn 1 (Phase 1 tool_use): exact Step 1 tokens (in=1000, cache=200, out=80, think=30).
    let mut req1 = turn_request("req-delta-1", "conv-delta", "MODE:TOOL_USAGE_DELTA");
    req1["body"]["tools"] = client_tools();
    let (s1, sse1) = post_json(&app, ACCT1, req1, &[]).await;
    assert_eq!(s1, StatusCode::OK, "{sse1}");
    assert_eq!(
        extract_usage_meta(&sse1),
        Some(json!({
            "promptTokenCount": 1200,
            "candidatesTokenCount": 50,
            "cachedContentTokenCount": 200,
            "thoughtsTokenCount": 30
        }))
    );
    let pr1 = extract_provider_result(&sse1);
    assert_eq!(pr1["awaiting_tool_results"], true);
    assert!(pr1.get("local_tool_drain").is_none(), "initial step must not be local_tool_drain: {pr1}");
    assert_eq!(pr1["usage_complete"], true);
    assert_eq!(
        pr1["usage"],
        json!({"input_tokens": 1000, "output_tokens": 80, "cache_read_input_tokens": 200, "thinking_tokens": 30})
    );

    // Turn 2 (Phase 2 thought + tool_use): exact Step 2 delta (in=400, cache=1100, out=100, think=40).
    let c1 = extract_call_id(&sse1);
    let (s2, sse2) = post_json(
        &app,
        ACCT1,
        continuation_request("req-delta-2", "conv-delta", &c1),
        &[],
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{sse2}");
    assert_eq!(
        extract_usage_meta(&sse2),
        Some(json!({
            "promptTokenCount": 1500,
            "candidatesTokenCount": 60,
            "cachedContentTokenCount": 1100,
            "thoughtsTokenCount": 40
        }))
    );
    let pr2 = extract_provider_result(&sse2);
    assert_eq!(pr2["awaiting_tool_results"], true);
    assert!(pr2.get("local_tool_drain").is_none(), "new LLM step must not be local_tool_drain: {pr2}");
    assert_eq!(pr2["usage_complete"], true);
    assert_eq!(
        pr2["usage"],
        json!({"input_tokens": 400, "output_tokens": 100, "cache_read_input_tokens": 1100, "thinking_tokens": 40})
    );

    // Turn 2b (split parallel tool call within same planner step): zero delta -> marked local_tool_drain=true
    // in BOTH x-kin-provider-result header and kin_provider_result SSE so gateway merges into parent!
    let c2 = extract_call_id(&sse2);
    let resp2b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(ACCT1)
                .header("content-type", "application/json")
                .header("x-kin-internal-token", TOKEN)
                .body(Body::from(
                    serde_json::to_vec(&continuation_request("req-delta-2b", "conv-delta", &c2))
                        .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2b.status(), StatusCode::OK);
    let hdr_pr2b: Value = serde_json::from_str(
        resp2b
            .headers()
            .get("x-kin-provider-result")
            .expect("x-kin-provider-result header on Phase 1 tool call")
            .to_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(hdr_pr2b["awaiting_tool_results"], true);
    assert_eq!(hdr_pr2b["local_tool_drain"], true);
    let sse2b = String::from_utf8(
        resp2b
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert_eq!(extract_usage_meta(&sse2b), None, "same-step split must not double-bill: {sse2b}");
    let pr2b = extract_provider_result(&sse2b);
    assert_eq!(pr2b["awaiting_tool_results"], true);
    assert_eq!(pr2b["local_tool_drain"], true);
    assert_eq!(pr2b["usage_complete"], false);
    assert!(pr2b.get("usage").is_none());

    // Turn 3 (end_turn): exact Step 3 delta (in=400, cache=1400, out=90, think=20).
    let c2b = extract_call_id(&sse2b);
    let (s3, sse3) = post_json(
        &app,
        ACCT1,
        continuation_request("req-delta-3", "conv-delta", &c2b),
        &[],
    )
    .await;
    assert_eq!(s3, StatusCode::OK, "{sse3}");
    assert!(sse3.contains("DELTA_DONE:"), "{sse3}");
    assert_eq!(
        extract_usage_meta(&sse3),
        Some(json!({
            "promptTokenCount": 1800,
            "candidatesTokenCount": 70,
            "cachedContentTokenCount": 1400,
            "thoughtsTokenCount": 20
        }))
    );
    let pr3 = extract_provider_result(&sse3);
    assert_eq!(pr3["awaiting_tool_results"], false);
    assert!(pr3.get("local_tool_drain").is_none(), "end_turn must not be local_tool_drain: {pr3}");
    assert_eq!(pr3["usage_complete"], true);
    assert_eq!(
        pr3["usage"],
        json!({"input_tokens": 400, "output_tokens": 90, "cache_read_input_tokens": 1400, "thinking_tokens": 20})
    );

    // Exact sum across all 4 HTTP responses equals agy's authoritative turnUsage (1800, 270, 2700, 90).
    let sum = |field: &str| -> u64 {
        [&pr1, &pr2, &pr2b, &pr3]
            .into_iter()
            .filter_map(|p| p["usage"][field].as_u64())
            .sum()
    };
    assert_eq!(sum("input_tokens"), 1800);
    assert_eq!(sum("output_tokens"), 270);
    assert_eq!(sum("cache_read_input_tokens"), 2700);
    assert_eq!(sum("thinking_tokens"), 90);

    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn post_tool_failure_notice_with_unchanged_cumulative_usage_fails_closed() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    let mut req1 = turn_request("req-ptn-1", "conv-ptn", "MODE:POST_TOOL_NOTICE_ZERO_DELTA");
    req1["body"]["tools"] = client_tools();
    let (s1, sse1) = post_json(&app, ACCT1, req1, &[]).await;
    assert_eq!(s1, StatusCode::OK, "{sse1}");
    let pr1 = extract_provider_result(&sse1);
    assert_eq!(pr1["awaiting_tool_results"], true);
    assert_eq!(pr1["usage"]["input_tokens"], 1000);

    let c1 = extract_call_id(&sse1);
    let (s2, body2) = post_json(
        &app,
        ACCT1,
        continuation_request("req-ptn-2", "conv-ptn", &c1),
        &[],
    )
    .await;
    assert_eq!(
        s2,
        StatusCode::BAD_GATEWAY,
        "post-tool warning notice with 0 incremental usage must fail closed, not return 200 STOP: {body2}"
    );
    assert!(body2.contains("acp_turn_failed"), "{body2}");

    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn final_turn_usage_cannot_regress_intermediate_usage_update() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    let (status, sse) = post_json(
        &app,
        ACCT1,
        turn_request("req-reg-1", "conv-reg", "MODE:FINAL_USAGE_REGRESSES"),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sse}");
    assert!(sse.contains("regressed-usage-answer"), "{sse}");
    let pr = extract_provider_result(&sse);
    assert_eq!(pr["usage_complete"], true);
    assert_eq!(
        pr["usage"],
        json!({"input_tokens": 500, "output_tokens": 80, "cache_read_input_tokens": 200, "thinking_tokens": 10})
    );

    state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn phase2_local_tool_drain_and_unobserved_usage_guard() {
    let fx = TestFixture::new(&["acct1"]);
    let state = ServerState::new(fx.config.clone());
    let app = server::router(state.clone());

    // 1. Phase 2 drain: thought chunk arrives before queued tool call #2 with zero usage delta
    // after usage was already observed on step 1 -> must mark `local_tool_drain: true`.
    let mut req1 = turn_request("req-p2-1", "conv-p2", "MODE:PHASE2_TOOL_DRAIN");
    req1["body"]["tools"] = client_tools();
    let (s1, sse1) = post_json(&app, ACCT1, req1, &[]).await;
    assert_eq!(s1, StatusCode::OK, "{sse1}");
    let c1 = extract_call_id(&sse1);

    let (s2, sse2) = post_json(
        &app,
        ACCT1,
        continuation_request("req-p2-2", "conv-p2", &c1),
        &[],
    )
    .await;
    assert_eq!(s2, StatusCode::OK, "{sse2}");
    assert!(sse2.contains("phase2-drain-thought"), "{sse2}");
    let pr2 = extract_provider_result(&sse2);
    assert_eq!(pr2["awaiting_tool_results"], true);
    assert_eq!(
        pr2["local_tool_drain"], true,
        "Phase 2 resumed tool call with zero delta after observed usage must set local_tool_drain=true: {pr2}"
    );
    assert_eq!(pr2["usage_complete"], false);

    let c2 = extract_call_id(&sse2);
    let (s3, sse3) = post_json(
        &app,
        ACCT1,
        continuation_request("req-p2-3", "conv-p2", &c2),
        &[],
    )
    .await;
    assert_eq!(s3, StatusCode::OK, "{sse3}");
    assert!(sse3.contains("PHASE2_DRAIN_DONE"), "{sse3}");
    let pr3 = extract_provider_result(&sse3);
    assert_eq!(pr3["usage"]["input_tokens"], 300);
    assert_eq!(pr3["usage"]["output_tokens"], 40);

    // 2. Unobserved usage guard: if agy never emitted any `turnUsage` on this turn, never claim
    // `local_tool_drain: true` on resumed tool calls.
    let mut no_u1 = turn_request("req-nou-1", "conv-nou", "MODE:UNOBSERVED_USAGE_TOOL_CHAIN");
    no_u1["body"]["tools"] = client_tools();
    let (sn1, ssen1) = post_json(&app, ACCT1, no_u1, &[]).await;
    assert_eq!(sn1, StatusCode::OK, "{ssen1}");
    let cn1 = extract_call_id(&ssen1);
    let (sn2, ssen2) = post_json(
        &app,
        ACCT1,
        continuation_request("req-nou-2", "conv-nou", &cn1),
        &[],
    )
    .await;
    assert_eq!(sn2, StatusCode::OK, "{ssen2}");
    let prn2 = extract_provider_result(&ssen2);
    assert_eq!(prn2["awaiting_tool_results"], true);
    assert!(
        prn2.get("local_tool_drain").is_none(),
        "must not mark local_tool_drain=true when no turnUsage has ever been seen: {prn2}"
    );

    state.accounts.shutdown_all().await;
}
