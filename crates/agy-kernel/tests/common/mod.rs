//! Fixture shared by the mock-ACP test binaries; each uses only part of it.
#![allow(dead_code)]

use agy_kernel::config::{AccountConfig, KernelConfig, SecretString};
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf, time::Duration};
use tower::ServiceExt;

pub const TOKEN: &str = "test-internal-token-0123456789abcdef";
const MOCK_AGY: &str = include_str!("mock_agy.py");

pub struct TestFixture {
    pub root: PathBuf,
    pub config: KernelConfig,
}

impl TestFixture {
    pub fn new(account_ids: &[&str]) -> Self {
        Self::new_in(&std::env::temp_dir(), account_ids)
    }

    pub fn new_in(parent: &std::path::Path, account_ids: &[&str]) -> Self {
        let root = parent.join(format!(
            "agy-kernel-int-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let run_dir = root.join("run");
        fs::create_dir_all(&run_dir).unwrap();
        fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let mock_bin = root.join("mock-agy");
        fs::write(&mock_bin, MOCK_AGY).unwrap();
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o700)).unwrap();

        let mut accounts = Vec::new();
        for id in account_ids {
            let acc_root = root.join("accounts").join(id);
            let home = acc_root.join("home");
            let gemini_dir = home.join(".gemini");
            let app_dir = gemini_dir.join("antigravity-cli");
            let work_dir = acc_root.join("work");
            let acc_run = acc_root.join("run");
            for dir in [&acc_root, &home, &gemini_dir, &app_dir, &work_dir, &acc_run] {
                fs::create_dir_all(dir).unwrap();
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let cred_path = app_dir.join("antigravity-oauth-token");
            fs::write(
                &cred_path,
                json!({"access_token": format!("tok-{id}"), "email": format!("{id}@example.test")})
                    .to_string(),
            )
            .unwrap();
            fs::set_permissions(&cred_path, fs::Permissions::from_mode(0o600)).unwrap();

            accounts.push(AccountConfig {
                account_id: (*id).to_owned(),
                env_id: (*id).to_owned(),
                agy_home: home,
                gemini_dir: Some(gemini_dir),
                app_data_dir: "antigravity-cli".into(),
                work_dir,
                run_dir: acc_run,
                proxy_id: format!("px-{id}"),
                proxy_sha256: "a".repeat(64),
                proxy_url: None,
                netns_transparent_egress: true,
                oauth_proxy_required: true,
                max_concurrency: 2,
                min_warm_slots: 0,
                session_idle_ttl_secs: 120,
                model: "gemini-4-neon".into(),
                expected_email: Some(format!("{id}@example.test")),
                slot_seed: Some(SecretString::new(
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
                )),
                session_salt: None,
                installation_id: None,
                machine_id: None,
                hostname: None,
                timezone: Some("America/New_York".into()),
                locale: Some("en_US.UTF-8".into()),
                enable_telemetry: false,
                include_default_customizations: false,
                agy_args: vec![],
                enabled: true,
            });
        }

        let mut config = KernelConfig {
            kernel_backend: "open_agy".into(),
            run_dir: run_dir.clone(),
            socket_path: Some(run_dir.join("kernel.sock")),
            internal_token: SecretString::new(TOKEN.into()),
            session_id: "epoch-test".into(),
            vm_id: "vm-test".into(),
            model: "gemini-4-neon".into(),
            agy_bin: mock_bin.clone(),
            agy_sha256: None,
            verify_agy_sha256: false,
            timeout_ms: 30_000,
            first_byte_timeout_ms: 5_000,
            idle_timeout_ms: 5_000,
            queue_timeout_ms: 2_000,
            mcp_tool_timeout_ms: 10_000,
            max_queue: 8,
            max_request_bytes: 4 * 1024 * 1024,
            max_response_bytes: 4 * 1024 * 1024,
            max_event_bytes: 1024 * 1024,
            sticky_enabled: true,
            sticky_ttl_secs: 120,
            max_live_acp_sessions_per_account: 4,
            circuit_failure_threshold: 0,
            circuit_open_ms: 30_000,
            allow_mock_acp: true,
            accounts,
            ..KernelConfig::default()
        };
        config.validate().unwrap();
        Self { root, config }
    }
}

impl Drop for TestFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub async fn post_json(
    app: &axum::Router,
    uri: &str,
    body: Value,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, String) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("x-kin-internal-token", TOKEN)
        .header("content-type", "application/json");
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

pub fn turn_request(request_id: &str, conversation_id: &str, mode: &str) -> Value {
    json!({
        "request_id": request_id,
        "stream": true,
        "conversation_id": conversation_id,
        "body": {
            "model": "gemini-4-neon",
            "contents": [{"role": "user", "parts": [{"text": mode}]}]
        }
    })
}

pub const ACCT1: &str = "/internal/v1/accounts/acct1/messages";

pub fn call_id_of(sse: &str) -> String {
    sse_data(sse)
        .find_map(|value| {
            value["candidates"][0]["content"]["parts"][0]["functionCall"]["id"]
                .as_str()
                .map(str::to_owned)
        })
        .unwrap_or_else(|| panic!("no functionCall id in: {sse}"))
}

pub fn text_of(sse: &str) -> String {
    sse_data(sse)
        .filter_map(|value| {
            value["candidates"][0]["content"]["parts"][0]["text"]
                .as_str()
                .map(str::to_owned)
        })
        .collect()
}

pub fn client_tools() -> Value {
    json!([{
        "functionDeclarations": [{
            "name": "fs.read / file",
            "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}
        }]
    }])
}

pub fn continuation_request(request_id: &str, conversation_id: &str, call_id: &str) -> Value {
    json!({
        "request_id": request_id,
        "stream": true,
        "conversation_id": conversation_id,
        "body": {
            "model": "gemini-4-neon",
            "contents": [{"role": "user", "parts": [{"functionResponse": {
                "id": call_id, "name": "fs.read / file", "response": {"text": "resumed-cleanly"}
            }}]}]
        }
    })
}

pub fn sse_data(sse: &str) -> impl Iterator<Item = Value> + '_ {
    sse.lines()
        .filter_map(|line| line.strip_prefix("data: "))
        .filter_map(|data| serde_json::from_str(data).ok())
}

pub async fn health_json(app: &axum::Router) -> Value {
    let response = app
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
    assert_eq!(response.status(), StatusCode::OK);
    serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

pub fn mock_record(fx: &TestFixture, name: &str) -> Value {
    let path = fx.config.accounts[0].work_dir.join(name);
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

pub async fn assert_mock_stopped(record: &Value) {
    let pid = i32::try_from(record["pid"].as_i64().unwrap()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let result = unsafe { libc::kill(pid, 0) };
            if result == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("mock ACP child must be terminated and reaped");
    if let Some(url) = record["mcp_url"].as_str() {
        let url = url::Url::parse(url).unwrap();
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", url.port().unwrap()))
                .await
                .is_err(),
            "aborted MCP listener must be closed"
        );
    }
}

pub async fn wait_for_pool_counts(app: &axum::Router, active: u64, parked: u64) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let health = health_json(app).await;
            if health["pool"]["active_slots"] == active
                && health["pool"]["parked_continuations"] == parked
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("pool must reach expected active and parked counts");
}

/// The answer in `sse` as a client sends it back in its next request.
pub fn model_message(sse: &str) -> Value {
    let parts: Vec<Value> = sse_data(sse)
        .filter_map(|frame| frame["candidates"][0]["content"]["parts"].as_array().cloned())
        .flatten()
        .collect();
    json!({"role": "model", "parts": parts})
}

/// `previous` continued the way every client must: full history, answer included.
pub fn next_turn(previous: &Value, sse: &str, request_id: &str, text: &str) -> Value {
    let mut request = previous.clone();
    request["request_id"] = json!(request_id);
    let contents = request["body"]["contents"].as_array_mut().unwrap();
    contents.push(model_message(sse));
    contents.push(json!({"role": "user", "parts": [{"text": text}]}));
    request
}
