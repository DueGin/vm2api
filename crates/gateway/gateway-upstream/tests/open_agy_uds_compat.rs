//! End-to-end UDS compatibility test between vm2api's real `CragGeminiClient`
//! and a live `agy-kernel` server (`agy_kernel::server::serve`).

use agy_kernel::config::{AccountConfig, KernelConfig, SecretString};
use compact_str::CompactString;
use gateway_platform::OutboundRequest;
use gateway_platform::gemini_native::GeminiNativePayload;
use gateway_store::{
    ApiEndpointRecord, FleetSnapshotStore, RoutingSnapshot, StoreError, VmRuntimeRecord,
};
use gateway_upstream::{ApiDirectClient, CragGeminiClient, WorkerAcpCapabilities};
use http::{HeaderMap, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1 as srv_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::json;
use std::convert::Infallible;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

struct DummyFleet;
impl FleetSnapshotStore for DummyFleet {
    fn routing(&self) -> Arc<RoutingSnapshot> {
        Arc::new(RoutingSnapshot {
            raw: json!({"failover": {"max_request_mib": 64}}),
            ..Default::default()
        })
    }
    fn get_vm(&self, _vm_id: &str) -> Option<Arc<VmRuntimeRecord>> {
        None
    }
    fn list_vms(&self) -> Vec<Arc<VmRuntimeRecord>> {
        vec![]
    }
    fn get_api_endpoint(&self, _id: &str) -> Option<Arc<ApiEndpointRecord>> {
        None
    }
    fn read_token_cached(&self, _path: &Path) -> Result<Arc<str>, StoreError> {
        Ok(Arc::from("unused"))
    }
}

struct ShortTempDir(PathBuf);

impl ShortTempDir {
    fn new(prefix: &str) -> Self {
        let id = &uuid::Uuid::new_v4().simple().to_string()[..10];
        let path = PathBuf::from(format!("/tmp/{prefix}-{id}"));
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ShortTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn craggemini_client_rejects_symlinked_kernel_json_for_scan_and_sibling_token() {
    let tmp = ShortTempDir::new("oagylink");
    let env_id = "gemini-bbbbbbbbbbbbbbbbbbbbbbbb";
    let token = "symlink-target-token-0123456789abcdef";
    let slot_dir = tmp.path().join("d/slot0");
    fs::create_dir_all(&slot_dir).unwrap();
    let socket = slot_dir.join("kernel.sock");
    let config = slot_dir.join("kernel.json");
    let real_config = tmp.path().join("real-kernel.json");
    let config_bytes = json!({
        "internal_token": token,
        "vm_id": env_id,
        "accounts": [{"account_id": env_id, "env_id": env_id}]
    })
    .to_string();
    fs::write(&real_config, &config_bytes).unwrap();
    fs::set_permissions(&real_config, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&real_config, &config).unwrap();

    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let (observed_tx, mut observed_rx) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let observed_tx = observed_tx.clone();
            tokio::spawn(async move {
                let service = service_fn(move |request: http::Request<Incoming>| {
                    let authorized = request
                        .headers()
                        .get("x-kin-internal-token")
                        .is_some_and(|value| value == token);
                    observed_tx
                        .send((request.uri().path().to_owned(), request.headers().clone()))
                        .unwrap();
                    async move {
                        let status = if authorized {
                            StatusCode::OK
                        } else {
                            StatusCode::UNAUTHORIZED
                        };
                        Ok::<_, Infallible>(Response::builder()
                            .status(status)
                            .header("content-type", "application/json")
                            .body(Full::new(bytes::Bytes::from_static(
                                br#"{"protocol_capabilities":{"acp_admission_v1":true,"acp_custom_agent_v1":false}}"#,
                            )))
                            .unwrap())
                    }
                });
                let _ = srv_http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    let endpoint = format!("/internal/v1/accounts/{env_id}/messages");
    let new_client = |explicit_socket| {
        let client = CragGeminiClient::new(
            tmp.path().to_path_buf(),
            Arc::new(DummyFleet),
            Arc::new(ApiDirectClient::default()),
        )
        .with_host_socket(tmp.path().join("control.sock"));
        if explicit_socket {
            client.with_craggemini_socket(socket.clone())
        } else {
            client
        }
    };

    // Discovery must skip a slot whose kernel.json is a symlink, without probing its socket.
    assert_eq!(
        new_client(false)
            .resolve_target_capabilities(None, &endpoint, "gemini-4-neon")
            .await,
        None
    );
    assert!(matches!(
        observed_rx.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));

    // An explicitly selected socket may be probed, but its symlinked sibling supplies no token.
    assert_eq!(
        new_client(true)
            .resolve_target_capabilities(None, &endpoint, "gemini-4-neon")
            .await,
        None
    );
    let (path, headers) = observed_rx.recv().await.unwrap();
    assert_eq!(path, "/internal/health");
    assert!(!headers.contains_key("x-kin-internal-token"), "{headers:?}");
    assert!(!headers.contains_key("x-internal-token"));

    // Identical JSON in a regular file must work through both paths with fresh client caches.
    fs::remove_file(&config).unwrap();
    fs::write(&config, config_bytes).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
    for explicit_socket in [false, true] {
        let caps = new_client(explicit_socket)
            .resolve_target_capabilities(None, &endpoint, "gemini-4-neon")
            .await;
        assert_eq!(
            caps,
            Some(WorkerAcpCapabilities {
                acp_admission_v1: Some(true),
                acp_custom_agent_v1: Some(false),
                acp_session_fork_v1: None,
            })
        );
        let (path, headers) = observed_rx.recv().await.unwrap();
        assert_eq!(path, "/internal/health");
        assert_eq!(headers["x-kin-internal-token"], token);
    }
    server.abort();
}

fn write_mock_agy(path: &Path) {
    let script = r#"#!/usr/bin/env python3
import json, sys, time

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method", "")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "protocolVersion": 1,
                "agentInfo": {"name": "antigravity-cli", "version": "1.6.4"},
                "agentCapabilities": {
                    "mcpCapabilities": {"http": True},
                    "promptCapabilities": {"image": True, "audio": True, "embeddedContext": True},
                    "sessionCapabilities": {"resume": {}, "close": {}, "load": {}, "list": {}},
                    "_meta": {"antigravity": {"tier": True, "systemPrompt": {"append": True}, "turnUsage": True}},
                },
            },
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "session/new":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "sess_gw_1"}}) + "\n")
        sys.stdout.flush()
    elif method == "session/prompt":
        prompt_text = ""
        for blk in msg.get("params", {}).get("prompt", []):
            if isinstance(blk, dict) and blk.get("type") == "text":
                prompt_text += blk.get("text", "")
        if "TRIGGER_SLOW_TURN" in prompt_text:
            time.sleep(5.0)
        notif = {
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "sess_gw_1",
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": {"type": "text", "text": "verified from open_agy kernel"},
                },
            },
        }
        sys.stdout.write(json.dumps(notif) + "\n")
        sys.stdout.flush()
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "stopReason": "end_turn",
                "_meta": {"antigravity": {"turnUsage": {"inputTokens": 9, "outputTokens": 5}}},
            },
        }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "session/set_model":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}) + "\n")
        sys.stdout.flush()
    elif method == "session/close":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}) + "\n")
        sys.stdout.flush()
        break
    elif mid is not None:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}}) + "\n")
        sys.stdout.flush()
"#;
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[tokio::test]
async fn craggemini_client_interoperates_with_live_agy_kernel_uds() {
    let tmp = ShortTempDir::new("oagygw");
    let env_id = "gemini-aaaaaaaaaaaaaaaaaaaaaaaa";
    let token = "tok-open-agy-gw-compat-0123456789";

    // Layout mirrors scripts/gemini-host.py: <host_dir>/control.sock + <host_dir>/d/slot0/kernel.{json,sock}
    let host_sock = tmp.path().join("control.sock");
    let slot_dir = tmp.path().join("d").join("slot0");
    let acc_run_dir = slot_dir.join("acc");
    let home_dir = tmp.path().join("home");
    let app_dir = home_dir.join(".gemini").join("antigravity-cli");
    let work_dir = tmp.path().join("work");
    for d in [&slot_dir, &acc_run_dir, &app_dir, &work_dir] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let oauth_path = app_dir.join("antigravity-oauth-token");
    fs::write(
        &oauth_path,
        r#"{"token":{"access_token":"dummy-gw-token"}}"#,
    )
    .unwrap();
    fs::set_permissions(&oauth_path, fs::Permissions::from_mode(0o600)).unwrap();

    let mock_agy = tmp.path().join("mock-agy");
    write_mock_agy(&mock_agy);

    let sock_path = slot_dir.join("kernel.sock");
    // Write sibling kernel.json exactly as gemini-host.py does so CragGeminiClient auto-discovers it!
    let kernel_json_val = json!({
        "kernel_backend": "open_agy",
        "internal_token": token,
        "vm_id": env_id,
        "accounts": [{ "account_id": env_id, "env_id": env_id }]
    });
    fs::write(slot_dir.join("kernel.json"), kernel_json_val.to_string()).unwrap();

    let config = KernelConfig {
        kernel_backend: "open_agy".into(),
        run_dir: slot_dir.clone(),
        socket_path: Some(sock_path.clone()),
        internal_token: SecretString::new(token.into()),
        session_id: env_id.into(),
        vm_id: env_id.into(),
        model: "gemini-4-neon".into(),
        agy_bin: mock_agy,
        timeout_ms: 15_000,
        first_byte_timeout_ms: 5_000,
        idle_timeout_ms: 5_000,
        mcp_tool_timeout_ms: 5_000,
        accounts: vec![AccountConfig {
            account_id: env_id.into(),
            env_id: env_id.into(),
            agy_home: home_dir,
            gemini_dir: None,
            app_data_dir: "antigravity-cli".into(),
            work_dir,
            run_dir: acc_run_dir,
            proxy_id: "proxy-gw".into(),
            proxy_sha256: "f".repeat(64),
            proxy_url: Some("http://127.0.0.1:1".into()),
            max_concurrency: 2,
            model: "gemini-4-neon".into(),
            slot_seed: Some(SecretString::new(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            )),
            enabled: true,
            ..Default::default()
        }],
        ..Default::default()
    };

    let server_task = tokio::spawn(async move {
        let _ = agy_kernel::server::serve(config).await;
    });

    for _ in 0..100 {
        if sock_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(sock_path.exists(), "agy-kernel failed to bind kernel.sock");

    // Mock gemini-host control.sock answering admission checks (`{"allowed":true}`).
    let ctrl_listener = tokio::net::UnixListener::bind(&host_sock).unwrap();
    let ctrl_task = tokio::spawn(async move {
        while let Ok((stream, _)) = ctrl_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: http::Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(bytes::Bytes::from_static(br#"{"allowed":true}"#)))
                            .unwrap(),
                    )
                });
                let _ = srv_http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let client = CragGeminiClient::new(
        tmp.path().to_path_buf(),
        Arc::new(DummyFleet),
        Arc::new(ApiDirectClient::default()),
    )
    .with_host_socket(host_sock);

    let vm = VmRuntimeRecord {
        vm_id: CompactString::from(env_id),
        node_key: CompactString::from(format!("gemini_env:{env_id}")),
        account_id: Some(CompactString::from(env_id)),
        ..Default::default()
    };
    let endpoint_path = format!("/internal/v1/accounts/{env_id}/messages");

    // 1. Real CragGeminiClient /internal/health capability negotiation over UDS.
    let caps = client
        .resolve_target_capabilities(Some(&vm), &endpoint_path, "gemini-4-neon")
        .await;
    assert_eq!(
        caps,
        Some(WorkerAcpCapabilities {
            acp_admission_v1: Some(true),
            acp_custom_agent_v1: Some(false),
            acp_session_fork_v1: Some(false),
        }),
        "CragGeminiClient must negotiate open_agy honest ACP capabilities"
    );

    // 2. Real CragGeminiClient Gemini streaming dispatch with GeminiNativeBuilder-shaped envelope.
    let outbound = OutboundRequest {
        endpoint_path: CompactString::from(endpoint_path.clone()),
        headers: HeaderMap::new(),
        payload: GeminiNativePayload {
            model: Some("gemini-4-neon".into()),
            contents: vec![json!({"role": "user", "parts": [{"text": "hello"}]})],
            ..Default::default()
        },
        transport_envelope: Some(json!({
            "request_id": "req_gw_initial",
            "stream": true,
            "conversation_id": "conv_gw_1",
            "gateway_policy": {
                "first_byte_timeout_ms": 5000,
                "stream_idle_timeout_ms": 5000
            },
            "body": {
                "model": "gemini-4-neon",
                "contents": [{"role": "user", "parts": [{"text": "hello"}]}]
            }
        })),
    };

    let mut resp = client
        .dispatch_gemini(
            Some(&vm),
            &outbound,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .expect("CragGeminiClient UDS dispatch to agy-kernel should succeed");
    assert_eq!(resp.status, StatusCode::OK);
    let body = resp.body.collect_bounded(64 * 1024).await.unwrap();
    let sse = std::str::from_utf8(&body).unwrap();
    assert!(sse.contains("verified from open_agy kernel"), "sse={sse}");
    assert!(sse.contains("\"finishReason\":\"STOP\""), "sse={sse}");
    assert!(sse.contains("event: kin_provider_result"), "sse={sse}");
    assert!(sse.contains("\"awaiting_tool_results\":false"), "sse={sse}");

    // 3. Kernel-side 504 first_byte_timeout is recognized by CragGeminiClient as gemini_first_byte_timeout.
    let slow_kernel_timeout = OutboundRequest {
        endpoint_path: CompactString::from(endpoint_path.clone()),
        headers: HeaderMap::new(),
        payload: GeminiNativePayload {
            model: Some("gemini-4-neon".into()),
            contents: vec![json!({"role": "user", "parts": [{"text": "TRIGGER_SLOW_TURN"}]})],
            ..Default::default()
        },
        transport_envelope: Some(json!({
            "request_id": "req_gw_slow_kernel",
            "stream": true,
            "conversation_id": "conv_gw_slow_1",
            "gateway_policy": {
                "first_byte_timeout_ms": 150,
                "stream_idle_timeout_ms": 5000
            },
            "body": {
                "model": "gemini-4-neon",
                "contents": [{"role": "user", "parts": [{"text": "TRIGGER_SLOW_TURN"}]}]
            }
        })),
    };
    let err = match client
        .dispatch_gemini(
            Some(&vm),
            &slow_kernel_timeout,
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
    {
        Ok(_) => panic!("slow turn should trigger kernel 504 first_byte_timeout"),
        Err(err) => err,
    };
    let err_str = format!("{err:?}");
    assert!(
        err_str.contains("http_status: 504") && err_str.contains("\"first_byte_timeout\""),
        "expected 504 first_byte_timeout, got {err_str}"
    );

    // 4. Local CragGeminiClient first-byte timeout triggers real POST /cancel + confirmed ACK.
    let slow_local_timeout = OutboundRequest {
        endpoint_path: CompactString::from(endpoint_path),
        headers: HeaderMap::new(),
        payload: GeminiNativePayload {
            model: Some("gemini-4-neon".into()),
            contents: vec![json!({"role": "user", "parts": [{"text": "TRIGGER_SLOW_TURN"}]})],
            ..Default::default()
        },
        transport_envelope: Some(json!({
            "request_id": "req_gw_slow_local",
            "stream": true,
            "conversation_id": "conv_gw_slow_2",
            "gateway_policy": {
                "first_byte_timeout_ms": 5000,
                "stream_idle_timeout_ms": 5000
            },
            "body": {
                "model": "gemini-4-neon",
                "contents": [{"role": "user", "parts": [{"text": "TRIGGER_SLOW_TURN"}]}]
            }
        })),
    };
    let err_local = match client
        .dispatch_gemini(
            Some(&vm),
            &slow_local_timeout,
            Duration::from_millis(200),
            Duration::from_secs(5),
        )
        .await
    {
        Ok(_) => panic!("local timeout should cancel and fail"),
        Err(err) => err,
    };
    let err_local_str = format!("{err_local:?}");
    assert!(
        err_local_str.contains("http_status: 504")
            && err_local_str.contains("\"first_byte_timeout\""),
        "expected local 504 first_byte_timeout + confirmed cancel, got {err_local_str}"
    );

    ctrl_task.abort();
    server_task.abort();
}

#[tokio::test]
async fn craggemini_client_rejects_group_or_world_writable_kernel_json() {
    let tmp = ShortTempDir::new("oagyperm");
    let env_id = "gemini-cccccccccccccccccccccccc";
    let token = "tok-open-agy-perm-test-0123456789";
    let host_sock = tmp.path().join("control.sock");
    let slot_dir = tmp.path().join("d").join("slot0");
    fs::create_dir_all(&slot_dir).unwrap();
    fs::set_permissions(&slot_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Bind a real UDS socket so only kernel.json mode decides whether discovery succeeds.
    let sock_path = slot_dir.join("kernel.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    let cfg_path = slot_dir.join("kernel.json");
    fs::write(
        &cfg_path,
        json!({
            "kernel_backend": "open_agy",
            "internal_token": token,
            "vm_id": env_id,
            "accounts": [{ "account_id": env_id, "env_id": env_id }]
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o666)).unwrap();

    let client = CragGeminiClient::new(
        tmp.path().to_path_buf(),
        Arc::new(DummyFleet),
        Arc::new(ApiDirectClient::default()),
    )
    .with_host_socket(host_sock);
    let vm = VmRuntimeRecord {
        vm_id: CompactString::from(env_id),
        node_key: CompactString::from(format!("gemini_env:{env_id}")),
        account_id: Some(CompactString::from(env_id)),
        ..Default::default()
    };
    let endpoint_path = format!("/internal/v1/accounts/{env_id}/messages");
    // Discovery MUST reject world-writable kernel.json -> returns None instead of using token!
    assert_eq!(
        client
            .resolve_target_capabilities(Some(&vm), &endpoint_path, "gemini-4-neon")
            .await,
        None
    );
}

fn write_fork_mock_agy(path: &Path, state_file: &Path) {
    let script = format!(
        r#"#!/usr/bin/env python3
import json, os, sys, uuid

STATE_PATH = {state_path:?}

def load_state():
    if os.path.exists(STATE_PATH):
        with open(STATE_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {{"sessions": {{}}}}

def save_state(st):
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.replace(tmp, STATE_PATH)

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method", "")
    params = msg.get("params") or {{}}
    if method == "initialize":
        resp = {{
            "jsonrpc": "2.0",
            "id": mid,
            "result": {{
                "protocolVersion": 1,
                "agentInfo": {{"name": "antigravity-cli", "version": "1.6.4"}},
                "agentCapabilities": {{
                    "mcpCapabilities": {{"http": True}},
                    "promptCapabilities": {{"image": True, "audio": True, "embeddedContext": True}},
                    "sessionCapabilities": {{"resume": {{}}, "fork": {{}}, "close": {{}}, "load": {{}}, "list": {{}}}},
                    "_meta": {{"antigravity": {{"tier": True, "systemPrompt": {{"append": True}}, "turnUsage": True}}}},
                }},
            }},
        }}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method == "session/new":
        sid = str(uuid.uuid4())
        st = load_state()
        st["sessions"][sid] = []
        save_state(st)
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{"sessionId": sid}}}}) + "\n")
        sys.stdout.flush()
    elif method == "session/fork":
        src = params.get("sessionId")
        fork_meta = ((params.get("_meta") or {{}}).get("jetbrains") or {{}}).get("air", {{}}).get("fork") or {{}}
        fork_mid = fork_meta.get("messageId", "")
        st = load_state()
        if src not in st["sessions"] or not fork_mid.startswith("step-"):
            sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": mid, "error": {{"code": -32602, "message": "bad fork"}}}}) + "\n")
            sys.stdout.flush()
            continue
        step = int(fork_mid.split("-", 1)[1])
        sid = str(uuid.uuid4())
        st["sessions"][sid] = list(st["sessions"][src][:step])
        save_state(st)
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{"sessionId": sid}}}}) + "\n")
        sys.stdout.flush()
    elif method == "session/prompt":
        sid = params.get("sessionId")
        prompt_text = ""
        for blk in params.get("prompt", []):
            if isinstance(blk, dict) and blk.get("type") == "text":
                prompt_text += blk.get("text", "")
        st = load_state()
        hist = st["sessions"].setdefault(sid, [])
        hist.append(prompt_text.strip())
        step = len(hist)
        save_state(st)
        seen = "SEEN:[" + ",".join(hist) + "]"
        notif = {{
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {{
                "sessionId": sid,
                "update": {{
                    "sessionUpdate": "agent_message_chunk",
                    "messageId": f"step-{{step}}",
                    "content": {{"type": "text", "text": seen}},
                }},
            }},
        }}
        sys.stdout.write(json.dumps(notif) + "\n")
        sys.stdout.flush()
        resp = {{
            "jsonrpc": "2.0",
            "id": mid,
            "result": {{
                "stopReason": "end_turn",
                "_meta": {{"antigravity": {{"turnUsage": {{"inputTokens": 9, "outputTokens": 5}}}}}},
            }},
        }}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    elif method in ("session/set_model", "session/set_config_option"):
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{}}}}) + "\n")
        sys.stdout.flush()
    elif method == "session/close":
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": mid, "result": {{}}}}) + "\n")
        sys.stdout.flush()
        break
    elif mid is not None:
        sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": mid, "error": {{"code": -32601, "message": "Method not found"}}}}) + "\n")
        sys.stdout.flush()
"#,
        state_path = state_file.to_string_lossy()
    );
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[tokio::test]
async fn craggemini_client_negotiates_acp_session_fork_v1_and_drives_lineage_fork_over_uds() {
    let tmp = ShortTempDir::new("oagyfork");
    let env_id = "gemini-dddddddddddddddddddddddd";
    let token = "tok-open-agy-fork-compat-0123456789";

    let host_sock = tmp.path().join("control.sock");
    let slot_dir = tmp.path().join("d").join("slot0");
    let acc_run_dir = slot_dir.join("acc");
    let home_dir = tmp.path().join("home");
    let app_dir = home_dir.join(".gemini").join("antigravity-cli");
    let work_dir = tmp.path().join("work");
    for d in [&slot_dir, &acc_run_dir, &app_dir, &work_dir] {
        fs::create_dir_all(d).unwrap();
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let oauth_path = app_dir.join("antigravity-oauth-token");
    fs::write(
        &oauth_path,
        r#"{"token":{"access_token":"dummy-fork-token"}}"#,
    )
    .unwrap();
    fs::set_permissions(&oauth_path, fs::Permissions::from_mode(0o600)).unwrap();

    let state_file = tmp.path().join("mock_sessions.json");
    let mock_agy = tmp.path().join("mock-agy-fork");
    write_fork_mock_agy(&mock_agy, &state_file);

    let sock_path = slot_dir.join("kernel.sock");
    fs::write(
        slot_dir.join("kernel.json"),
        json!({
            "kernel_backend": "open_agy",
            "internal_token": token,
            "vm_id": env_id,
            "accounts": [{ "account_id": env_id, "env_id": env_id }]
        })
        .to_string(),
    )
    .unwrap();

    let config = KernelConfig {
        kernel_backend: "open_agy".into(),
        run_dir: slot_dir.clone(),
        socket_path: Some(sock_path.clone()),
        internal_token: SecretString::new(token.into()),
        session_id: env_id.into(),
        vm_id: env_id.into(),
        model: "gemini-4-neon".into(),
        agy_bin: mock_agy,
        timeout_ms: 15_000,
        first_byte_timeout_ms: 5_000,
        idle_timeout_ms: 5_000,
        mcp_tool_timeout_ms: 5_000,
        accounts: vec![AccountConfig {
            account_id: env_id.into(),
            env_id: env_id.into(),
            agy_home: home_dir,
            gemini_dir: None,
            app_data_dir: "antigravity-cli".into(),
            work_dir,
            run_dir: acc_run_dir,
            proxy_id: "proxy-gw".into(),
            proxy_sha256: "f".repeat(64),
            proxy_url: Some("http://127.0.0.1:1".into()),
            max_concurrency: 2,
            model: "gemini-4-neon".into(),
            slot_seed: Some(SecretString::new(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            )),
            enabled: true,
            ..Default::default()
        }],
        ..Default::default()
    };

    let server_task = tokio::spawn(async move {
        let _ = agy_kernel::server::serve(config).await;
    });
    for _ in 0..100 {
        if sock_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(sock_path.exists(), "agy-kernel failed to bind kernel.sock");

    let ctrl_listener = tokio::net::UnixListener::bind(&host_sock).unwrap();
    let ctrl_task = tokio::spawn(async move {
        while let Ok((stream, _)) = ctrl_listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: http::Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(bytes::Bytes::from_static(br#"{"allowed":true}"#)))
                            .unwrap(),
                    )
                });
                let _ = srv_http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let client = CragGeminiClient::new(
        tmp.path().to_path_buf(),
        Arc::new(DummyFleet),
        Arc::new(ApiDirectClient::default()),
    )
    .with_host_socket(host_sock);

    let vm = VmRuntimeRecord {
        vm_id: CompactString::from(env_id),
        node_key: CompactString::from(format!("gemini_env:{env_id}")),
        account_id: Some(CompactString::from(env_id)),
        ..Default::default()
    };
    let endpoint_path = format!("/internal/v1/accounts/{env_id}/messages");

    // 1. Negotiates acp_session_fork_v1 = Some(true) from /internal/health.
    let caps = client
        .resolve_target_capabilities(Some(&vm), &endpoint_path, "gemini-4-neon")
        .await;
    assert_eq!(
        caps,
        Some(WorkerAcpCapabilities {
            acp_admission_v1: Some(true),
            acp_custom_agent_v1: Some(false),
            acp_session_fork_v1: Some(true),
        })
    );

    let base_cid = "cs_0123456789abcdef01234567";
    let branch_cid = "cs_fedcba9876543210fedcba98";

    let send_turn = |req_id: &str, conv_id: &str, state: &str, contents: Vec<serde_json::Value>| {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-craggemini-lineage-base",
            http::HeaderValue::from_static(base_cid),
        );
        headers.insert(
            "x-craggemini-lineage-state",
            http::HeaderValue::from_str(state).unwrap(),
        );
        OutboundRequest {
            endpoint_path: CompactString::from(endpoint_path.clone()),
            headers,
            payload: GeminiNativePayload {
                model: Some("gemini-4-neon".into()),
                contents: contents.clone(),
                ..Default::default()
            },
            transport_envelope: Some(json!({
                "request_id": req_id,
                "stream": true,
                "conversation_id": conv_id,
                "gateway_policy": {
                    "first_byte_timeout_ms": 5000,
                    "stream_idle_timeout_ms": 5000
                },
                "body": {
                    "model": "gemini-4-neon",
                    "contents": contents
                }
            })),
        }
    };

    // Turn 1: initial turn on base lineage.
    let t1_contents = vec![json!({"role": "user", "parts": [{"text": "ALPHA"}]})];
    let mut r1 = client
        .dispatch_gemini(
            Some(&vm),
            &send_turn("req_fork_1", base_cid, "unverified", t1_contents),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(r1.status, StatusCode::OK);
    let sse1 = String::from_utf8(r1.body.collect_bounded(64 * 1024).await.unwrap().to_vec()).unwrap();
    assert!(sse1.contains("SEEN:[ALPHA]"), "sse1={sse1}");

    // Turn 2: verified continuation on base lineage -> must continue without reset.
    let t2_contents = vec![
        json!({"role": "user", "parts": [{"text": "ALPHA"}]}),
        json!({"role": "model", "parts": [{"text": "SEEN:[ALPHA]"}]}),
        json!({"role": "user", "parts": [{"text": "BETA"}]}),
    ];
    let mut r2 = client
        .dispatch_gemini(
            Some(&vm),
            &send_turn("req_fork_2", base_cid, "verified", t2_contents),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(r2.status, StatusCode::OK);
    let sse2 = String::from_utf8(r2.body.collect_bounded(64 * 1024).await.unwrap().to_vec()).unwrap();
    assert!(sse2.contains("SEEN:[ALPHA,BETA]"), "sse2={sse2}");

    // Turn 2b: Orca-style rewind back to Turn 1 on branched conversation_id -> must fork!
    let t2b_contents = vec![
        json!({"role": "user", "parts": [{"text": "ALPHA"}]}),
        json!({"role": "model", "parts": [{"text": "SEEN:[ALPHA]"}]}),
        json!({"role": "user", "parts": [{"text": "GAMMA"}]}),
    ];
    let mut r3 = client
        .dispatch_gemini(
            Some(&vm),
            &send_turn("req_fork_3", branch_cid, "branched", t2b_contents),
            Duration::from_secs(5),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(r3.status, StatusCode::OK);
    let sse3 = String::from_utf8(r3.body.collect_bounded(64 * 1024).await.unwrap().to_vec()).unwrap();
    assert!(sse3.contains("SEEN:[ALPHA,GAMMA]"), "sse3={sse3}");
    assert!(!sse3.contains("BETA"), "rewound turn must not leak BETA: {sse3}");

    // Verify /internal/health counters prove real fork_ok == 1, fork_fallback == 0, resets == 0.
    let health_resp = hyper::client::conn::http1::handshake(TokioIo::new(
        tokio::net::UnixStream::connect(&sock_path).await.unwrap(),
    ))
    .await
    .unwrap();
    let (mut sender, conn) = health_resp;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let hreq = http::Request::builder()
        .method("GET")
        .uri("http://localhost/internal/health")
        .header("x-kin-internal-token", token)
        .body(Full::new(bytes::Bytes::new()))
        .unwrap();
    let hres = sender.send_request(hreq).await.unwrap();
    assert_eq!(hres.status(), StatusCode::OK);
    let hbody = http_body_util::BodyExt::collect(hres.into_body())
        .await
        .unwrap()
        .to_bytes();
    let health: serde_json::Value = serde_json::from_slice(&hbody).unwrap();
    assert_eq!(health["pool"]["fork_ok"], 1, "health={health}");
    assert_eq!(health["pool"]["fork_fallback"], 0, "health={health}");
    assert_eq!(health["pool"]["history_guard"]["continued"], 1, "health={health}");
    assert_eq!(health["pool"]["history_guard"]["resets"], 0, "health={health}");

    ctrl_task.abort();
    server_task.abort();
}
