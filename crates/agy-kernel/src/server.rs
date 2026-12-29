use crate::{
    acp::{
        AcpCancelHandle, AcpCapabilities, AcpEvent, AcpProcess, ForkError, ForkMessageId,
        SetModelOutcome,
        classify_upstream_error, eligibility_error, failure_notice_error, is_executor_error,
        is_failure_notice, probe_async_with_identity,
    },
    config::{AccountConfig, HistoryGuardMode, KernelConfig, validate_proxy_url},
    error::KernelError,
    fifo_diag::{FifoDiagnostics, sweep_stale_run_artifacts},
    fingerprint::scoped_conversation_key,
    history::{HistoryHash, SegmentBuilder, compute_predicted_prefix_hash, short_hash},
    isolation::{inspect_account_credential, validate_private_dir},
    lineage::{Checkpoint, Head, LineageLease, LineageState},
    mcp_bridge::{ClientTool, FunctionCall, MCP_SERVER_NAME, McpBridge, ResolveOutcome},
    pool::{
        AccountPool, AccountRegistry, KnownSession, ParkedContinuation, ParkedContinuationParts,
        TurnPermit, WarmSession,
    },
    protocol::{
        MIN_AGY_VERSION, ParsedTurn, ProviderResult, Usage, acp_prompt_blocks, bridge_tool_name,
        encode_partial_error_sse, encode_provider_result, encode_text_sse, gemini_finish_event,
        gemini_function_call_event, gemini_image_event, map_acp_stop_reason, parse_envelope,
        parse_enveloped_turn, parse_usage_from_acp, semver_meets_min,
    },
};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path as AxumPath, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use dashmap::{DashMap, Entry};
use futures_util::stream;
use parking_lot::{Mutex as SyncMutex, RwLock as SyncRwLock};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    os::unix::{
        fs::PermissionsExt,
        io::{FromRawFd, RawFd},
        net::UnixListener as StdUnixListener,
    },
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    net::UnixListener,
    sync::{Mutex, mpsc, oneshot, watch},
};

/// Transport ceiling for the UDS API. axum's implicit 2 MiB default would reject ordinary
/// multimodal or long-context turns before `max_request_bytes` is ever consulted; the slack
/// lets `parse_envelope` answer slightly oversized bodies with a structured 413.
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024 * 1024 + 64 * 1024;
const MAX_LINEAGE_BASE_BYTES: usize = 256;

struct ActiveTurnControl {
    cancel_tx: watch::Sender<bool>,
    acp_cancel: SyncMutex<Option<AcpCancelHandle>>,
    bridge: SyncMutex<Option<McpBridge>>,
}

type ActiveTurnMap = DashMap<(String, String), Arc<ActiveTurnControl>>;

/// RAII cleanup guard ensuring that if an HTTP client disconnects before SSE commit
/// (cancelling the `infer` future at any `.await`), the active-turn entry, loopback MCP
/// listener, and `agy` child process group are synchronously cleaned up with zero leak (N5).
struct ActiveTurnGuard {
    active: Arc<ActiveTurnMap>,
    key: (String, String),
    ctrl: Arc<ActiveTurnControl>,
    armed: bool,
}

impl ActiveTurnGuard {
    fn disarm(&mut self) {
        self.armed = false;
        self.active.remove(&self.key);
    }
}

impl Drop for ActiveTurnGuard {
    fn drop(&mut self) {
        if self.armed {
            self.active.remove(&self.key);
            let _ = self.ctrl.cancel_tx.send(true);
            if let Some(bridge) = self.ctrl.bridge.lock().as_ref() {
                bridge.abort();
            }
            if let Some(handle) = self.ctrl.acp_cancel.lock().as_ref() {
                handle.kill_sync();
            }
        }
    }
}

#[derive(Clone)]
pub struct ServerState {
    pub config: Arc<Mutex<KernelConfig>>,
    pub accounts: Arc<AccountRegistry>,
    pub ready: Arc<AtomicBool>,
    pub probed_caps: Arc<Mutex<Option<AcpCapabilities>>>,
    active: Arc<ActiveTurnMap>,
}

impl ServerState {
    pub fn new(config: KernelConfig) -> Self {
        let accounts = AccountRegistry::new(config.accounts.clone(), (&config).into());
        Self {
            config: Arc::new(Mutex::new(config)),
            accounts: Arc::new(accounts),
            ready: Arc::new(AtomicBool::new(true)),
            probed_caps: Arc::new(Mutex::new(None)),
            active: Arc::new(DashMap::new()),
        }
    }

    pub async fn probe_agy_capabilities(&self) {
        let (agy_bin, run_dir, install_id) = {
            let cfg = self.config.lock().await;
            let iid = cfg
                .accounts
                .first()
                .and_then(|acc| acc.installation_id.clone());
            (cfg.agy_bin.clone(), cfg.run_dir.clone(), iid)
        };
        if !agy_bin.is_file() {
            return;
        }
        let _ = std::fs::create_dir_all(&run_dir);
        if let Ok(caps) = probe_async_with_identity(&agy_bin, &run_dir, install_id).await {
            *self.probed_caps.lock().await = Some(caps);
        }
    }
}

pub async fn serve(config: KernelConfig) -> Result<(), KernelError> {
    serve_with_listen_fd(config, None).await
}

pub async fn serve_with_listen_fd(
    config: KernelConfig,
    listen_fd: Option<RawFd>,
) -> Result<(), KernelError> {
    let socket = config.socket_path.clone().expect("validated socket path");
    unsafe {
        libc::umask(0o077);
    }
    if !config.run_dir.exists() {
        std::fs::create_dir_all(&config.run_dir).map_err(|e| {
            KernelError::worker_unavailable(format!("cannot create run directory: {e}"))
        })?;
        std::fs::set_permissions(&config.run_dir, std::fs::Permissions::from_mode(0o700)).map_err(
            |e| KernelError::worker_unavailable(format!("cannot secure run directory: {e}")),
        )?;
    }
    validate_private_dir(&config.run_dir)?;

    let (listener, owns_socket_file) = if let Some(fd) = listen_fd {
        if fd <= 2 {
            return Err(KernelError::bad_request(
                "listen_fd must be an inherited descriptor > 2",
            ));
        }
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut stat) } == -1
            || stat.st_mode & libc::S_IFMT != libc::S_IFSOCK
        {
            return Err(KernelError::bad_request(
                "cannot bind kernel socket: listen_fd is not an open socket",
            ));
        }
        // Mark FD_CLOEXEC immediately so child `agy` processes never inherit the listening socket.
        let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        if rc == -1 {
            return Err(KernelError::worker_unavailable(format!(
                "cannot set FD_CLOEXEC on inherited listen_fd: {}",
                std::io::Error::last_os_error()
            )));
        }
        let std_listener = unsafe { StdUnixListener::from_raw_fd(fd) };
        std_listener.set_nonblocking(true).map_err(|e| {
            KernelError::worker_unavailable(format!("cannot configure inherited socket: {e}"))
        })?;
        let tokio_listener = UnixListener::from_std(std_listener).map_err(|e| {
            KernelError::worker_unavailable(format!("cannot adopt inherited socket: {e}"))
        })?;
        (tokio_listener, false)
    } else {
        if socket.exists() {
            return Err(KernelError::worker_unavailable(
                "refusing to replace an existing kernel socket",
            ));
        }
        let std_listener = StdUnixListener::bind(&socket).map_err(|e| {
            KernelError::worker_unavailable(format!("cannot bind kernel socket: {e}"))
        })?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o660)).map_err(|e| {
            KernelError::worker_unavailable(format!("cannot set kernel socket permissions: {e}"))
        })?;
        std_listener.set_nonblocking(true).map_err(|e| {
            KernelError::worker_unavailable(format!("cannot configure kernel socket: {e}"))
        })?;
        let tokio_listener = UnixListener::from_std(std_listener).map_err(|e| {
            KernelError::worker_unavailable(format!("cannot adopt kernel socket: {e}"))
        })?;
        (tokio_listener, true)
    };

    // Clean up orphaned turn-*.fifo and .acp-probe-* artifacts left by a prior killed kernel
    // instance. Safe ONLY here at startup before any probe or turn starts.
    {
        let mut swept_dirs = std::collections::HashSet::new();
        if swept_dirs.insert(config.run_dir.clone()) {
            let _ = sweep_stale_run_artifacts(&config.run_dir);
        }
        for acc in &config.accounts {
            if swept_dirs.insert(acc.run_dir.clone()) {
                let _ = sweep_stale_run_artifacts(&acc.run_dir);
            }
        }
    }

    let state = ServerState::new(config);
    state.probe_agy_capabilities().await;

    let reaper_state = state.clone();
    let reaper = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15));
        loop {
            interval.tick().await;
            reaper_state.accounts.reap_all().await;
            // A probe that lost the startup race must not leave capabilities unknown forever.
            if reaper_state.probed_caps.lock().await.is_none() {
                reaper_state.probe_agy_capabilities().await;
            }
        }
    });

    let app = router(state.clone());
    let serve_result = tokio::select! {
        result = axum::serve(listener, app) => result.map_err(|e| KernelError::worker_unavailable(format!("UDS server failed: {e}"))),
        _ = shutdown_signal() => Ok(()),
    };
    state.ready.store(false, Ordering::SeqCst);
    reaper.abort();
    state.accounts.shutdown_all().await;
    if owns_socket_file {
        let _ = std::fs::remove_file(&socket);
    }
    serve_result
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            futures_util::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = futures_util::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

pub fn router(state: ServerState) -> Router {
    Router::new()
        .route("/internal/health", get(health))
        .route("/internal/v1/messages", post(messages))
        .route(
            "/internal/v1/accounts/{id}/messages",
            post(account_messages),
        )
        .route("/internal/v1/responses/compact", post(compact))
        .route(
            "/internal/v1/accounts/{id}/responses/compact",
            post(account_compact),
        )
        .route("/internal/v1/images/generations", post(images_unsupported))
        .route("/internal/v1/images/edits", post(images_unsupported))
        .route(
            "/internal/v1/accounts/{id}/images/generations",
            post(account_images_unsupported),
        )
        .route(
            "/internal/v1/accounts/{id}/images/edits",
            post(account_images_unsupported),
        )
        .route("/internal/v1/cancel", post(cancel))
        .route("/internal/v1/accounts/{id}/cancel", post(account_cancel))
        .route("/internal/v1/policy", put(policy))
        .route("/internal/v1/accounts", post(register_account))
        .route("/internal/v1/accounts/{id}", delete(remove_account))
        .route("/internal/v1/accounts/{id}/scale", post(scale_account))
        .route("/internal/v1/accounts/{id}/proxy", post(proxy_account))
        .route("/internal/v1/accounts/{id}/lifecycle", post(lifecycle))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .with_state(state)
}

async fn authenticate(headers: &HeaderMap, state: &ServerState) -> Result<(), KernelError> {
    let first = headers
        .get("x-kin-internal-token")
        .and_then(|v| v.to_str().ok());
    let second = headers
        .get("x-internal-token")
        .and_then(|v| v.to_str().ok());
    if let (Some(a), Some(b)) = (first, second) {
        if a.as_bytes().ct_eq(b.as_bytes()).unwrap_u8() != 1 {
            return Err(KernelError::unauthorized());
        }
    }
    let supplied = first.or(second).ok_or_else(KernelError::unauthorized)?;
    let config = state.config.lock().await;
    if config
        .internal_token
        .expose()
        .as_bytes()
        .ct_eq(supplied.as_bytes())
        .unwrap_u8()
        != 1
    {
        return Err(KernelError::unauthorized());
    }
    Ok(())
}

async fn health(State(state): State<ServerState>, headers: HeaderMap) -> Response {
    if let Err(error) = authenticate(&headers, &state).await {
        return error_response(error);
    }
    let probed = state.probed_caps.lock().await.clone();
    let agy_version = probed
        .as_ref()
        .and_then(|c| c.version.clone())
        .unwrap_or_else(|| "unknown".into());
    let agy_compatible = semver_meets_min(&agy_version, MIN_AGY_VERSION);
    let mcp_http = probed.as_ref().is_some_and(|c| c.mcp_http);
    let session_fork = probed.as_ref().is_some_and(|c| c.fork);
    let history_guard = state.config.lock().await.history_guard;

    let pools = state.accounts.all();
    let mut accounts = Vec::with_capacity(pools.len());
    let mut total_max_concurrency = 0u64;
    let mut total_active_slots = 0u64;
    let mut total_idle_slots = 0u64;
    let mut total_parked = 0u64;
    let mut total_queued = 0u64;
    let mut lineage_count = 0usize;
    let mut checkpoint_count = 0usize;
    // continued, resets, shadow, tool history, fork ok, fork fallback, resume ok, resume fallback, disk bytes, disk deleted
    let mut rewind = [0u64; 10];

    for pool in pools {
        let lineages = pool.lineages();
        lineage_count += lineages.lineage_count();
        checkpoint_count += lineages.checkpoint_count();
        let stats = &lineages.stats;
        for (total, counter) in rewind.iter_mut().zip([
            &stats.continued,
            &stats.resets,
            &stats.shadow_mismatch,
            &stats.tool_history_mismatch,
            &stats.fork_ok,
            &stats.fork_fallback,
            &stats.resume_ok,
            &stats.resume_fallback,
            &stats.disk_bytes,
            &stats.disk_sessions_deleted,
        ]) {
            *total += counter.load(Ordering::Relaxed);
        }
        let cfg = pool.config_snapshot();
        let cred_ok = inspect_account_credential(&cfg)
            .map(|v| v.present)
            .unwrap_or(false);
        let active = pool.active() as u64;
        let idle = pool.idle_session_count().await as u64;
        let parked = pool.parked_count().await as u64;
        let queued = pool.queued_count() as u64;
        let circuit_code = pool.circuit_code();
        let max_c = pool.max_concurrency() as u64;
        total_max_concurrency += max_c;
        total_active_slots += active;
        total_idle_slots += idle;
        total_parked += parked;
        total_queued += queued;
        accounts.push(json!({
            "account_id": cfg.account_id,
            "enabled": cfg.enabled,
            "paused": pool.is_paused(),
            "credential_ready": cred_ok,
            "active_slots": active,
            "queued_requests": queued,
            "max_concurrency": max_c,
            "live_sessions": idle + parked,
            "parked_continuations": parked,
            "circuit_open": circuit_code.is_some(),
            "circuit_code": circuit_code,
        }));
    }

    let credential_ready = !accounts.is_empty()
        && accounts.iter().all(|entry| {
            entry
                .get("credential_ready")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        });
    // Only claim ACP admission once `agy acp` has actually initialized in this sandbox.
    let acp_ready = probed.is_some();
    let mut cap_list = vec!["provider_result_v2", "gemini"];
    if acp_ready {
        cap_list.insert(0, "acp_admission_v1");
    }
    if mcp_http {
        cap_list.push("mcp_http_tools_v1");
    }
    if session_fork {
        cap_list.extend(["acp_session_fork_v1", "session_fork"]);
    }
    let ready = state.ready.load(Ordering::SeqCst);
    let payload = json!({
        "ready": ready,
        "ok": true,
        "needs_recovery": false,
        "engine": "open_agy",
        "kernel_version": env!("CARGO_PKG_VERSION"),
        "agy_version": agy_version,
        "min_agy_version": MIN_AGY_VERSION,
        "agy_version_compatible": agy_compatible,
        "credential_ready": credential_ready,
        "pool": {
            "enabled": true,
            "ready": ready,
            "active_slots": total_active_slots,
            "queued_requests": total_queued,
            "idle_slots": total_idle_slots,
            "parked_continuations": total_parked,
            "max_concurrency": total_max_concurrency,
            "history_guard": {
                "mode": history_guard,
                "continued": rewind[0],
                "resets": rewind[1],
                "shadow_mismatch": rewind[2],
                "tool_history_mismatch": rewind[3],
            },
            "fork_ok": rewind[4],
            "fork_fallback": rewind[5],
            "resume_ok": rewind[6],
            "resume_fallback": rewind[7],
            "lineage_count": lineage_count,
            "checkpoint_count": checkpoint_count,
            "session_disk_bytes": rewind[8],
            "session_disk_deleted": rewind[9],
        },
        "capabilities": cap_list,
        "protocol_capabilities": {
            "acp_admission_v1": acp_ready,
            "acp_custom_agent_v1": false,
            "provider_result_v2": true,
            "gemini": true,
            "mcp_http_tools_v1": mcp_http,
            "acp_session_fork_v1": session_fork,
            "session_fork": session_fork,
            "image_generation_v1": false,
            "agy_version": agy_version,
            "min_agy_version": MIN_AGY_VERSION,
            "agy_version_compatible": agy_compatible,
            "max_acp_prompt_text_bytes": crate::protocol::MAX_PROMPT_TEXT_BYTES,
            "prompt_overflow_policy": "truncate",
        },
        "accounts": accounts,
    });
    (StatusCode::OK, Json(payload)).into_response()
}

async fn messages(State(state): State<ServerState>, headers: HeaderMap, body: Bytes) -> Response {
    infer(state, headers, body, None, false).await
}

async fn account_messages(
    State(state): State<ServerState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    infer(state, headers, body, Some(id), false).await
}

async fn compact(State(state): State<ServerState>, headers: HeaderMap, body: Bytes) -> Response {
    infer(state, headers, body, None, true).await
}

async fn account_compact(
    State(state): State<ServerState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    infer(state, headers, body, Some(id), true).await
}

async fn images_unsupported(State(state): State<ServerState>, headers: HeaderMap) -> Response {
    if let Err(error) = authenticate(&headers, &state).await {
        return error_response(error);
    }
    error_response(KernelError::unsupported(
        "image generation endpoints require image_generation_v1 capability (not yet verified for open_agy)",
    ))
}

async fn account_images_unsupported(
    State(state): State<ServerState>,
    AxumPath(_id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    images_unsupported(State(state), headers).await
}

fn header_flag(headers: &HeaderMap, name: &str) -> bool {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "yes"))
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn extract_client_tools(parsed: &ParsedTurn) -> Vec<ClientTool> {
    parsed
        .tools
        .iter()
        .flat_map(|tool| {
            tool.get("functionDeclarations")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .filter_map(|decl| {
            Some(ClientTool {
                original_name: decl.get("name")?.as_str()?.to_owned(),
                schema: decl
                    .get("parameters")
                    .or_else(|| decl.get("input_schema"))
                    .cloned()
                    .unwrap_or_else(|| json!({"type":"object"})),
                description: decl
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            })
        })
        .collect()
}

/// Model output carried by one `session/update`.
enum ModelOutput<'a> {
    Text { text: &'a str, thought: bool },
    Image { mime: &'a str, data: &'a str },
}

impl ModelOutput<'_> {
    fn encode(&self) -> String {
        match self {
            Self::Text { text, thought } => encode_text_sse(text, *thought),
            Self::Image { mime, data } => gemini_image_event(mime, data),
        }
    }
}

fn parse_acp_update(message: &Value) -> Option<ModelOutput<'_>> {
    let update = model_update(message)?;
    let thought = update["sessionUpdate"] == "agent_thought_chunk";
    let content = update.get("content").unwrap_or(update);
    if content.get("type").and_then(Value::as_str) == Some("image") {
        let mime = content
            .get("mimeType")
            .and_then(Value::as_str)
            .unwrap_or("image/png");
        if let Some(data) = content.get("data").and_then(Value::as_str) {
            return Some(ModelOutput::Image { mime, data });
        }
    }
    [content, update]
        .into_iter()
        .filter_map(|source| source.get("text").and_then(Value::as_str))
        .find(|text| !text.is_empty())
        .map(|text| ModelOutput::Text { text, thought })
}

/// The `update` object of a model output chunk. Everything else (`user_message_chunk` echoes,
/// tool calls, plans, usage, session info) is session metadata.
fn model_update(message: &Value) -> Option<&Value> {
    if message.get("method").and_then(Value::as_str) != Some("session/update") {
        return None;
    }
    let params = message.get("params")?;
    let update = params.get("update").unwrap_or(params);
    let kind = update.get("sessionUpdate").and_then(Value::as_str)?;
    matches!(kind, "agent_message_chunk" | "agent_thought_chunk").then_some(update)
}

/// Extracts cumulative ACP `turnUsage` from `session/update` (`sessionUpdate == "usage_update"`).
fn parse_usage_update(acp_session_id: &str, message: &Value) -> Option<Usage> {
    if message.get("method").and_then(Value::as_str) != Some("session/update") {
        return None;
    }
    let foreign = message
        .pointer("/params/sessionId")
        .and_then(Value::as_str)
        .is_some_and(|id| id != acp_session_id);
    if foreign {
        return None;
    }
    let params = message.get("params")?;
    let update = params.get("update").unwrap_or(params);
    if update.get("sessionUpdate").and_then(Value::as_str) != Some("usage_update") {
        return None;
    }
    parse_usage_from_acp(update)
}

/// What the model has produced for the current HTTP request.
#[derive(Default)]
struct TurnOutput {
    /// Chat text shaped like agy's failure notice, withheld until the next event shows whether
    /// the turn really ended there.
    held_notice: Option<String>,
    /// Everything delivered to the client, to recognize it when it comes back as history.
    emitted: SegmentBuilder,
    /// Last valid step id of the ACP turn, which may span several HTTP requests.
    last_message_id: Option<ForkMessageId>,
    /// Latest cumulative ACP `turnUsage` observed via `usage_update` in the current prompt turn.
    latest_turn_usage: Option<Usage>,
    /// Cumulative ACP `turnUsage` already emitted across earlier `tool_use` responses in this
    /// prompt turn so subsequent steps emit only their incremental delta.
    reported_turn_usage: Usage,
}

impl TurnOutput {
    /// Encodes one ACP notification for the client, withholding a possible failure notice.
    fn absorb(&mut self, acp_session_id: &str, message: &Value) -> Option<String> {
        self.record_usage_update(acp_session_id, message);
        let output = parse_acp_update(message);
        self.record_message_id(acp_session_id, message);
        let notice = match output {
            Some(ModelOutput::Text {
                text,
                thought: false,
            }) if is_failure_notice(text) => Some(text.to_owned()),
            Some(_) => None,
            None => return None,
        };
        // Any further output proves an earlier candidate was ordinary text: release it in order.
        let released = self.release_notice();
        self.held_notice = notice;
        if self.held_notice.is_some() {
            return released;
        }
        let output = output?;
        match &output {
            ModelOutput::Text {
                text,
                thought: false,
            } => self.emitted.push_text(text),
            ModelOutput::Text { .. } => {}
            ModelOutput::Image { mime, data } => self.emitted.push_media(mime, data),
        }
        Some(released.unwrap_or_default() + &output.encode())
    }

    fn record_usage_update(&mut self, acp_session_id: &str, message: &Value) {
        if let Some(usage) = parse_usage_update(acp_session_id, message) {
            match self.latest_turn_usage.as_mut() {
                Some(cur) => cur.advance_from(&usage),
                None => self.latest_turn_usage = Some(usage),
            }
        }
    }

    /// Computes and commits the incremental usage delta for the current HTTP response.
    ///
    /// When `final_total` is `Some` (`session/prompt` completed), it monotonically advances
    /// `latest_turn_usage` rather than overwriting it (preventing a smaller/reset final total
    /// from zeroing out real token usage already seen in `usage_update`). Returns `None` when no
    /// usage has been observed or when the cumulative total did not advance since the previous
    /// emitted step (e.g. a local drain of a queued parallel tool call, or a post-tool failure
    /// notice with no new billed model step).
    fn take_step_usage(&mut self, final_total: Option<Usage>) -> Option<Usage> {
        if let Some(total) = final_total {
            match self.latest_turn_usage.as_mut() {
                Some(cur) => cur.advance_from(&total),
                None => self.latest_turn_usage = Some(total),
            }
        }
        let total = self.latest_turn_usage.clone()?;
        let delta = total.delta_since(&self.reported_turn_usage);
        self.reported_turn_usage.advance_from(&total);
        (!delta.is_zero()).then_some(delta)
    }

    fn release_notice(&mut self) -> Option<String> {
        let text = self.held_notice.take()?;
        self.emitted.push_text(&text);
        Some(encode_text_sse(&text, false))
    }

    fn record_calls(&mut self, calls: &[FunctionCall]) {
        for call in calls {
            self.emitted.push_call(
                &call.original_tool_name,
                Some(&call.arguments),
                Some(&call.call_id),
            );
        }
    }

    fn record_message_id(&mut self, acp_session_id: &str, message: &Value) {
        let foreign = message
            .pointer("/params/sessionId")
            .and_then(Value::as_str)
            .is_some_and(|id| id != acp_session_id);
        let id = model_update(message)
            .and_then(|update| update.get("messageId"))
            .and_then(Value::as_str)
            .and_then(ForkMessageId::parse);
        if !foreign && id.is_some() {
            self.last_message_id = id;
        }
    }
}

enum TurnItem {
    Chunk(String),
    ToolCalls {
        /// Model output emitted before the calls but not yet streamed to the client.
        leading_chunks: Vec<String>,
        calls: Vec<FunctionCall>,
        usage: Option<Usage>,
    },
    Finished {
        trailing_chunks: Vec<String>,
        stop_reason: &'static str,
        usage: Option<Usage>,
        returned_process: Option<AcpProcess>,
    },
    Failed(KernelError),
}

struct ActiveStreamContext {
    pool: Arc<AccountPool>,
    _permit: TurnPermit,
    active_guard: ActiveTurnGuard,
    public_conversation_id: String,
    scoped_conversation_id: String,
    acp_session_id: String,
    reported_model: String,
    session_identity: [u8; 32],
    pool_generation: u64,
    ephemeral: bool,
    max_live_sessions: usize,
    circuit_failure_threshold: usize,
    circuit_open_ms: u64,
    mcp_tool_timeout: Duration,
    idle_timeout: Duration,
    turn_deadline: Option<Instant>,
    max_event_bytes: usize,
    max_response_bytes: usize,
    emitted_bytes: usize,
    event_rx: Option<mpsc::Receiver<AcpEvent>>,
    output: TurnOutput,
    /// `H_m` and `m` of the request being answered.
    input_hash: HistoryHash,
    input_segments: usize,
    /// See [`Head::diverged`].
    diverged: bool,
    fork_capable: bool,
    /// agy ended the turn with a plain `end_turn`.
    clean_end: bool,
    /// True when this HTTP request resumed a parked tool continuation (Branch A).
    resumed_continuation: bool,
    call_rx: Option<mpsc::UnboundedReceiver<FunctionCall>>,
    done_rx: oneshot::Receiver<(Result<Value, KernelError>, Option<AcpProcess>)>,
    cancel_rx: watch::Receiver<bool>,
    cancel_handle: AcpCancelHandle,
    allowed_mcp_tools: Arc<SyncRwLock<Vec<String>>>,
    bridge: Option<McpBridge>,
    lease: LineageLease,
    fifo: FifoDiagnostics,
}

impl ActiveStreamContext {
    fn head(&self, checkpoint_key: Option<HistoryHash>) -> Head {
        Head {
            input_hash: self.input_hash,
            input_segments: self.input_segments,
            emitted: self.output.emitted.normalized(),
            checkpoint_key,
            diverged: self.diverged,
        }
    }

    /// Makes a completed turn available to later rewinds.
    fn commit_checkpoint(&mut self) -> Option<HistoryHash> {
        let eligible = self.pool.lineage_policy().forks_enabled()
            && self.fork_capable
            && self.clean_end
            && !self.ephemeral
            && !self.diverged
            && self.input_segments > 0;
        let message_id = self.output.last_message_id.take().filter(|_| eligible)?;
        let key =
            compute_predicted_prefix_hash(self.input_hash, &self.output.emitted.normalized());
        self.pool.lineages().commit_checkpoint(
            self.lease.key(),
            key,
            Checkpoint {
                acp_session_id: self.acp_session_id.clone(),
                message_id,
                session_identity: self.session_identity,
            },
        );
        Some(key)
    }
}

fn drain_buffered_chunks(ctx: &mut ActiveStreamContext) -> Vec<String> {
    let mut chunks = Vec::new();
    if let Some(rx) = ctx.event_rx.as_mut() {
        while let Ok(AcpEvent::Notification(message)) = rx.try_recv() {
            chunks.extend(ctx.output.absorb(&ctx.acp_session_id, &message));
        }
    }
    chunks
}

/// Digest of everything fixed at `session/new` time. A live or resumable ACP session may only
/// be reused by a turn with the same system prompt. (Model and thinking level can be switched
/// on a live session.)
fn session_identity(parsed: &ParsedTurn) -> [u8; 32] {
    Sha256::digest(parsed.system_prompt.as_bytes()).into()
}

async fn poll_next_item(ctx: &mut ActiveStreamContext, wait_budget: Duration) -> TurnItem {
    let effective_budget = if let Some(deadline_at) = ctx.turn_deadline {
        let remaining_total = deadline_at
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);
        if remaining_total.is_zero() {
            return TurnItem::Failed(KernelError::timeout("turn total timeout exceeded"));
        }
        wait_budget.min(remaining_total)
    } else {
        wait_budget
    };
    let deadline = tokio::time::sleep(effective_budget);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            biased;
            changed = ctx.cancel_rx.changed() => {
                if changed.is_ok() && *ctx.cancel_rx.borrow() {
                    return TurnItem::Failed(KernelError::worker_unavailable("request cancelled"));
                }
            }
            maybe_call = async {
                if let Some(rx) = ctx.call_rx.as_mut() {
                    rx.recv().await
                } else {
                    futures_util::future::pending().await
                }
            } => {
                if let Some(first_call) = maybe_call {
                    let mut batch = vec![first_call];
                    // Short 30ms coalescing window for parallel tool calls emitted in the same model step.
                    let batch_deadline = tokio::time::sleep(Duration::from_millis(30));
                    tokio::pin!(batch_deadline);
                    loop {
                        tokio::select! {
                            _ = &mut batch_deadline => break,
                            next = async {
                                if let Some(rx) = ctx.call_rx.as_mut() {
                                    rx.recv().await
                                } else {
                                    futures_util::future::pending().await
                                }
                            } => {
                                match next {
                                    Some(c) => batch.push(c),
                                    None => break,
                                }
                            }
                        }
                    }
                    // The call arrives over HTTP while its preceding text and `usage_update` arrive
                    // over stdout. Flush them now so this HTTP response carries the exact step delta.
                    let mut leading_chunks = drain_buffered_chunks(ctx);
                    leading_chunks.extend(ctx.output.release_notice());
                    ctx.output.record_calls(&batch);
                    let usage = ctx.output.take_step_usage(None);
                    return TurnItem::ToolCalls {
                        leading_chunks,
                        calls: batch,
                        usage,
                    };
                } else {
                    ctx.call_rx = None;
                }
            }
            maybe_event = async {
                if let Some(rx) = ctx.event_rx.as_mut() {
                    rx.recv().await
                } else {
                    futures_util::future::pending().await
                }
            } => {
                match maybe_event {
                    Some(AcpEvent::Notification(msg)) => {
                        if let Some(sse) = ctx.output.absorb(&ctx.acp_session_id, &msg) {
                            return TurnItem::Chunk(sse);
                        }
                    }
                    None => {
                        ctx.event_rx = None;
                    }
                }
            }
            done = &mut ctx.done_rx => {
                // Drain any buffered notifications emitted right before the JSON-RPC response.
                let mut trailing_chunks = drain_buffered_chunks(ctx);
                ctx.event_rx = None;
                match done {
                    Ok((Ok(result), proc_opt)) => {
                        let raw_stop = result
                            .get("stopReason")
                            .or_else(|| result.get("stop_reason"))
                            .and_then(Value::as_str);
                        if raw_stop == Some("cancelled") {
                            // An interrupted turn is not a completed one: never report STOP.
                            return TurnItem::Failed(KernelError::worker_unavailable(
                                "agy ACP turn was cancelled",
                            ));
                        }
                        ctx.clean_end = raw_stop == Some("end_turn");
                        let stop_reason = map_acp_stop_reason(raw_stop);
                        let raw_usage = parse_usage_from_acp(&result);
                        let usage = ctx.output.take_step_usage(raw_usage);
                        if let Some(text) = ctx.output.held_notice.as_deref() {
                            // agy reports a dead turn (including a failed model step after a tool
                            // call where cumulative `raw_usage` is still `Some` from step 1) as
                            // chat text plus `end_turn`. Real model output for this step always
                            // advances incremental `usage`; an executor error never is one.
                            if usage.is_none() || is_executor_error(text) {
                                return TurnItem::Failed(failure_notice_error(text));
                            }
                        }
                        trailing_chunks.extend(ctx.output.release_notice());
                        return TurnItem::Finished {
                            trailing_chunks,
                            stop_reason,
                            usage,
                            returned_process: proc_opt,
                        };
                    }
                    Ok((Err(err), _)) => {
                        // Only consult FIFO diagnostics for opaque process/transport failures;
                        // never let FIFO lines override structured JSON-RPC errors (M2).
                        if err.code == "gemini_native_worker_unavailable" {
                            if let Some(diag) = ctx.fifo.snapshot_after_failure().into_iter().last()
                            {
                                return TurnItem::Failed(eligibility_error(&diag));
                            }
                        }
                        return TurnItem::Failed(err);
                    }
                    Err(_) => {
                        if let Some(diag) = ctx.fifo.snapshot_after_failure().into_iter().last() {
                            return TurnItem::Failed(eligibility_error(&diag));
                        }
                        return TurnItem::Failed(KernelError::worker_unavailable("agy ACP task terminated unexpectedly"));
                    }
                }
            }
            _ = &mut deadline => {
                // agy retries 429/5xx silently for about two minutes. Report what it is stuck on
                // rather than a bare timeout, so the gateway can cool down or fail over.
                let retrying = ctx.fifo.last_retry_reason();
                return TurnItem::Failed(
                    retrying
                        .as_deref()
                        .and_then(classify_upstream_error)
                        .unwrap_or_else(|| KernelError::timeout("native first byte timed out")),
                );
            }
        }
    }
}

async fn infer(
    state: ServerState,
    headers: HeaderMap,
    body: Bytes,
    account_id: Option<String>,
    force_ephemeral: bool,
) -> Response {
    if let Err(error) = authenticate(&headers, &state).await {
        return error_response(error);
    }
    let (
        max_request_bytes,
        max_response_bytes,
        max_event_bytes,
        agy_bin,
        default_model,
        timeout_ms,
        first_byte_timeout_ms,
        idle_timeout_ms,
        queue_timeout_ms,
        mcp_tool_timeout_ms,
        max_queue,
        max_live_sessions,
        circuit_failure_threshold,
        circuit_open_ms,
    ) = {
        let cfg = state.config.lock().await;
        (
            cfg.max_request_bytes,
            cfg.max_response_bytes,
            cfg.max_event_bytes,
            cfg.agy_bin.clone(),
            cfg.model.clone(),
            cfg.timeout_ms,
            cfg.first_byte_timeout_ms,
            cfg.idle_timeout_ms,
            cfg.queue_timeout_ms,
            cfg.mcp_tool_timeout_ms,
            cfg.max_queue,
            cfg.max_live_acp_sessions_per_account,
            cfg.circuit_failure_threshold,
            cfg.circuit_open_ms,
        )
    };

    let envelope = match parse_envelope(&body, max_request_bytes) {
        Ok(env) => env,
        Err(error) => return error_response(error),
    };
    let turn = match parse_enveloped_turn(envelope, &default_model) {
        Ok(turn) => turn,
        Err(error) => return error_response(error),
    };
    if turn
        .parsed
        .response_modalities
        .iter()
        .any(|m| m == "IMAGE")
    {
        return error_response(KernelError::unsupported(
            "IMAGE response modality requires image_generation_v1 capability",
        ));
    }

    let stream_requested = turn.envelope.stream
        || headers
            .get("accept")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.contains("text/event-stream"));
    if !stream_requested {
        return error_response(KernelError::unsupported(
            "only streaming inference is available",
        ));
    }

    let pool = if let Some(id) = account_id {
        state.accounts.get(&id)
    } else {
        state.accounts.all().into_iter().find(|p| p.is_enabled())
    };
    let Some(pool) = pool else {
        return error_response(KernelError::new(
            StatusCode::NOT_FOUND,
            "gemini_model_unavailable",
            "no matching account is available",
        ));
    };
    let account_cfg = pool.config_snapshot();
    match inspect_account_credential(&account_cfg) {
        Ok(cred) if cred.present => {}
        // Keep "wrong identity" distinguishable from "not signed in" in the message.
        Err(error) if error.status == StatusCode::UNAUTHORIZED => return error_response(error),
        _ => return error_response(KernelError::oauth_required()),
    }

    let raw_conversation_id = header_str(&headers, "x-craggemini-conversation-id")
        .or_else(|| {
            if turn.envelope.conversation_id.is_empty() {
                None
            } else {
                Some(turn.envelope.conversation_id.clone())
            }
        })
        .unwrap_or_else(|| format!("conv_{}", uuid::Uuid::new_v4().simple()));

    let session_reset = header_flag(&headers, "x-craggemini-session-reset");
    let ephemeral =
        force_ephemeral || header_flag(&headers, "x-craggemini-session-ephemeral");

    let lineage_header = header_str(&headers, "x-craggemini-lineage-base");
    let lineage_base = lineage_header
        .clone()
        .filter(|base| base.len() <= MAX_LINEAGE_BASE_BYTES);
    let lineage_state = if lineage_header.is_some() && lineage_base.is_none() {
        LineageState::Unverified
    } else {
        LineageState::parse(header_str(&headers, "x-craggemini-lineage-state").as_deref())
    };
    let lineage_base = lineage_base.unwrap_or_else(|| raw_conversation_id.clone());

    let queue_budget = Duration::from_millis(
        turn.envelope
            .gateway_policy
            .get("queue_timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(queue_timeout_ms)
            .min(3_600_000),
    );
    let permit = match pool
        .acquire_queued(&raw_conversation_id, max_queue, queue_budget)
        .await
    {
        Ok(permit) => permit,
        Err(error) => return error_response(error),
    };

    // Determine effective reset epoch and account-salted scoped conversation key.
    let old_epoch = pool.current_reset_epoch(&raw_conversation_id);
    let old_scoped = scoped_conversation_key(&account_cfg, &raw_conversation_id, old_epoch);
    let lineage_key_of = |base: &str| {
        scoped_conversation_key(&account_cfg, base, pool.current_reset_epoch(base))
    };
    let scoped_conversation_id = if session_reset {
        pool.drop_conversation_state(&old_scoped).await;
        if lineage_base == raw_conversation_id {
            pool.lineages().retire(&old_scoped);
        } else {
            // Other branches of the same lineage may still be running.
            pool.lineages().clear_checkpoints(&lineage_key_of(&lineage_base));
        }
        let new_epoch = pool.bump_reset_epoch(&raw_conversation_id);
        scoped_conversation_key(&account_cfg, &raw_conversation_id, new_epoch)
    } else {
        old_scoped
    };
    let lineage_key = lineage_key_of(&lineage_base);

    // Anti-replay check for any functionResponse call_id carried by this turn. A turn that is
    // rebuilt from its own full history never touches a live tool call, so it is exempt.
    let can_rebuild = session_reset || turn.parsed.tool_results_self_contained;
    if !can_rebuild
        && turn
            .parsed
            .function_responses
            .iter()
            .filter_map(|fr| fr.call_id.as_deref())
            .any(|cid| pool.is_call_consumed(cid))
    {
        return error_response(KernelError::conflict(
            "tool_result replayed: call_id was already consumed",
        ));
    }

    let request_id = if turn.envelope.request_id.is_empty() {
        format!("req_{}", uuid::Uuid::new_v4().simple())
    } else {
        turn.envelope.request_id.clone()
    };
    let active_key = (account_cfg.account_id.clone(), request_id.clone());

    let (cancel_tx, cancel_rx) = watch::channel(false);
    let active_ctrl = Arc::new(ActiveTurnControl {
        cancel_tx,
        acp_cancel: SyncMutex::new(None),
        bridge: SyncMutex::new(None),
    });
    match state.active.entry(active_key.clone()) {
        Entry::Occupied(_) => {
            return error_response(KernelError::conflict(
                "duplicate active request_id for this account",
            ));
        }
        Entry::Vacant(slot) => {
            slot.insert(Arc::clone(&active_ctrl));
        }
    }
    let mut active_guard = ActiveTurnGuard {
        active: Arc::clone(&state.active),
        key: active_key.clone(),
        ctrl: Arc::clone(&active_ctrl),
        armed: true,
    };

    let first_byte_budget = Duration::from_millis(
        turn.envelope
            .gateway_policy
            .get("first_byte_timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(first_byte_timeout_ms)
            .clamp(50, 3_600_000),
    );
    let idle_budget = Duration::from_millis(
        turn.envelope
            .gateway_policy
            .get("stream_idle_timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(idle_timeout_ms)
            .clamp(50, 3_600_000),
    );
    let mcp_timeout = Duration::from_millis(mcp_tool_timeout_ms.clamp(100, 3_600_000));
    let turn_deadline = if timeout_ms == 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_millis(timeout_ms.clamp(100, 3_600_000)))
    };
    let session_identity = session_identity(&turn.parsed);
    let has_tool_results = !turn.parsed.function_responses.is_empty();
    let input_hash = *turn
        .parsed
        .segment_hashes
        .last()
        .expect("the history digest always starts with H_0");

    // Tool results normally resume the parked ACP turn. When that turn is gone (kernel restart,
    // slot switch, eviction, lost response) or no longer matches, a request that carries the
    // complete call history is replayed on a fresh session instead of failing forever.
    let mut parked = None;
    if has_tool_results && !session_reset {
        parked = pool.take_parked_continuation(&scoped_conversation_id).await;
        let resumable = parked.as_ref().is_some_and(|cont| {
            (cont.model.is_empty()
                || turn.parsed.model.is_empty()
                || cont.model == turn.parsed.model)
                && cont.bridge().is_some_and(|bridge| {
                    turn.parsed
                        .function_responses
                        .iter()
                        .all(|fr| bridge.awaits_result(fr.call_id.as_deref(), &fr.name))
                })
        });
        if can_rebuild && !resumable {
            if let Some(stale) = parked.take() {
                stale.abort().await;
            }
        } else if parked.is_none() {
            active_guard.disarm();
            return error_response(KernelError::conflict(
                "no suspended tool continuation for this conversation",
            ));
        }
    }

    // Branch A: Resume a parked HTTP MCP tool continuation when trailing functionResponses arrive!
    let mut stream_ctx = if let Some(cont) = parked {
        if cont.account_id != account_cfg.account_id {
            cont.abort().await;
            active_guard.disarm();
            return error_response(KernelError::conflict(
                "tool continuation account mismatch",
            ));
        }
        if !turn.parsed.model.is_empty()
            && !cont.model.is_empty()
            && turn.parsed.model != cont.model
        {
            cont.abort().await;
            active_guard.disarm();
            return error_response(KernelError::conflict(
                "cannot change model during suspended tool continuation",
            ));
        }

        // Apply any updated tool list (including clearing tools when `tools: []`) or tool_choice=none,
        // and propagate bridged tool names into the live ACP permission callback allowlist (M6).
        if turn.parsed.tools_declared || turn.parsed.tool_choice_none {
            let updated_tools = extract_client_tools(&turn.parsed);
            let updated_bridged: Vec<String> = updated_tools
                .iter()
                .map(|t| bridge_tool_name(&t.original_name))
                .collect();
            if let Some(bridge_ref) = cont.bridge() {
                if turn.parsed.tools_declared {
                    bridge_ref.update_tools(updated_tools, turn.parsed.tool_choice_none);
                    cont.update_allowed_mcp_tools(updated_bridged);
                } else {
                    bridge_ref.update_tools(updated_tools, true);
                }
            }
        }

        let mut resolved_any = false;
        let trailing_note = turn.parsed.latest_user_text.trim();
        let last_fr_idx = turn.parsed.function_responses.len().saturating_sub(1);
        for (idx, fr) in turn.parsed.function_responses.iter().enumerate() {
            let Some(bridge_ref) = cont.bridge() else {
                break;
            };
            let mut resolved_val = fr.response.clone();
            // Preserve any accompanying user text sent alongside trailing functionResponse (M8).
            if idx == last_fr_idx && !trailing_note.is_empty() {
                resolved_val = match resolved_val {
                    Value::Object(mut obj) => {
                        obj.entry("user_note".to_owned())
                            .or_insert_with(|| Value::String(trailing_note.to_owned()));
                        Value::Object(obj)
                    }
                    Value::String(s) => Value::String(format!("{s}\n\n[User Note]: {trailing_note}")),
                    other => json!({"result": other, "user_note": trailing_note}),
                };
            }
            let (outcome, resolved_id) = bridge_ref.resolve(
                fr.call_id.as_deref(),
                &fr.name,
                &account_cfg.account_id,
                &scoped_conversation_id,
                resolved_val,
                // Screenshots and other media sent next to the results travel with the last one.
                if idx == last_fr_idx {
                    turn.parsed.latest_user_media.clone()
                } else {
                    Vec::new()
                },
            );
            match outcome {
                ResolveOutcome::Resolved => {
                    resolved_any = true;
                    if let Some(cid) = resolved_id {
                        pool.mark_call_consumed(cid);
                    }
                }
                ResolveOutcome::Replayed => {
                    cont.abort().await;
                    active_guard.disarm();
                    return error_response(KernelError::conflict(
                        "tool_result replayed: call_id was already consumed",
                    ));
                }
                ResolveOutcome::ScopeMismatch => {
                    cont.abort().await;
                    active_guard.disarm();
                    return error_response(KernelError::conflict(
                        "tool_result scope mismatch",
                    ));
                }
                ResolveOutcome::NotFound => {}
            }
        }
        if !resolved_any {
            cont.abort().await;
            active_guard.disarm();
            return error_response(KernelError::conflict(
                "tool_result did not match any pending client tool call",
            ));
        }

        let Some(parts) = cont.into_parts() else {
            active_guard.disarm();
            return error_response(KernelError::conflict(
                "suspended tool continuation already consumed",
            ));
        };
        *active_ctrl.acp_cancel.lock() = Some(parts.cancel_handle.clone());
        *active_ctrl.bridge.lock() = Some(parts.bridge.clone());
        parts.fifo.begin_turn();
        // The pending call decides where a tool result goes, so an edited history cannot stop
        // the turn here. It does disqualify the session from later strict comparisons.
        let history_matches = parts.head.is_continued_by(&turn.parsed, lineage_state);
        if !history_matches && pool.lineage_policy().guard != HistoryGuardMode::Off {
            count(&pool.lineages().stats.tool_history_mismatch);
        }

        ActiveStreamContext {
            pool: Arc::clone(&pool),
            _permit: permit,
            active_guard,
            public_conversation_id: raw_conversation_id.clone(),
            scoped_conversation_id: scoped_conversation_id.clone(),
            acp_session_id: parts.acp_session_id,
            reported_model: parts.model,
            session_identity: parts.session_identity,
            pool_generation: parts.generation,
            ephemeral,
            max_live_sessions,
            circuit_failure_threshold,
            circuit_open_ms,
            mcp_tool_timeout: mcp_timeout,
            idle_timeout: idle_budget,
            turn_deadline,
            max_event_bytes,
            max_response_bytes,
            emitted_bytes: 0,
            event_rx: parts.event_rx,
            output: TurnOutput {
                last_message_id: parts.last_message_id,
                latest_turn_usage: parts.latest_turn_usage,
                reported_turn_usage: parts.reported_turn_usage,
                ..TurnOutput::default()
            },
            input_hash,
            input_segments: turn.parsed.segment_count,
            diverged: parts.head.diverged || !history_matches,
            fork_capable: parts.fork_capable,
            clean_end: false,
            resumed_continuation: true,
            call_rx: Some(parts.call_rx),
            done_rx: parts.done_rx,
            cancel_rx,
            cancel_handle: parts.cancel_handle,
            allowed_mcp_tools: parts.allowed_mcp_tools,
            bridge: Some(parts.bridge),
            lease: parts.lease,
            fifo: parts.fifo,
        }
    } else {
        // Branch B: New turn (reusing warm session if compatible, else spawning fresh ACP process).
        let client_tools = extract_client_tools(&turn.parsed);
        let bridged_names: Vec<String> = client_tools
            .iter()
            .map(|t| bridge_tool_name(&t.original_name))
            .collect();

        let pool_generation = pool.generation();
        let mut previous_lineage = None;
        if !ephemeral {
            if has_tool_results {
                // Rebuilding from history: a warm/resumed session would only receive the delta.
                pool.drop_conversation_state(&scoped_conversation_id).await;
            } else if let Some(abandoned) =
                pool.take_parked_continuation(&scoped_conversation_id).await
            {
                // The client moved on without answering the tool call.
                previous_lineage = abandoned.lineage_key().map(str::to_owned);
                abandoned.abort().await;
            }
        }
        let stateful = !ephemeral && !session_reset && !has_tool_results;
        let mut warm = if stateful {
            pool.take_warm_session(&scoped_conversation_id).await
        } else {
            None
        };
        let known = if stateful {
            pool.known_acp_session(&scoped_conversation_id)
        } else {
            None
        };
        // A conversation stays in the lineage it started in, even if a later request names a
        // different base for it.
        let existing = warm
            .as_ref()
            .map(|ws| (ws.head.clone(), ws.lease.key().to_owned()))
            .or_else(|| {
                known
                    .as_ref()
                    .map(|known| (known.head.clone(), known.lineage_key.clone()))
            });
        if let Some((_, key)) = &existing {
            previous_lineage = Some(key.clone());
        }

        let guard = pool.lineage_policy().guard;
        let stats = &pool.lineages().stats;
        let continued = existing
            .as_ref()
            .is_some_and(|(head, _)| head.is_continued_by(&turn.parsed, lineage_state));
        let mut diverged = existing.as_ref().is_some_and(|(head, _)| head.diverged);
        let mut mode = known
            .filter(|known| known.session_identity == session_identity)
            .map(StartMode::Resume);
        if stateful && existing.is_some() && !continued {
            match guard {
                HistoryGuardMode::Off => {}
                HistoryGuardMode::Shadow => count(&stats.shadow_mismatch),
                HistoryGuardMode::Enforce => count(&stats.resets),
            }
        }
        if stateful && guard == HistoryGuardMode::Enforce {
            if continued && turn.parsed.has_delta() {
                count(&stats.continued);
                if let Some((head, key)) = &existing
                    && let Some(known_key) = &head.checkpoint_key
                    && let Some(echoed) = turn.parsed.prefix_hash_before_latest
                {
                    pool.lineages().alias_checkpoint(key, known_key, echoed);
                }
            } else {
                diverged = false;
                mode = turn
                    .parsed
                    .prefix_hash_before_latest
                    .filter(|_| pool.lineage_policy().forks_enabled() && turn.parsed.has_delta())
                    .and_then(|prefix| {
                        previous_lineage
                            .iter()
                            .chain([&lineage_key])
                            .find_map(|key| {
                                pool.lineages()
                                    .lease_checkpoint(key, &prefix, &session_identity)
                            })
                    })
                    .map(|(lease, checkpoint)| StartMode::Fork { lease, checkpoint });
                tracing::debug!(
                    prefix = %turn
                        .parsed
                        .prefix_hash_before_latest
                        .as_ref()
                        .map(short_hash)
                        .unwrap_or_default(),
                    segments = turn.parsed.segment_count,
                    fork = mode.is_some(),
                    "history does not continue the live session"
                );
                pool.forget_acp_session(&scoped_conversation_id);
                if let Some(stale) = warm.take() {
                    stale.shutdown().await;
                }
            }
        }

        let mut used_warm = None;
        if let Some(mut ws) = warm {
            // Recycle the warm session if its tool set or system prompt changed, or if the
            // model switch fails on the live ACP session.
            // agy reads `tools/list` once per session and our stateless endpoint cannot push
            // `list_changed`, so a different tool set also needs a new process.
            let tools_changed = match ws.bridge.as_ref() {
                Some(bridge) => !bridge.offers_same_tools(&client_tools),
                None => !client_tools.is_empty() && ws.process.capabilities.mcp_http,
            };
            let identity_changed = ws.session_identity != session_identity;
            let model_switch_ok = if !turn.parsed.model.is_empty() && turn.parsed.model != ws.model
            {
                ws.process
                    .set_model_best_effort(&ws.acp_session_id, &turn.parsed.model)
                    .await
            } else {
                true
            };
            if tools_changed || identity_changed || !model_switch_ok {
                ws.shutdown().await;
            } else {
                let call_rx = ws.bridge.as_ref().map(|bridge| {
                    bridge.update_tools(client_tools.clone(), turn.parsed.tool_choice_none);
                    bridge.rebind_call_stream()
                });
                ws.process.set_allowed_mcp_tools(bridged_names.clone());
                if let Some(level) = turn.parsed.thinking_level.as_deref() {
                    ws.process
                        .set_thinking_level(&ws.acp_session_id, level)
                        .await;
                }
                used_warm = Some(StartedSession {
                    process: ws.process,
                    acp_session_id: ws.acp_session_id,
                    bridge: ws.bridge,
                    call_rx,
                    lease: ws.lease,
                    fifo: ws.fifo,
                    holds_history: true,
                });
            }
        }
        let started = match used_warm {
            Some(session) => Ok(session),
            None => {
                // The old session stays unusable unless it is resumed or this turn completes.
                if !ephemeral && mode.is_none() {
                    pool.forget_acp_session(&scoped_conversation_id);
                }
                start_acp_session(
                    StartRequest {
                        agy_bin: &agy_bin,
                        account_cfg: &account_cfg,
                        pool: &pool,
                        scoped_conversation_id: &scoped_conversation_id,
                        lineage_key: &lineage_key,
                        parsed: &turn.parsed,
                        client_tools: &client_tools,
                        bridged_names: &bridged_names,
                        mcp_timeout,
                        ephemeral,
                    },
                    mode.unwrap_or(StartMode::New),
                )
                .await
            }
        };
        let StartedSession {
            mut process,
            acp_session_id,
            bridge,
            call_rx,
            lease,
            fifo,
            holds_history,
        } = match started {
            Ok(session) => session,
            Err(err) => {
                active_guard.disarm();
                pool.record_turn_failure(&err, circuit_failure_threshold, circuit_open_ms);
                return error_response(err);
            }
        };
        if !holds_history {
            diverged = false;
        }

        let inline_system = !process.capabilities.antigravity_system_prompt_append;
        let prompt_blocks = acp_prompt_blocks(&turn.parsed, inline_system, holds_history);
        let cancel_handle = process.cancel_handle();
        let fork_capable = process.capabilities.fork;
        let allowed_mcp_tools = process.allowed_tools_handle();
        *active_ctrl.acp_cancel.lock() = Some(cancel_handle.clone());
        *active_ctrl.bridge.lock() = bridge.clone();

        fifo.begin_turn();
        let (event_tx, event_rx) = mpsc::channel(128);
        let (done_tx, done_rx) = oneshot::channel();
        let prompt_session_id = acp_session_id.clone();
        let prompt_bridge = bridge.clone();
        tokio::spawn(async move {
            let res = process
                .prompt(
                    &prompt_session_id,
                    prompt_blocks,
                    event_tx,
                    idle_budget,
                    prompt_bridge,
                    mcp_timeout,
                )
                .await;
            let returned = if res.is_ok() { Some(process) } else { None };
            let _ = done_tx.send((res, returned));
        });

        ActiveStreamContext {
            pool: Arc::clone(&pool),
            _permit: permit,
            active_guard,
            public_conversation_id: raw_conversation_id.clone(),
            scoped_conversation_id: scoped_conversation_id.clone(),
            acp_session_id,
            reported_model: turn.parsed.model.clone(),
            session_identity,
            pool_generation,
            ephemeral,
            max_live_sessions,
            circuit_failure_threshold,
            circuit_open_ms,
            mcp_tool_timeout: mcp_timeout,
            idle_timeout: idle_budget,
            turn_deadline,
            max_event_bytes,
            max_response_bytes,
            emitted_bytes: 0,
            event_rx: Some(event_rx),
            output: TurnOutput::default(),
            input_hash,
            input_segments: turn.parsed.segment_count,
            diverged,
            fork_capable,
            clean_end: false,
            resumed_continuation: false,
            call_rx,
            done_rx,
            cancel_rx,
            cancel_handle,
            allowed_mcp_tools,
            bridge,
            lease,
            fifo,
        }
    };

    // Phase 1 (Pre-commit): wait up to `first_byte_budget` for the first visible item.
    // Any failure before committing HTTP 200 returns an honest HTTP error status JSON!
    let first_item = poll_next_item(&mut stream_ctx, first_byte_budget).await;
    let initial_frames: Vec<String> = match first_item {
        TurnItem::Failed(err) => {
            cleanup_failed_ctx(stream_ctx, Some(&err)).await;
            return error_response(err);
        }
        TurnItem::Chunk(frame) => {
            if frame.len() > stream_ctx.max_event_bytes || frame.len() > stream_ctx.max_response_bytes {
                let err = KernelError::new(
                    StatusCode::BAD_GATEWAY,
                    "gemini_inference_invalid_output",
                    "upstream event exceeded configured byte limit",
                );
                cleanup_failed_ctx(stream_ctx, Some(&err)).await;
                return error_response(err);
            }
            stream_ctx.emitted_bytes += frame.len();
            vec![frame]
        }
        TurnItem::ToolCalls {
            leading_chunks,
            calls,
            usage,
        } => {
            // A resumed tool continuation that drains another pending tool call from the same
            // planner step without advancing cumulative turn usage (once usage has been observed
            // on this turn) is a local tool drain; signal `local_tool_drain: true` so the gateway
            // folds it into the parent request instead of logging a 0-token row. Requiring
            // `latest_turn_usage.is_some()` prevents hiding real model turns if an agy build
            // omits `turnUsage` on `usage_update`.
            let local_tool_drain = stream_ctx.resumed_continuation
                && usage.is_none()
                && stream_ctx.output.latest_turn_usage.is_some();
            let mut frames = leading_chunks;
            for call in &calls {
                frames.push(gemini_function_call_event(
                    &call.call_id,
                    &call.original_tool_name,
                    call.arguments.clone(),
                ));
            }
            // Emit terminal finishReason (with incremental step usage when available) so
            // gateway's GeminiUpstreamEventDecoder completes the tool-call turn cleanly
            // (`FlatStopReason::ToolUse`) and bills/logs this step immediately.
            frames.push(gemini_finish_event("STOP", usage.as_ref()));
            let response_id = format!("resp_{}", uuid::Uuid::new_v4().simple());
            let provider_result = ProviderResult {
                conversation_id: stream_ctx.public_conversation_id.clone(),
                response_id,
                reported_model: stream_ctx.reported_model.clone(),
                awaiting_tool_results: true,
                local_tool_drain,
                usage_complete: usage.is_some(),
                usage,
            };
            let provider_result_header = serde_json::to_string(&provider_result)
                .ok()
                .and_then(|raw| HeaderValue::from_str(&raw).ok());
            frames.push(encode_provider_result(&provider_result));
            let total_bytes: usize = frames.iter().map(String::len).sum();
            if frames.iter().any(|f| f.len() > stream_ctx.max_event_bytes)
                || total_bytes > stream_ctx.max_response_bytes
            {
                let err = KernelError::new(
                    StatusCode::BAD_GATEWAY,
                    "gemini_inference_invalid_output",
                    "upstream tool call response exceeded configured byte limit",
                );
                cleanup_failed_ctx(stream_ctx, Some(&err)).await;
                return error_response(err);
            }
            let conv_hdr = stream_ctx.public_conversation_id.clone();
            park_tool_ctx(stream_ctx).await;
            let mut builder = Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .header("cache-control", "no-cache")
                .header("x-craggemini-conversation-id", conv_hdr);
            if let Some(hv) = provider_result_header {
                builder = builder.header("x-kin-provider-result", hv);
            }
            return builder
                .body(Body::from(frames.concat()))
                .expect("valid SSE response");
        }
        TurnItem::Finished {
            trailing_chunks,
            stop_reason,
            usage,
            returned_process,
        } => {
            if trailing_chunks.is_empty() {
                // Completed with zero visible output chunks -> fail closed as empty_upstream_stream!
                let err = KernelError::new(
                    StatusCode::BAD_GATEWAY,
                    "empty_upstream_stream",
                    "agy ACP completed without emitting visible output",
                );
                cleanup_finished_ctx(stream_ctx, returned_process, false, Some(&err)).await;
                let _ = (stop_reason, usage);
                return error_response(err);
            }
            let mut frames = trailing_chunks;
            frames.push(gemini_finish_event(stop_reason, usage.as_ref()));
            let response_id = format!("resp_{}", uuid::Uuid::new_v4().simple());
            frames.push(encode_provider_result(&ProviderResult {
                conversation_id: stream_ctx.public_conversation_id.clone(),
                response_id,
                reported_model: stream_ctx.reported_model.clone(),
                awaiting_tool_results: false,
                local_tool_drain: false,
                usage_complete: usage.is_some(),
                usage,
            }));
            let total_bytes: usize = frames.iter().map(String::len).sum();
            if frames.iter().any(|f| f.len() > stream_ctx.max_event_bytes)
                || total_bytes > stream_ctx.max_response_bytes
            {
                let err = KernelError::new(
                    StatusCode::BAD_GATEWAY,
                    "gemini_inference_invalid_output",
                    "upstream response exceeded configured byte limit",
                );
                cleanup_finished_ctx(stream_ctx, returned_process, false, Some(&err)).await;
                return error_response(err);
            }
            let conv_hdr = stream_ctx.public_conversation_id.clone();
            cleanup_finished_ctx(stream_ctx, returned_process, true, None).await;
            return Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/event-stream")
                .header("cache-control", "no-cache")
                .header("x-craggemini-conversation-id", conv_hdr)
                .body(Body::from(frames.concat()))
                .expect("valid SSE response");
        }
    };

    // Phase 2 (Committed live SSE): stream chunks in real time!
    let conv_hdr = stream_ctx.public_conversation_id.clone();
    let (sse_tx, sse_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(64);
    for frame in initial_frames {
        let _ = sse_tx.send(Ok(Bytes::from(frame))).await;
    }

    tokio::spawn(async move {
        let mut ctx = stream_ctx;
        loop {
            let idle_timeout = ctx.idle_timeout;
            let item = tokio::select! {
                biased;
                // Notice a disconnect while the model is silent instead of on the next chunk.
                () = sse_tx.closed() => {
                    cleanup_failed_ctx(ctx, None).await;
                    return;
                }
                item = poll_next_item(&mut ctx, idle_timeout) => item,
            };
            match item {
                TurnItem::Chunk(frame) => {
                    if frame.len() > ctx.max_event_bytes
                        || ctx.emitted_bytes.saturating_add(frame.len()) > ctx.max_response_bytes
                    {
                        let _ = sse_tx.send(Ok(Bytes::from(encode_partial_error_sse()))).await;
                        let err = KernelError::new(
                            StatusCode::BAD_GATEWAY,
                            "gemini_inference_invalid_output",
                            "upstream event exceeded configured byte limit",
                        );
                        cleanup_failed_ctx(ctx, Some(&err)).await;
                        return;
                    }
                    ctx.emitted_bytes += frame.len();
                    if sse_tx.send(Ok(Bytes::from(frame))).await.is_err() {
                        // Downstream client disconnected mid-stream -> cancel upstream cleanly.
                        cleanup_failed_ctx(ctx, None).await;
                        return;
                    }
                }
                TurnItem::ToolCalls {
                    leading_chunks,
                    calls,
                    usage,
                } => {
                    let mut disconnected = false;
                    let call_frames = calls.iter().map(|call| {
                        gemini_function_call_event(
                            &call.call_id,
                            &call.original_tool_name,
                            call.arguments.clone(),
                        )
                    });
                    for frame in leading_chunks
                        .into_iter()
                        .chain(call_frames)
                        .chain(std::iter::once(gemini_finish_event("STOP", usage.as_ref())))
                    {
                        if frame.len() > ctx.max_event_bytes
                            || ctx.emitted_bytes.saturating_add(frame.len())
                                > ctx.max_response_bytes
                        {
                            let _ = sse_tx
                                .send(Ok(Bytes::from(encode_partial_error_sse())))
                                .await;
                            let err = KernelError::new(
                                StatusCode::BAD_GATEWAY,
                                "gemini_inference_invalid_output",
                                "upstream tool call response exceeded configured byte limit",
                            );
                            cleanup_failed_ctx(ctx, Some(&err)).await;
                            return;
                        }
                        ctx.emitted_bytes += frame.len();
                        if sse_tx.send(Ok(Bytes::from(frame))).await.is_err() {
                            disconnected = true;
                            break;
                        }
                    }
                    if disconnected {
                        cleanup_failed_ctx(ctx, None).await;
                        return;
                    }
                    let local_tool_drain = ctx.resumed_continuation
                        && usage.is_none()
                        && ctx.output.latest_turn_usage.is_some();
                    let response_id = format!("resp_{}", uuid::Uuid::new_v4().simple());
                    if sse_tx
                        .send(Ok(Bytes::from(encode_provider_result(&ProviderResult {
                            conversation_id: ctx.public_conversation_id.clone(),
                            response_id,
                            reported_model: ctx.reported_model.clone(),
                            awaiting_tool_results: true,
                            local_tool_drain,
                            usage_complete: usage.is_some(),
                            usage,
                        }))))
                        .await
                        .is_err()
                    {
                        cleanup_failed_ctx(ctx, None).await;
                        return;
                    }
                    park_tool_ctx(ctx).await;
                    return;
                }
                TurnItem::Finished {
                    trailing_chunks,
                    stop_reason,
                    usage,
                    returned_process,
                } => {
                    for chunk in trailing_chunks {
                        if chunk.len() > ctx.max_event_bytes
                            || ctx.emitted_bytes.saturating_add(chunk.len())
                                > ctx.max_response_bytes
                        {
                            let _ = sse_tx
                                .send(Ok(Bytes::from(encode_partial_error_sse())))
                                .await;
                            let err = KernelError::new(
                                StatusCode::BAD_GATEWAY,
                                "gemini_inference_invalid_output",
                                "upstream response exceeded configured byte limit",
                            );
                            cleanup_finished_ctx(ctx, returned_process, false, Some(&err)).await;
                            return;
                        }
                        ctx.emitted_bytes += chunk.len();
                        if sse_tx.send(Ok(Bytes::from(chunk))).await.is_err() {
                            cleanup_finished_ctx(ctx, returned_process, false, None).await;
                            return;
                        }
                    }
                    let _ = sse_tx
                        .send(Ok(Bytes::from(gemini_finish_event(
                            stop_reason,
                            usage.as_ref(),
                        ))))
                        .await;
                    let response_id = format!("resp_{}", uuid::Uuid::new_v4().simple());
                    let _ = sse_tx
                        .send(Ok(Bytes::from(encode_provider_result(&ProviderResult {
                            conversation_id: ctx.public_conversation_id.clone(),
                            response_id,
                            reported_model: ctx.reported_model.clone(),
                            awaiting_tool_results: false,
                            local_tool_drain: false,
                            usage_complete: usage.is_some(),
                            usage,
                        }))))
                        .await;
                    cleanup_finished_ctx(ctx, returned_process, true, None).await;
                    return;
                }
                TurnItem::Failed(err) => {
                    // Visible output was already streamed -> emit partial_output_nonretryable!
                    let _ = sse_tx
                        .send(Ok(Bytes::from(encode_partial_error_sse())))
                        .await;
                    cleanup_failed_ctx(ctx, Some(&err)).await;
                    return;
                }
            }
        }
    });

    let body_stream = stream::unfold(sse_rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache")
        .header("x-craggemini-conversation-id", conv_hdr)
        .body(Body::from_stream(body_stream))
        .expect("valid live SSE response")
}

fn count(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// How a new `agy` process obtains the conversation so far.
enum StartMode {
    /// `session/new`, with the whole transcript in the first prompt.
    New,
    /// `session/resume` of this conversation's own last session.
    Resume(KnownSession),
    /// `session/fork` right after an earlier turn.
    Fork {
        lease: LineageLease,
        checkpoint: Arc<Checkpoint>,
    },
}

struct StartRequest<'a> {
    agy_bin: &'a std::path::Path,
    account_cfg: &'a AccountConfig,
    pool: &'a Arc<AccountPool>,
    scoped_conversation_id: &'a str,
    lineage_key: &'a str,
    parsed: &'a ParsedTurn,
    client_tools: &'a [ClientTool],
    bridged_names: &'a [String],
    mcp_timeout: Duration,
    ephemeral: bool,
}

struct StartedSession {
    process: AcpProcess,
    acp_session_id: String,
    bridge: Option<McpBridge>,
    call_rx: Option<mpsc::UnboundedReceiver<FunctionCall>>,
    lease: LineageLease,
    fifo: FifoDiagnostics,
    /// The session already contains the history: send only the new user turn.
    holds_history: bool,
}

/// Opens a session on a new process. Nothing has been sent to the client yet, so a failed
/// resume or fork silently becomes a full replay.
async fn start_acp_session(
    request: StartRequest<'_>,
    mode: StartMode,
) -> Result<StartedSession, KernelError> {
    let lineages = request.pool.lineages();
    let (lease, mut source) = match mode {
        _ if request.ephemeral => (lineages.lease_ephemeral()?, SessionSource::New),
        StartMode::New => (lineages.lease(request.lineage_key)?, SessionSource::New),
        StartMode::Resume(known) => (
            lineages.lease(&known.lineage_key)?,
            SessionSource::Resume(known.acp_session_id),
        ),
        StartMode::Fork { lease, checkpoint } => (lease, SessionSource::Fork(checkpoint)),
    };
    loop {
        let (mut process, fifo) = spawn_agy(&request).await?;
        let (bridge, call_rx) =
            if request.client_tools.is_empty() || !process.capabilities.mcp_http {
                (None, None)
            } else {
                let (bridge, calls) = McpBridge::start(
                    request.account_cfg.account_id.clone(),
                    request.scoped_conversation_id.to_owned(),
                    request.client_tools.to_vec(),
                    request.parsed.tool_choice_none,
                    request.mcp_timeout,
                )
                .await
                .map_err(|e| {
                    KernelError::worker_unavailable(format!("cannot start MCP bridge: {e}"))
                })?;
                (Some(bridge), Some(calls))
            };
        let mcp_servers = bridge
            .as_ref()
            .map(|b| vec![json!({"type": "http", "name": MCP_SERVER_NAME, "url": b.url})])
            .unwrap_or_default();

        let inherited = match std::mem::replace(&mut source, SessionSource::New) {
            SessionSource::New => None,
            SessionSource::Resume(session_id) if process.capabilities.resume => {
                match process
                    .resume_session(&session_id, lease.cwd(), mcp_servers.clone())
                    .await
                {
                    Ok(id) => {
                        count(&lineages.stats.resume_ok);
                        Some(id)
                    }
                    Err(_) => {
                        count(&lineages.stats.resume_fallback);
                        None
                    }
                }
            }
            SessionSource::Resume(_) => {
                count(&lineages.stats.resume_fallback);
                None
            }
            SessionSource::Fork(checkpoint) => {
                match fork(&request, &mut process, &lease, &checkpoint, mcp_servers.clone()).await {
                    Ok(session_id) => session_id,
                    Err(DiscardProcess) => {
                        if let Some(bridge) = bridge {
                            bridge.abort();
                        }
                        process.shutdown().await;
                        continue;
                    }
                }
            }
        };
        let holds_history = inherited.is_some();
        let session_id = match inherited {
            Some(id) => id,
            None => match process
                .new_session(
                    lease.cwd(),
                    mcp_servers,
                    Some(request.parsed.system_prompt.as_str()),
                )
                .await
            {
                Ok(id) => id,
                Err(err) => {
                    if let Some(diag) = fifo.snapshot_after_failure().into_iter().last() {
                        return Err(eligibility_error(&diag));
                    }
                    return Err(err);
                }
            },
        };
        lease.track_session(&session_id);

        // Ensure requested model is applied honestly: fail closed on explicit rejection rather
        // than returning 200 with a lied `reported_model` (M1). A new process always starts on
        // agy's default model, also for resumed and forked sessions.
        let model = &request.parsed.model;
        match process.set_model(&session_id, model).await {
            SetModelOutcome::Applied | SetModelOutcome::MethodUnsupported => {}
            SetModelOutcome::Rejected(reason) => {
                process.shutdown().await;
                return Err(KernelError::new(
                    StatusCode::NOT_FOUND,
                    "gemini_model_unavailable",
                    format!("agy ACP rejected model {model}: {reason}"),
                ));
            }
        }
        if let Some(level) = request.parsed.thinking_level.as_deref() {
            process.set_thinking_level(&session_id, level).await;
        }
        return Ok(StartedSession {
            process,
            acp_session_id: session_id,
            bridge,
            call_rx,
            lease,
            fifo,
            holds_history,
        });
    }
}

enum SessionSource {
    New,
    Resume(String),
    Fork(Arc<Checkpoint>),
}

/// The fork's outcome is unknown; whatever this process does next cannot be trusted.
struct DiscardProcess;

/// `Ok(None)` means agy declined and the same process can open a new session instead.
async fn fork(
    request: &StartRequest<'_>,
    process: &mut AcpProcess,
    lease: &LineageLease,
    checkpoint: &Checkpoint,
    mcp_servers: Vec<Value>,
) -> Result<Option<String>, DiscardProcess> {
    let lineages = request.pool.lineages();
    if !process.capabilities.fork {
        count(&lineages.stats.fork_fallback);
        return Ok(None);
    }
    let outcome = process
        .fork_session(
            &checkpoint.acp_session_id,
            &checkpoint.message_id,
            lease.cwd(),
            mcp_servers,
            request.pool.lineage_policy().fork_timeout,
        )
        .await;
    match outcome {
        Ok(session_id) => {
            count(&lineages.stats.fork_ok);
            Ok(Some(session_id))
        }
        Err(error) => {
            count(&lineages.stats.fork_fallback);
            tracing::warn!(?error, "session/fork failed; replaying the full history");
            if matches!(error, ForkError::Transport(_)) {
                return Err(DiscardProcess);
            }
            lineages.evict_checkpoint(lease.key(), checkpoint, error.source_missing());
            Ok(None)
        }
    }
}

async fn spawn_agy(
    request: &StartRequest<'_>,
) -> Result<(AcpProcess, FifoDiagnostics), KernelError> {
    let fifo = FifoDiagnostics::create(
        &request.account_cfg.run_dir,
        &format!("turn-{}", uuid::Uuid::new_v4().simple()),
    )?;
    match AcpProcess::spawn(request.agy_bin, request.account_cfg, &fifo).await {
        Ok(mut process) => {
            process.set_allowed_mcp_tools(request.bridged_names.to_vec());
            Ok((process, fifo))
        }
        Err(err) => match fifo.snapshot_after_failure().into_iter().last() {
            Some(diag) => Err(eligibility_error(&diag)),
            None => Err(err),
        },
    }
}

async fn park_tool_ctx(mut ctx: ActiveStreamContext) {
    ctx.active_guard.disarm();
    if !ctx.ephemeral {
        // Mid-tool state is not resumable; it is remembered again once the turn completes.
        ctx.pool.forget_acp_session(&ctx.scoped_conversation_id);
    }
    let head = ctx.head(None);
    if let (Some(bridge), Some(call_rx)) = (ctx.bridge, ctx.call_rx) {
        let cont = ParkedContinuation::new(
            ParkedContinuationParts {
                account_id: ctx.pool.account_id(),
                scoped_conversation_id: ctx.scoped_conversation_id,
                acp_session_id: ctx.acp_session_id,
                model: ctx.reported_model,
                session_identity: ctx.session_identity,
                generation: ctx.pool_generation,
                bridge,
                allowed_mcp_tools: ctx.allowed_mcp_tools,
                cancel_handle: ctx.cancel_handle,
                event_rx: ctx.event_rx,
                call_rx,
                done_rx: ctx.done_rx,
                head,
                last_message_id: ctx.output.last_message_id,
                latest_turn_usage: ctx.output.latest_turn_usage,
                reported_turn_usage: ctx.output.reported_turn_usage,
                fork_capable: ctx.fork_capable,
                lease: ctx.lease,
                fifo: ctx.fifo,
            },
            Instant::now() + ctx.mcp_tool_timeout,
        );
        ctx.pool.park_continuation(cont, ctx.max_live_sessions).await;
    }
    // `_permit` drops here, releasing the conversation concurrency lock until the next HTTP turn arrives.
}

async fn cleanup_finished_ctx(
    mut ctx: ActiveStreamContext,
    returned_process: Option<AcpProcess>,
    succeeded: bool,
    failure: Option<&KernelError>,
) {
    ctx.active_guard.disarm();
    if succeeded {
        ctx.pool.record_success();
    } else if let Some(err) = failure {
        ctx.pool.record_turn_failure(
            err,
            ctx.circuit_failure_threshold,
            ctx.circuit_open_ms,
        );
    }
    let mut checkpoint_key = None;
    if succeeded && ctx.pool_generation == ctx.pool.generation() {
        checkpoint_key = ctx.commit_checkpoint();
    }
    let head = ctx.head(checkpoint_key);
    if !ctx.ephemeral {
        if succeeded && ctx.pool_generation == ctx.pool.generation() {
            ctx.pool.remember_acp_session(
                &ctx.scoped_conversation_id,
                KnownSession {
                    acp_session_id: ctx.acp_session_id.clone(),
                    session_identity: ctx.session_identity,
                    head: head.clone(),
                    lineage_key: ctx.lease.key().to_owned(),
                },
            );
        } else {
            ctx.pool.forget_acp_session(&ctx.scoped_conversation_id);
        }
    }
    if let Some(mut process) = returned_process {
        if !ctx.ephemeral && ctx.max_live_sessions > 0 {
            let warm = WarmSession {
                process,
                acp_session_id: ctx.acp_session_id,
                model: ctx.reported_model,
                session_identity: ctx.session_identity,
                generation: ctx.pool_generation,
                bridge: ctx.bridge,
                head,
                lease: ctx.lease,
                fifo: ctx.fifo,
                last_used: Instant::now(),
            };
            ctx.pool
                .put_warm_session(ctx.scoped_conversation_id, warm, ctx.max_live_sessions)
                .await;
            return;
        }
        if let Some(bridge) = ctx.bridge {
            bridge.abort();
        }
        process.shutdown().await;
    } else if let Some(bridge) = ctx.bridge {
        bridge.abort();
    }
}

async fn cleanup_failed_ctx(mut ctx: ActiveStreamContext, failure: Option<&KernelError>) {
    if let Some(err) = failure {
        if !*ctx.cancel_rx.borrow() {
            ctx.pool.record_turn_failure(
                err,
                ctx.circuit_failure_threshold,
                ctx.circuit_open_ms,
            );
        }
    }
    if !ctx.ephemeral {
        // agy may or may not have persisted this turn. Resuming would send only the delta and
        // could silently lose or duplicate messages, so the retry replays the full history.
        ctx.pool.forget_acp_session(&ctx.scoped_conversation_id);
    }
    if let Some(bridge) = ctx.bridge {
        bridge.abort();
    }
    ctx.cancel_handle
        .cancel_and_kill(Duration::from_millis(150))
        .await;
    // Disarm last: if the client disconnects while we are still killing the child, dropping
    // this future lets the guard finish the job.
    ctx.active_guard.disarm();
}

async fn cancel(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Response {
    cancel_impl(state, headers, None, request).await
}

async fn account_cancel(
    State(state): State<ServerState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Response {
    cancel_impl(state, headers, Some(id), request).await
}

async fn cancel_impl(
    state: ServerState,
    headers: HeaderMap,
    account_id: Option<String>,
    request: Value,
) -> Response {
    if let Err(error) = authenticate(&headers, &state).await {
        return error_response(error);
    }
    let request_id = request
        .get("request_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    if request_id.is_empty() {
        return error_response(KernelError::bad_request("request_id is required"));
    }
    let ctrl = if let Some(ref expected_account) = account_id {
        state
            .active
            .get(&(expected_account.clone(), request_id.to_owned()))
            .map(|entry| Arc::clone(entry.value()))
    } else {
        state
            .active
            .iter()
            .find(|entry| entry.key().1 == request_id)
            .map(|entry| Arc::clone(entry.value()))
    };
    let cancelled = if let Some(ctrl) = ctrl {
        trigger_cancel(&ctrl).await
    } else {
        false
    };
    (
        StatusCode::OK,
        Json(json!({"cancelled": cancelled, "request_id": request_id})),
    )
        .into_response()
}

async fn trigger_cancel(ctrl: &ActiveTurnControl) -> bool {
    let _ = ctrl.cancel_tx.send(true);
    let bridge = ctrl.bridge.lock().clone();
    if let Some(bridge) = bridge {
        bridge.cancel_all();
    }
    let handle = ctrl.acp_cancel.lock().clone();
    if let Some(handle) = handle {
        handle.cancel_and_kill(Duration::from_millis(200)).await;
    }
    true
}

async fn policy(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(update): Json<Value>,
) -> Response {
    if let Err(error) = authenticate(&headers, &state).await {
        return error_response(error);
    }
    let mut config = state.config.lock().await;
    if let Some(value) = update.get("timeout_ms").and_then(Value::as_u64) {
        config.timeout_ms = if value == 0 {
            0
        } else {
            value.clamp(100, 86_400_000)
        };
    }
    if let Some(value) = update.get("first_byte_timeout_ms").and_then(Value::as_u64) {
        config.first_byte_timeout_ms = value.clamp(100, 86_400_000);
    }
    if let Some(value) = update.get("idle_timeout_ms").and_then(Value::as_u64) {
        config.idle_timeout_ms = value.clamp(100, 86_400_000);
    }
    if let Some(value) = update.get("queue_timeout_ms").and_then(Value::as_u64) {
        config.queue_timeout_ms = value.min(3_600_000);
    }
    if let Some(value) = update.get("max_queue").and_then(Value::as_u64) {
        config.max_queue = value.min(256) as usize;
    }
    if let Some(value) = update.get("mcp_tool_timeout_ms").and_then(Value::as_u64) {
        config.mcp_tool_timeout_ms = value.clamp(100, 86_400_000);
    }
    if let Some(value) = update
        .get("max_live_acp_sessions_per_account")
        .and_then(Value::as_u64)
    {
        config.max_live_acp_sessions_per_account = value.min(64) as usize;
    }
    if let Some(value) = update
        .get("circuit_failure_threshold")
        .and_then(Value::as_u64)
    {
        config.circuit_failure_threshold = value.min(100) as usize;
    }
    if let Some(value) = update.get("circuit_open_ms").and_then(Value::as_u64) {
        config.circuit_open_ms = value.min(3_600_000);
    }
    (StatusCode::OK, Json(json!({"ok": true}))).into_response()
}

async fn register_account(
    State(state): State<ServerState>,
    headers: HeaderMap,
    Json(value): Json<Value>,
) -> Response {
    if let Err(error) = authenticate(&headers, &state).await {
        return error_response(error);
    }
    let mut config: AccountConfig = match serde_json::from_value(value) {
        Ok(v) => v,
        Err(e) => {
            return error_response(KernelError::bad_request(format!(
                "invalid account config: {e}"
            )));
        }
    };
    if let Err(e) = config.validate() {
        return error_response(e);
    }
    let id = config.account_id.clone();
    state.accounts.register(config).await;
    (StatusCode::OK, Json(json!({"ok": true, "account_id": id}))).into_response()
}

async fn remove_account(
    State(state): State<ServerState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(error) = authenticate(&headers, &state).await {
        return error_response(error);
    }
    let removed = state.accounts.remove(&id).await;
    (StatusCode::OK, Json(json!({"ok": removed}))).into_response()
}

async fn scale_account(
    State(state): State<ServerState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(value): Json<Value>,
) -> Response {
    if let Err(error) = authenticate(&headers, &state).await {
        return error_response(error);
    }
    let Some(pool) = state.accounts.get(&id) else {
        return error_response(KernelError::new(
            StatusCode::NOT_FOUND,
            "gemini_model_unavailable",
            "unknown account",
        ));
    };
    let requested = value
        .get("max_concurrency")
        .or_else(|| value.get("runnable_slots"))
        .and_then(Value::as_u64)
        .unwrap_or(pool.max_concurrency() as u64) as usize;
    let applied = pool.scale(requested);
    if let Some(ttl_secs) = value.get("idle_ttl_secs").and_then(Value::as_u64) {
        pool.set_idle_ttl(ttl_secs);
    }
    (
        StatusCode::OK,
        Json(json!({"ok": true, "max_concurrency": applied})),
    )
        .into_response()
}

async fn proxy_account(
    State(state): State<ServerState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(value): Json<Value>,
) -> Response {
    if let Err(error) = authenticate(&headers, &state).await {
        return error_response(error);
    }
    let url = value
        .get("proxy_url")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if let Some(ref raw) = url {
        if !raw.is_empty() && validate_proxy_url(raw).is_err() {
            return error_response(KernelError::bad_request("invalid proxy_url"));
        }
    }
    let Some(pool) = state.accounts.get(&id) else {
        return error_response(KernelError::new(
            StatusCode::NOT_FOUND,
            "gemini_model_unavailable",
            "unknown account",
        ));
    };
    let proxy_id = value
        .get("proxy_id")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let proxy_sha256 = value
        .get("proxy_sha256")
        .and_then(Value::as_str)
        .map(str::to_owned);
    pool.update_proxy(proxy_id, url, proxy_sha256).await;
    (StatusCode::OK, Json(json!({"ok": true}))).into_response()
}

async fn lifecycle(
    State(state): State<ServerState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(value): Json<Value>,
) -> Response {
    if let Err(error) = authenticate(&headers, &state).await {
        return error_response(error);
    }
    let Some(pool) = state.accounts.get(&id) else {
        return error_response(KernelError::new(
            StatusCode::NOT_FOUND,
            "gemini_model_unavailable",
            "unknown account",
        ));
    };
    let action = value.get("action").and_then(Value::as_str).unwrap_or("");
    match action {
        "pause" => pool.set_paused(true),
        "resume" => pool.set_paused(false),
        "recycle" => pool.recycle_idle().await,
        "reset_circuit" => pool.reset_circuit(),
        _ => return error_response(KernelError::bad_request("unknown lifecycle action")),
    }
    (
        StatusCode::OK,
        Json(json!({"ok": true, "action": action, "paused": pool.is_paused()})),
    )
        .into_response()
}

fn error_response(error: KernelError) -> Response {
    let mut response = error.response().into_response();
    if error.code == "kernel_busy" {
        // Tells the gateway this is local concurrency pressure, not an upstream 503 that
        // should cool the account down.
        response.headers_mut().insert(
            "x-kernel-error-scope",
            HeaderValue::from_static("local_capacity"),
        );
    }
    response
}
