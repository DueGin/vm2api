use crate::config::AccountConfig;
use crate::error::KernelError;
use crate::fifo_diag::FifoDiagnostics;
use crate::fingerprint::seed_account_installation_id;
use crate::isolation::{command_for_account, terminate_process_group};
use crate::mcp_bridge::{MCP_SERVER_NAME, McpBridge};
use parking_lot::RwLock as SyncRwLock;
use serde_json::{Map, Value, json};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, mpsc};
use tokio::time::{Duration, Instant, timeout, timeout_at};

/// Brand-neutral ACP client identifier advertised in `initialize.clientInfo`.
pub const ACP_CLIENT_NAME: &str = "acp-client";
const MAX_ACP_LINE_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound for one JSON-RPC write: a child that stops reading stdin must not pin the turn.
const ACP_WRITE_TIMEOUT: Duration = Duration::from_secs(60);
/// `session/cancel` is best effort; the process-group kill that follows must never wait on it.
const ACP_CANCEL_WRITE_TIMEOUT: Duration = Duration::from_millis(250);
/// Built-in side-effect tools are denied outright; everything else, including the loopback
/// `client-tools` server, still asks through `session/request_permission` in strict mode.
/// Mirrors `OPEN_AGY_CLI_SETTINGS` in `scripts/gemini-host.py`.
const STRICT_SETTINGS_JSON: &str = r#"{"toolPermission":"strict","useG1Credits":false,"verbosity":"high","permissions":{"deny":["read_file(*)","write_file(*)","command(*)","read_url(*)","execute_url(*)"]}}"#;

#[derive(Debug, Clone)]
pub struct AcpCapabilities {
    pub raw: Value,
    pub version: Option<String>,
    pub mcp_http: bool,
    pub image: bool,
    pub audio: bool,
    pub embedded_context: bool,
    pub resume: bool,
    pub close: bool,
    pub fork: bool,
    pub load: bool,
    pub list: bool,
    pub antigravity_tier: bool,
    pub antigravity_system_prompt_append: bool,
    pub antigravity_turn_usage: bool,
    pub antigravity: Value,
}

#[derive(Debug, Clone)]
pub enum AcpEvent {
    Notification(Value),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetModelOutcome {
    Applied,
    MethodUnsupported,
    Rejected(String),
}

/// ACP `messageId` naming a step inside one specific agy session.
///
/// agy 1.6.4 answers an empty or missing `messageId` by silently forking from the *end* of the
/// conversation, which would bring deleted turns back. Only `step-<digits>` can be constructed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkMessageId(String);

impl ForkMessageId {
    pub fn parse(raw: &str) -> Option<Self> {
        let digits = raw.strip_prefix("step-")?;
        (!digits.is_empty() && digits.len() <= 19 && digits.bytes().all(|b| b.is_ascii_digit()))
            .then(|| Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone)]
pub enum ForkError {
    /// agy answered with an error, so nothing was forked and the process is still usable.
    Rejected { code: Option<i64>, message: String },
    /// Timeout or broken pipe: the outcome is unknown and the process must be discarded.
    Transport(String),
}

impl ForkError {
    /// The source session itself is gone, not just the requested step.
    pub fn source_missing(&self) -> bool {
        matches!(self, Self::Rejected { code: Some(-32002), .. })
    }
}

/// Why a JSON-RPC request did not produce a result.
enum RequestFailure {
    Rpc(Option<i64>, String),
    Transport(String),
}

#[derive(Clone)]
pub struct AcpCancelHandle {
    stdin: Arc<Mutex<ChildStdin>>,
    pgid: Option<i32>,
    session_id: Arc<Mutex<Option<String>>>,
}

impl AcpCancelHandle {
    pub async fn send_cancel(&self) {
        let sid = self.session_id.lock().await.clone();
        if let Some(session_id) = sid {
            let payload = json!({
                "jsonrpc": "2.0",
                "method": "session/cancel",
                "params": {"sessionId": session_id}
            });
            if let Ok(mut bytes) = serde_json::to_vec(&payload) {
                bytes.push(b'\n');
                // The prompt task may hold this lock on a full pipe; give up quickly so the
                // caller still reaches the process-group kill.
                let _ = timeout(ACP_CANCEL_WRITE_TIMEOUT, async {
                    let mut stdin = self.stdin.lock().await;
                    let _ = stdin.write_all(&bytes).await;
                    let _ = stdin.flush().await;
                })
                .await;
            }
        }
    }

    pub async fn cancel_and_kill(&self, grace: Duration) -> bool {
        self.send_cancel().await;
        if let Some(pgid) = self.pgid {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let _ = tokio::task::spawn_blocking(move || terminate_process_group(pgid, grace)).await;
            return true;
        }
        false
    }

    pub fn kill_sync(&self) {
        if let Some(pgid) = self.pgid {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
}

pub struct AcpProcess {
    child: Child,
    pgid: Option<i32>,
    stdin: Arc<Mutex<ChildStdin>>,
    messages: mpsc::Receiver<Value>,
    next_id: Arc<AtomicU64>,
    pub capabilities: AcpCapabilities,
    session_id: Arc<Mutex<Option<String>>>,
    allowed_mcp_tools: Arc<SyncRwLock<Vec<String>>>,
    applied_thinking_level: Option<String>,
}

impl Drop for AcpProcess {
    fn drop(&mut self) {
        if let Some(pgid) = self.pgid {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        let _ = self.child.start_kill();
    }
}

impl AcpProcess {
    pub async fn spawn(
        agy_bin: &Path,
        account: &AccountConfig,
        fifo: &FifoDiagnostics,
    ) -> Result<Self, KernelError> {
        let _ = seed_account_installation_id(account)?;
        ensure_strict_settings_file(account)?;
        let mut command = command_for_account(agy_bin, account);
        command
            .args(["acp", "--stdio", "--sandbox", "--gemini-dir"])
            .arg(account.gemini_dir())
            .arg("--app-data-dir")
            .arg(&account.app_data_dir)
            .arg("--log-file")
            .arg(fifo.path());
        if !account.enable_telemetry {
            command.arg("--disable-telemetry");
        }
        if !account.include_default_customizations {
            command.arg("--include-default-customizations=false");
        }
        // Strict allowlist for extra agy_args: reject any unapproved flag (including
        // `--dangerously-skip-permissions=true`, `--sandbox=false`, `--approval-mode yolo`).
        let mut filtered_args: Vec<&str> = Vec::new();
        let mut iter = account.agy_args.iter().map(String::as_str);
        while let Some(arg) = iter.next() {
            match arg {
                "--sandbox" | "--disable-telemetry" | "--include-default-customizations=false" => {
                    // Already applied explicitly above when enabled; ignore duplicates.
                }
                "--add-dir" => {
                    if let Some(dir) = iter.next() {
                        if dir.starts_with('/') && !dir.contains('\0') {
                            filtered_args.push("--add-dir");
                            filtered_args.push(dir);
                        }
                    }
                }
                _ => {}
            }
        }
        command
            .args(&filtered_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = Command::from(command)
            .spawn()
            .map_err(|e| KernelError::worker_unavailable(format!("cannot launch agy ACP: {e}")))?;
        let pgid = child.id().map(|id| id as i32);
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| KernelError::worker_unavailable("agy ACP stdin unavailable"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| KernelError::worker_unavailable("agy ACP stdout unavailable"))?;
        let (sender, messages) = mpsc::channel(256);
        tokio::spawn(read_json_lines(stdout, sender));

        let mut process = Self {
            child,
            pgid,
            stdin: Arc::new(Mutex::new(stdin)),
            messages,
            next_id: Arc::new(AtomicU64::new(1)),
            capabilities: AcpCapabilities::empty(),
            session_id: Arc::new(Mutex::new(None)),
            allowed_mcp_tools: Arc::new(SyncRwLock::new(Vec::new())),
            applied_thinking_level: None,
        };
        let init = process
            .request(
                "initialize",
                json!({
                    "protocolVersion": 1,
                    "clientCapabilities": {
                        "fs": {"readTextFile": false, "writeTextFile": false},
                        "terminal": false
                    },
                    "clientInfo": {
                        "name": ACP_CLIENT_NAME,
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
                Duration::from_secs(15),
            )
            .await?;
        process.capabilities = AcpCapabilities::from_initialize(&init);
        Ok(process)
    }

    pub fn set_allowed_mcp_tools(&mut self, bridged_names: Vec<String>) {
        *self.allowed_mcp_tools.write() = bridged_names;
    }

    pub fn allowed_tools_handle(&self) -> Arc<SyncRwLock<Vec<String>>> {
        Arc::clone(&self.allowed_mcp_tools)
    }

    pub fn cancel_handle(&self) -> AcpCancelHandle {
        AcpCancelHandle {
            stdin: Arc::clone(&self.stdin),
            pgid: self.pgid,
            session_id: Arc::clone(&self.session_id),
        }
    }

    pub async fn current_session_id(&self) -> Option<String> {
        self.session_id.lock().await.clone()
    }

    pub async fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub async fn new_session(
        &mut self,
        cwd: &Path,
        mcp_servers: Vec<Value>,
        system_prompt_append: Option<&str>,
    ) -> Result<String, KernelError> {
        let has_mcp = !mcp_servers.is_empty();
        let mut params = Map::new();
        params.insert("cwd".into(), json!(cwd));
        params.insert("mcpServers".into(), Value::Array(mcp_servers));
        let mut ag_meta = Map::new();
        if has_mcp {
            // Opt into eager MCP tool schema loading on agy >= 1.6.4 so models receive client
            // tool schemas directly without needing built-in `read_file`.
            ag_meta.insert("eagerMcpServers".into(), json!([MCP_SERVER_NAME]));
        }
        if self.capabilities.antigravity_system_prompt_append {
            if let Some(sys) = system_prompt_append.filter(|s| !s.is_empty()) {
                ag_meta.insert("systemPrompt".into(), json!({"append": sys}));
            }
        }
        if !ag_meta.is_empty() {
            params.insert("_meta".into(), json!({"antigravity": Value::Object(ag_meta)}));
        }

        let result = self
            .request("session/new", Value::Object(params), Duration::from_secs(30))
            .await?;
        let session = result
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| KernelError::worker_unavailable("agy ACP did not return a sessionId"))?
            .to_owned();
        *self.session_id.lock().await = Some(session.clone());
        Ok(session)
    }

    pub async fn resume_session(
        &mut self,
        session_id: &str,
        cwd: &Path,
        mcp_servers: Vec<Value>,
    ) -> Result<String, KernelError> {
        let has_mcp = !mcp_servers.is_empty();
        let mut params = Map::new();
        params.insert("sessionId".into(), json!(session_id));
        params.insert("cwd".into(), json!(cwd));
        params.insert("mcpServers".into(), Value::Array(mcp_servers));
        if has_mcp {
            params.insert(
                "_meta".into(),
                json!({"antigravity": {"eagerMcpServers": [MCP_SERVER_NAME]}}),
            );
        }
        let result = self
            .request("session/resume", Value::Object(params), Duration::from_secs(30))
            .await?;
        let resolved = result
            .get("sessionId")
            .and_then(Value::as_str)
            .unwrap_or(session_id)
            .to_owned();
        *self.session_id.lock().await = Some(resolved.clone());
        Ok(resolved)
    }

    /// Branches `source_session_id` right after the turn containing `fork_message_id`.
    ///
    /// Must run on a freshly spawned process: a long-lived one keeps a stale snapshot of a
    /// session it forked before, and renames MCP tools when a server URL changes. The forked
    /// session inherits the source's system prompt; sending it again would append a second copy.
    pub async fn fork_session(
        &mut self,
        source_session_id: &str,
        fork_message_id: &ForkMessageId,
        cwd: &Path,
        mcp_servers: Vec<Value>,
        timeout: Duration,
    ) -> Result<String, ForkError> {
        let mut meta = json!({
            "jetbrains": {"air": {"fork": {"version": 1, "messageId": fork_message_id.as_str()}}}
        });
        if !mcp_servers.is_empty() {
            meta["antigravity"] = json!({"eagerMcpServers": [MCP_SERVER_NAME]});
        }
        let params = json!({
            "sessionId": source_session_id,
            "cwd": cwd,
            "mcpServers": mcp_servers,
            "_meta": meta
        });
        let result = self
            .request_raw("session/fork", params, timeout)
            .await
            .map_err(|failure| match failure {
                RequestFailure::Rpc(code, message) => ForkError::Rejected { code, message },
                RequestFailure::Transport(message) => ForkError::Transport(message),
            })?;
        let forked = result
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty() && *id != source_session_id)
            .ok_or_else(|| ForkError::Transport("session/fork returned no new sessionId".into()))?
            .to_owned();
        *self.session_id.lock().await = Some(forked.clone());
        Ok(forked)
    }

    pub async fn set_model(&mut self, session: &str, model: &str) -> SetModelOutcome {
        if model.trim().is_empty() {
            return SetModelOutcome::Applied;
        }
        match self
            .request_raw(
                "session/set_model",
                json!({"sessionId": session, "modelId": model, "model": model}),
                Duration::from_secs(5),
            )
            .await
        {
            Ok(_) => {
                // agy resets the thinking level to the new family's default.
                self.applied_thinking_level = None;
                SetModelOutcome::Applied
            }
            Err(RequestFailure::Rpc(Some(-32601), _)) => SetModelOutcome::MethodUnsupported,
            Err(RequestFailure::Rpc(_, msg) | RequestFailure::Transport(msg)) => {
                SetModelOutcome::Rejected(msg)
            }
        }
    }

    /// Applies the requested thinking level through the `thought_level` session option. (The
    /// `_meta.antigravity.tier` capability is the account's subscription tier, not this.)
    /// Best effort: a model without the exact level gets the nearest one it offers, and an agent
    /// without the option keeps its default.
    pub async fn set_thinking_level(&mut self, session: &str, level: &str) -> bool {
        if self.applied_thinking_level.as_deref() == Some(level) {
            return true;
        }
        let candidates: &[&str] = match level {
            "none" | "minimal" | "low" => &["low"],
            "medium" => &["medium", "high"],
            "xhigh" | "max" => &["xhigh", "high"],
            _ => &["high"],
        };
        for value in candidates {
            let outcome = self
                .request_raw(
                    "session/set_config_option",
                    json!({"sessionId": session, "configId": "thought_level", "value": value}),
                    Duration::from_secs(5),
                )
                .await;
            match outcome {
                Ok(_) => {
                    self.applied_thinking_level = Some(level.to_owned());
                    return true;
                }
                Err(RequestFailure::Rpc(Some(-32601), _)) => return false,
                Err(_) => {}
            }
        }
        false
    }

    pub async fn set_model_best_effort(&mut self, session: &str, model: &str) -> bool {
        matches!(
            self.set_model(session, model).await,
            SetModelOutcome::Applied | SetModelOutcome::MethodUnsupported
        )
    }

    pub async fn prompt(
        &mut self,
        session: &str,
        prompt_blocks: Vec<Value>,
        sender: mpsc::Sender<AcpEvent>,
        idle_timeout: Duration,
        bridge: Option<McpBridge>,
        mcp_tool_timeout: Duration,
    ) -> Result<Value, KernelError> {
        // A warm session can hold out-of-turn traffic from the previous turn (agy forwards
        // background wake-ups immediately). It must not surface as this turn's output.
        while let Ok(stale) = self.messages.try_recv() {
            self.answer_agent_request(&stale).await?;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.write(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "session/prompt",
            "params": {
                "sessionId": session,
                "prompt": prompt_blocks
            }
        }))
        .await?;
        let tick = Duration::from_millis(100);
        let mut idle_elapsed = Duration::ZERO;
        let mut tool_elapsed = Duration::ZERO;
        loop {
            let has_pending_tool = bridge.as_ref().is_some_and(|b| b.pending_len() > 0);
            let remaining = if has_pending_tool {
                mcp_tool_timeout.saturating_sub(tool_elapsed)
            } else {
                idle_timeout.saturating_sub(idle_elapsed)
            };
            if remaining.is_zero() {
                return Err(KernelError::timeout("agy ACP response timed out"));
            }
            let step = remaining.min(tick);
            let message = match timeout(step, self.messages.recv()).await {
                Ok(Some(msg)) => {
                    idle_elapsed = Duration::ZERO;
                    tool_elapsed = Duration::ZERO;
                    msg
                }
                Ok(None) => {
                    return Err(KernelError::worker_unavailable("agy ACP process exited"));
                }
                Err(_) => {
                    if has_pending_tool {
                        tool_elapsed += step;
                        idle_elapsed = Duration::ZERO;
                    } else {
                        idle_elapsed += step;
                        tool_elapsed = Duration::ZERO;
                    }
                    continue;
                }
            };
            if is_response_to(&message, id) {
                if let Some(error) = message.get("error") {
                    return Err(map_jsonrpc_error(error));
                }
                return Ok(message.get("result").cloned().unwrap_or(Value::Null));
            }
            if !self.answer_agent_request(&message).await? {
                let _ = sender.send(AcpEvent::Notification(message)).await;
            }
        }
    }

    pub async fn close(&mut self, session: &str) -> Result<(), KernelError> {
        self.request(
            "session/close",
            json!({"sessionId": session}),
            Duration::from_secs(3),
        )
        .await
        .map(|_| ())
    }

    pub async fn cancel(&mut self, session: &str) -> Result<(), KernelError> {
        self.notify("session/cancel", json!({"sessionId": session}))
            .await
    }

    /// Replies to agent-initiated JSON-RPC requests. Returns `false` for notifications and
    /// responses, which need no reply. Methods we never advertised get `-32601`, so the agent
    /// fails fast instead of blocking the turn until the idle timeout.
    async fn answer_agent_request(&mut self, message: &Value) -> Result<bool, KernelError> {
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            return Ok(false);
        };
        if method == "session/request_permission" {
            self.respond_permission(message).await?;
            return Ok(true);
        }
        let Some(id) = message.get("id").filter(|id| !id.is_null()) else {
            return Ok(false);
        };
        self.write(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32601, "message": "method not supported by this client"}
        }))
        .await?;
        Ok(true)
    }

    async fn respond_permission(&mut self, message: &Value) -> Result<(), KernelError> {
        let id = message
            .get("id")
            .cloned()
            .ok_or_else(|| KernelError::worker_unavailable("permission callback had no id"))?;
        let params = message.get("params").unwrap_or(&Value::Null);
        let allow = self.is_allowed_mcp_permission(params);
        // Official ACP / agy 1.6.4 `RequestPermissionResult` nests `outcome` as an object:
        // `{"outcome": {"outcome": "selected", "optionId": "..."}}` or `{"outcome": {"outcome": "cancelled"}}`.
        // Only ever select an option the agent offered. `cancelled` means "the whole prompt
        // turn was cancelled", so a denial picks `reject_once` and lets the model continue.
        let wanted = if allow { "allow_once" } else { "reject_once" };
        let selected = params
            .get("options")
            .and_then(Value::as_array)
            .and_then(|options| {
                options
                    .iter()
                    .find(|option| option.get("kind").and_then(Value::as_str) == Some(wanted))
            })
            .and_then(|option| option.get("optionId").or_else(|| option.get("id")))
            .and_then(Value::as_str);
        let result_obj = match selected {
            Some(option_id) => json!({"outcome": {"outcome": "selected", "optionId": option_id}}),
            None => json!({"outcome": {"outcome": "cancelled"}}),
        };
        self.write(json!({"jsonrpc": "2.0", "id": id, "result": result_obj}))
            .await
    }

    pub(crate) fn is_allowed_mcp_permission(&self, params: &Value) -> bool {
        let allowed = self.allowed_mcp_tools.read();
        is_allowed_mcp_permission_for_list(&allowed, params)
    }

    pub async fn request(
        &mut self,
        method: &str,
        params: Value,
        budget: Duration,
    ) -> Result<Value, KernelError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.write(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }))
        .await?;
        let deadline = Instant::now() + budget;
        loop {
            let message = timeout_at(deadline, self.messages.recv())
                .await
                .map_err(|_| {
                    KernelError::worker_unavailable(format!("agy ACP {method} timed out"))
                })?
                .ok_or_else(|| KernelError::worker_unavailable("agy ACP process exited"))?;
            if is_response_to(&message, id) {
                if let Some(error) = message.get("error") {
                    return Err(map_jsonrpc_error(error));
                }
                return Ok(message.get("result").cloned().unwrap_or(Value::Null));
            }
            self.answer_agent_request(&message).await?;
        }
    }

    async fn request_raw(
        &mut self,
        method: &str,
        params: Value,
        budget: Duration,
    ) -> Result<Value, RequestFailure> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.write(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }))
        .await
        .map_err(|e| RequestFailure::Transport(e.message))?;
        let deadline = Instant::now() + budget;
        loop {
            let message = timeout_at(deadline, self.messages.recv())
                .await
                .map_err(|_| RequestFailure::Transport(format!("agy ACP {method} timed out")))?
                .ok_or_else(|| {
                    RequestFailure::Transport("agy ACP process exited".to_owned())
                })?;
            if is_response_to(&message, id) {
                if let Some(error) = message.get("error") {
                    let code = error.get("code").and_then(Value::as_i64);
                    let msg = error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("agy ACP request failed")
                        .to_owned();
                    return Err(RequestFailure::Rpc(code, msg));
                }
                return Ok(message.get("result").cloned().unwrap_or(Value::Null));
            }
            self.answer_agent_request(&message)
                .await
                .map_err(|e| RequestFailure::Transport(e.message))?;
        }
    }

    async fn notify(&mut self, method: &str, params: Value) -> Result<(), KernelError> {
        self.write(json!({"jsonrpc":"2.0","method":method,"params":params}))
            .await
    }

    async fn write(&mut self, value: Value) -> Result<(), KernelError> {
        let mut line = serde_json::to_vec(&value)
            .map_err(|e| KernelError::worker_unavailable(e.to_string()))?;
        line.push(b'\n');
        timeout(ACP_WRITE_TIMEOUT, async {
            let mut stdin = self.stdin.lock().await;
            stdin.write_all(&line).await?;
            stdin.flush().await
        })
        .await
        .map_err(|_| KernelError::worker_unavailable("agy ACP stopped reading its input"))?
        .map_err(|e| KernelError::worker_unavailable(format!("agy ACP write failed: {e}")))
    }

    pub async fn shutdown(&mut self) {
        let session_id = { self.session_id.lock().await.take() };
        if let Some(id) = session_id {
            if self.capabilities.close {
                let _ = timeout(Duration::from_secs(3), self.close(&id)).await;
            }
        }
        if let Some(pgid) = self.pgid.take() {
            let _ = tokio::task::spawn_blocking(move || {
                terminate_process_group(pgid, Duration::from_millis(200))
            })
            .await;
        }
        let _ = self.child.start_kill();
        let _ = self.child.wait().await;
    }
}

/// True only for the response to our own request `id`. JSON-RPC ids are scoped to the sender:
/// agent-initiated requests (which carry `method`) may legitimately reuse the same number.
fn is_response_to(message: &Value, id: u64) -> bool {
    message.get("method").is_none() && message.get("id").and_then(Value::as_u64) == Some(id)
}

fn ensure_strict_settings_file(account: &AccountConfig) -> Result<(), KernelError> {
    use std::io::{Read, Write};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let app_dir = account.gemini_dir().join(&account.app_data_dir);
    std::fs::create_dir_all(&app_dir).map_err(|e| {
        KernelError::worker_unavailable(format!("cannot create agy app_data_dir: {e}"))
    })?;
    let _ = std::fs::set_permissions(&app_dir, std::fs::Permissions::from_mode(0o700));
    crate::isolation::validate_private_dir(&app_dir)?;
    let target = app_dir.join("settings.json");
    let expected = STRICT_SETTINGS_JSON.as_bytes();
    // Hot-path dedup: skip temp-file + fsync + rename when an owner-only regular settings.json
    // already holds the exact strict policy (reduces filesystem contention under concurrent spawns).
    match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&target)
    {
        Ok(mut existing) => {
            if let Ok(meta) = existing.metadata() {
                let euid = unsafe { libc::geteuid() };
                if meta.is_file()
                    && meta.mode() & 0o077 == 0
                    && (meta.uid() == euid || meta.uid() == 0)
                    && meta.len() == expected.len() as u64
                {
                    let mut buf = Vec::with_capacity(expected.len());
                    if existing.read_to_end(&mut buf).is_ok() && buf == expected {
                        return Ok(());
                    }
                }
            }
        }
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(KernelError::bad_request(
                "refusing symlink settings.json in agy app_data_dir",
            ));
        }
        Err(_) => {
            if let Ok(meta) = std::fs::symlink_metadata(&target) {
                if meta.file_type().is_symlink() {
                    return Err(KernelError::bad_request(
                        "refusing symlink settings.json in agy app_data_dir",
                    ));
                }
            }
        }
    }
    let tmp = app_dir.join(format!(
        ".settings.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let res = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        f.write_all(expected)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &target)?;
        Ok::<(), std::io::Error>(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.map_err(|e| KernelError::worker_unavailable(format!("cannot write agy settings.json: {e}")))
}

fn is_allowed_mcp_permission_for_list(allowed_mcp_tools: &[String], params: &Value) -> bool {
    let tool_call = params.get("toolCall").unwrap_or(params);
    let pick = |source: &Value, keys: &[&str]| -> Option<String> {
        keys.iter()
            .find_map(|key| source.get(*key).and_then(Value::as_str))
            .map(str::to_owned)
    };
    // `name` is the tool identifier in agy 1.6.4; `title` is display text ("Run <name>") and is
    // consulted only when no identifier is present.
    let raw_name = pick(tool_call, &["name", "toolName", "title"]).unwrap_or_default();
    let raw_name = raw_name.trim();
    if raw_name.is_empty() || raw_name.chars().any(char::is_whitespace) {
        return false;
    }
    if raw_name == "call_mcp_tool" {
        // Lazy MCP loading. agy 1.6.4 reports it as kind `execute` with PascalCase arguments,
        // so it is authorized by its exact server/tool target before the kind filter below.
        let input = ["rawInput", "args", "arguments", "input"]
            .iter()
            .find_map(|key| tool_call.get(*key))
            .unwrap_or(&Value::Null);
        let server = pick(input, &["ServerName", "serverName", "server_name", "server"]);
        let tool = pick(input, &["ToolName", "toolName", "tool_name", "name"]);
        return server.as_deref() == Some(MCP_SERVER_NAME)
            && tool.is_some_and(|tool| allowed_mcp_tools.contains(&tool));
    }
    if let Some(kind) = tool_call.get("kind").and_then(Value::as_str) {
        let lk = kind.to_ascii_lowercase();
        if matches!(
            lk.as_str(),
            "execute"
                | "edit"
                | "delete"
                | "move"
                | "read"
                | "search"
                | "fetch"
                | "shell"
                | "command"
                | "write"
        ) {
            return false;
        }
    }
    let explicit_server = tool_call
        .get("mcpServer")
        .or_else(|| tool_call.get("serverName"))
        .or_else(|| tool_call.get("server"))
        .and_then(Value::as_str);
    if let Some(server) = explicit_server {
        if server != MCP_SERVER_NAME {
            return false;
        }
        let stripped = raw_name
            .strip_prefix("mcp__client-tools__")
            .or_else(|| raw_name.strip_prefix("mcp__client_tools__"))
            .or_else(|| raw_name.strip_prefix("mcp_client-tools_"))
            .or_else(|| raw_name.strip_prefix("mcp_client_tools_"))
            .or_else(|| raw_name.strip_prefix("client-tools/"))
            .or_else(|| raw_name.strip_prefix("client-tools:"))
            .unwrap_or(raw_name);
        return allowed_mcp_tools.iter().any(|allowed| allowed == stripped);
    }
    let qualified = raw_name
        .strip_prefix("mcp__client-tools__")
        .or_else(|| raw_name.strip_prefix("mcp__client_tools__"))
        .or_else(|| raw_name.strip_prefix("mcp_client-tools_"))
        .or_else(|| raw_name.strip_prefix("mcp_client_tools_"))
        .or_else(|| raw_name.strip_prefix("client-tools/"))
        .or_else(|| raw_name.strip_prefix("client-tools:"));
    match qualified {
        Some(tool) => allowed_mcp_tools.iter().any(|allowed| allowed == tool),
        None => false,
    }
}

fn map_jsonrpc_error(error: &Value) -> KernelError {
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("agy ACP request failed");
    let lower = message.to_ascii_lowercase();
    if lower.contains("authentication required")
        || lower.contains("not logged in")
        || lower.contains("unauthenticated")
    {
        return KernelError::oauth_required();
    }
    if lower.contains("quota") || lower.contains("rate limit") || lower.contains("exhausted") {
        return KernelError::new(
            http::StatusCode::TOO_MANY_REQUESTS,
            "gemini_quota_exhausted",
            message,
        );
    }
    if lower.contains("location unsupported")
        || lower.contains("not currently available in your location")
        || lower.contains("not available in your country")
        || lower.contains("unsupported region")
    {
        return KernelError::eligibility("gemini_location_unsupported", message, None);
    }
    if lower.contains("session not found") || lower.contains("conversation not found") {
        return KernelError::new(http::StatusCode::NOT_FOUND, "gemini_invalid_request", message);
    }
    classify_upstream_error(message).unwrap_or_else(|| KernelError::worker_unavailable(message))
}

/// True for the text agy 1.6.4 sends as an ordinary `agent_message_chunk` when a turn dies:
/// `"\n\u{26a0} <error>\n"`, followed by a normal `end_turn` response.
pub fn is_failure_notice(text: &str) -> bool {
    text.starts_with('\n') && text.ends_with('\n') && text.trim_start().starts_with('\u{26a0}')
}

pub fn is_executor_error(notice: &str) -> bool {
    notice.contains("agent executor error")
}

/// Maps a confirmed failure notice to the HTTP error the gateway needs for failover decisions.
pub fn failure_notice_error(notice: &str) -> KernelError {
    let detail = notice
        .trim()
        .trim_start_matches('\u{26a0}')
        .trim_start()
        .trim_start_matches("agent executor error: ")
        .trim_start_matches("generating and executing: ");
    let detail: String = detail
        .chars()
        .filter(|ch| !ch.is_control())
        .take(1024)
        .collect();
    let lower = detail.to_ascii_lowercase();
    if lower.contains("advertises an invalid parameter schema")
        || lower.contains("not valid against metaschema")
    {
        return KernelError::bad_request(detail);
    }
    classify_upstream_error(&detail).unwrap_or_else(|| {
        KernelError::new(http::StatusCode::BAD_GATEWAY, "acp_turn_failed", detail)
    })
}

/// Recognizes the genai error text agy embeds in its messages:
/// `Error 403, Message: ..., Status: PERMISSION_DENIED, Details: [...]`.
pub fn classify_upstream_error(text: &str) -> Option<KernelError> {
    use http::StatusCode;
    let status = text.split("Error ").skip(1).find_map(|rest| {
        let digits = rest.get(..3)?;
        let ends = rest[3..].chars().next().is_none_or(|ch| !ch.is_ascii_digit());
        digits
            .parse::<u16>()
            .ok()
            .filter(|code| ends && (400..600).contains(code))
    })?;
    if let Some(diagnostic) = crate::fifo_diag::parse_diagnostic(text.as_bytes()) {
        return Some(eligibility_error(&diagnostic));
    }
    let grpc = text
        .split_once("Status: ")
        .map(|(_, rest)| {
            rest.split(|ch: char| !ch.is_ascii_uppercase() && ch != '_')
                .next()
                .unwrap_or("")
        })
        .unwrap_or("");
    Some(match (status, grpc) {
        (401, _) | (_, "UNAUTHENTICATED") => {
            KernelError::new(StatusCode::UNAUTHORIZED, "gemini_oauth_required", text)
        }
        (429, _) | (_, "RESOURCE_EXHAUSTED") => {
            KernelError::new(StatusCode::TOO_MANY_REQUESTS, "gemini_quota_exhausted", text)
        }
        (403, _) => KernelError::new(StatusCode::FORBIDDEN, "permission_denied", text),
        (404, _) => KernelError::new(StatusCode::NOT_FOUND, "gemini_model_unavailable", text),
        (400..=499, _) => KernelError::bad_request(text),
        _ => {
            let mut error = KernelError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "gemini_upstream_unavailable",
                text,
            );
            error.retryable = true;
            error
        }
    })
}

fn cap_enabled(value: Option<&Value>) -> bool {
    matches!(value, Some(Value::Bool(true) | Value::Object(_)))
}

impl AcpCapabilities {
    pub fn empty() -> Self {
        Self {
            raw: Value::Null,
            version: None,
            mcp_http: false,
            image: false,
            audio: false,
            embedded_context: false,
            resume: false,
            close: false,
            fork: false,
            load: false,
            list: false,
            antigravity_tier: false,
            antigravity_system_prompt_append: false,
            antigravity_turn_usage: false,
            antigravity: Value::Null,
        }
    }

    pub fn from_initialize(value: &Value) -> Self {
        let caps = value
            .get("agentCapabilities")
            .cloned()
            .unwrap_or(Value::Null);
        let mcp = caps
            .get("mcpCapabilities")
            .or_else(|| caps.get("mcp_capabilities"))
            .and_then(|v| v.get("http"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let prompts = caps.get("promptCapabilities");
        let sessions = caps
            .get("sessionCapabilities")
            .or_else(|| caps.get("session_capabilities"));
        let antigravity = caps
            .get("_meta")
            .and_then(|v| v.get("antigravity"))
            .cloned()
            .unwrap_or(Value::Null);
        Self {
            raw: caps.clone(),
            version: value
                .get("agentInfo")
                .and_then(|v| v.get("version"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            mcp_http: mcp,
            image: prompts
                .and_then(|v| v.get("image"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            audio: prompts
                .and_then(|v| v.get("audio"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            embedded_context: prompts
                .and_then(|v| v.get("embeddedContext"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            resume: cap_enabled(sessions.and_then(|v| v.get("resume"))),
            close: cap_enabled(sessions.and_then(|v| v.get("close"))),
            fork: cap_enabled(sessions.and_then(|v| v.get("fork"))),
            load: cap_enabled(sessions.and_then(|v| v.get("load")))
                || caps
                    .get("loadSession")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            list: cap_enabled(sessions.and_then(|v| v.get("list"))),
            antigravity_tier: antigravity
                .get("tier")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            antigravity_system_prompt_append: antigravity
                .get("systemPrompt")
                .and_then(|v| v.get("append"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            antigravity_turn_usage: antigravity
                .get("turnUsage")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            antigravity,
        }
    }
}

pub fn eligibility_error(diagnostic: &crate::fifo_diag::EligibilityDiagnostic) -> KernelError {
    let code = match diagnostic.code.as_str() {
        "gemini_location_unsupported" => "gemini_location_unsupported",
        "gemini_account_verification_required" => "gemini_account_verification_required",
        _ => "gemini_account_ineligible",
    };
    KernelError::eligibility(
        code,
        diagnostic.message.clone(),
        diagnostic.validation_url.clone(),
    )
}

async fn read_json_lines(stdout: ChildStdout, sender: mpsc::Sender<Value>) {
    let mut reader = BufReader::new(stdout);
    let mut buf = Vec::with_capacity(4096);
    loop {
        buf.clear();
        let mut limited = (&mut reader).take((MAX_ACP_LINE_BYTES + 1) as u64);
        match limited.read_until(b'\n', &mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if buf.len() > MAX_ACP_LINE_BYTES {
            let synth_response_id = extract_oversized_response_id(&buf);
            if !buf.ends_with(b"\n") {
                // Consume only through this line's newline, preserving buffered messages after it.
                loop {
                    let available = match reader.fill_buf().await {
                        Ok([]) | Err(_) => return,
                        Ok(bytes) => bytes,
                    };
                    let newline = available.iter().position(|byte| *byte == b'\n');
                    let consumed = newline.map_or(available.len(), |index| index + 1);
                    reader.consume(consumed);
                    if newline.is_some() {
                        break;
                    }
                }
            }
            if let Some(id) = synth_response_id {
                let err_msg = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32000,
                        "message": "agy ACP response line exceeded 4 MiB limit"
                    }
                });
                if sender.send(err_msg).await.is_err() {
                    break;
                }
            }
            continue;
        }
        if let Ok(line) = std::str::from_utf8(&buf) {
            if let Ok(value) = serde_json::from_str(line.trim()) {
                if sender.send(value).await.is_err() {
                    break;
                }
            }
        }
    }
}

fn extract_oversized_response_id(buf: &[u8]) -> Option<u64> {
    let prefix = std::str::from_utf8(&buf[..buf.len().min(512)]).ok()?;
    if prefix.contains("\"method\"") {
        return None;
    }
    let idx = prefix.find("\"id\"")?;
    let rest = &prefix[idx + 4..];
    let colon = rest.find(':')?;
    let digits: String = rest[colon + 1..]
        .trim_start()
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

pub async fn probe_async(agy_bin: &Path, run_dir: &Path) -> Result<AcpCapabilities, KernelError> {
    probe_async_with_identity(agy_bin, run_dir, None).await
}

pub async fn probe_async_with_identity(
    agy_bin: &Path,
    run_dir: &Path,
    installation_id: Option<String>,
) -> Result<AcpCapabilities, KernelError> {
    let temp = run_dir.join(format!(
        ".acp-probe-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let home = temp.join("home");
    let gemini = temp.join("gemini");
    let work = temp.join("work");
    let run = temp.join("run");
    for path in [&home, &gemini, &work, &run] {
        std::fs::create_dir_all(path).map_err(|e| {
            KernelError::worker_unavailable(format!("cannot create probe dir: {e}"))
        })?;
        std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .map_err(|e| {
                KernelError::worker_unavailable(format!("cannot secure probe dir: {e}"))
            })?;
    }
    let account = AccountConfig {
        account_id: "probe".into(),
        agy_home: home,
        gemini_dir: Some(gemini),
        work_dir: work,
        run_dir: run.clone(),
        // Blackhole egress during startup capability probe so initialize can never leak externally.
        netns_transparent_egress: false,
        proxy_url: Some("http://127.0.0.1:1".into()),
        installation_id,
        ..Default::default()
    };
    let fifo = FifoDiagnostics::create(&run, "probe")?;
    let res = AcpProcess::spawn(agy_bin, &account, &fifo).await;
    let output = match res {
        Ok(mut process) => {
            let caps = process.capabilities.clone();
            process.shutdown().await;
            Ok(caps)
        }
        Err(e) => Err(e),
    };
    drop(fifo);
    let _ = std::fs::remove_dir_all(&temp);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_parses_both_object_and_boolean_session_capabilities() {
        // Real agy 1.6.4 initialize payload shape (objects for sessionCapabilities!)
        let caps = AcpCapabilities::from_initialize(&json!({
            "agentInfo": {"name": "Antigravity ACP Server", "version": "1.6.4"},
            "agentCapabilities": {
                "loadSession": true,
                "mcpCapabilities": {"http": true},
                "promptCapabilities": {"image": true, "audio": true, "embeddedContext": true},
                "sessionCapabilities": {"resume": {}, "close": {}, "load": {}, "list": {}, "fork": {}},
                "_meta": {"antigravity": {"tier": true, "systemPrompt": {"append": true}, "turnUsage": true}}
            }
        }));
        assert_eq!(caps.version.as_deref(), Some("1.6.4"));
        assert!(caps.mcp_http);
        assert!(caps.image && caps.audio && caps.embedded_context);
        assert!(caps.resume && caps.close && caps.load && caps.list && caps.fork);
        assert!(caps.antigravity_tier);
        assert!(caps.antigravity_system_prompt_append);
        assert!(caps.antigravity_turn_usage);
    }

    #[test]
    fn fork_message_id_only_accepts_step_numbers() {
        assert_eq!(ForkMessageId::parse("step-7").unwrap().as_str(), "step-7");
        for bad in [
            "", " ", "step-", "step", "7", "step-7 ", " step-7", "step-7\n", "step--7", "step-7a",
            "Step-7", "xstep-7", "step-\u{0667}", "step-99999999999999999999999",
        ] {
            assert!(ForkMessageId::parse(bad).is_none(), "{bad:?}");
        }
        assert!(!AcpCapabilities::from_initialize(&json!({
            "agentCapabilities": {"sessionCapabilities": {"resume": {}}}
        })).fork);
    }

    #[test]
    fn brand_neutral_identifiers_contain_no_denied_tokens() {
        for ident in [MCP_SERVER_NAME, ACP_CLIENT_NAME] {
            let lower = ident.to_ascii_lowercase();
            for denied in crate::fingerprint::BRAND_DENY {
                assert!(
                    !lower.contains(denied),
                    "identifier {ident} leaked denied brand token {denied}"
                );
            }
        }
    }

    #[test]
    fn upstream_failures_reported_as_chat_text_map_to_http_errors() {
        let notice = |code: u16, status: &str, message: &str| {
            format!("\n\u{26a0} agent executor error: generating and executing: Error {code}, Message: {message}, Status: {status}, Details: []\n")
        };
        for (code, status, message, http, expected) in [
            (401, "UNAUTHENTICATED", "x", 401, "gemini_oauth_required"),
            (403, "PERMISSION_DENIED", "x", 403, "permission_denied"),
            (403, "PERMISSION_DENIED", "Verify your account to continue", 403, "gemini_account_verification_required"),
            (400, "FAILED_PRECONDITION", "User location is not supported for the API use.", 403, "gemini_location_unsupported"),
            (400, "INVALID_ARGUMENT", "x", 400, "gemini_invalid_request"),
            (404, "NOT_FOUND", "x", 404, "gemini_model_unavailable"),
            (429, "RESOURCE_EXHAUSTED", "x", 429, "gemini_quota_exhausted"),
            (503, "UNAVAILABLE", "x", 503, "gemini_upstream_unavailable"),
            (500, "INTERNAL", "x", 503, "gemini_upstream_unavailable"),
        ] {
            let text = notice(code, status, message);
            assert!(is_failure_notice(&text) && is_executor_error(&text));
            let error = failure_notice_error(&text);
            assert_eq!((error.status.as_u16(), error.code), (http, expected), "{text}");
            assert!(error.message.contains(message));
        }
        let opaque = failure_notice_error("\n\u{26a0} Agent execution terminated due to error.\n");
        assert_eq!((opaque.status.as_u16(), opaque.code), (502, "acp_turn_failed"));
        let schema_err = failure_notice_error(
            "\n\u{26a0} agent executor error: building toolbox: tool \"mcp_client-tools_run_command\" advertises an invalid parameter schema: not valid against metaschema\n",
        );
        assert_eq!((schema_err.status.as_u16(), schema_err.code), (400, "gemini_invalid_request"));
        assert!(!is_failure_notice("\u{26a0} Back up your data first."));
        assert!(classify_upstream_error("Error 5000 files").is_none());
        assert!(classify_upstream_error("failed").is_none());
    }

    /// Payloads captured from the official agy 1.6.4 binary driven by a loopback fake model.
    #[test]
    fn permission_whitelist_matches_captured_agy_1_6_4_payloads() {
        let allowed = vec!["weather_lookup".to_owned()];
        let eager = |name: &str| {
            json!({"sessionId": "s", "toolCall": {
                "sessionUpdate": "tool_call", "toolCallId": "aa42e189", "name": name,
                "args": {"city": "Paris", "toolSummary": "weather"}, "status": "pending",
                "kind": "other", "title": format!("Run {name}"),
                "rawInput": {"city": "Paris", "toolSummary": "weather"}
            }})
        };
        assert!(is_allowed_mcp_permission_for_list(&allowed, &eager("mcp_client-tools_weather_lookup")));
        assert!(!is_allowed_mcp_permission_for_list(&allowed, &eager("mcp_client-tools_other")));
        assert!(!is_allowed_mcp_permission_for_list(&allowed, &eager("mcp_evil_weather_lookup")));
        let lazy = |server: &str, tool: &str| {
            json!({"toolCall": {
                "name": "call_mcp_tool", "kind": "execute", "title": format!("MCP Tool {tool}"),
                "rawInput": {"Arguments": {"city": "Paris"}, "ServerName": server, "ToolName": tool}
            }})
        };
        assert!(is_allowed_mcp_permission_for_list(&allowed, &lazy("client-tools", "weather_lookup")));
        assert!(!is_allowed_mcp_permission_for_list(&allowed, &lazy("other", "weather_lookup")));
        assert!(!is_allowed_mcp_permission_for_list(&allowed, &lazy("client-tools", "run_command")));
        // A shell command whose text imitates an MCP tool stays a shell command.
        assert!(!is_allowed_mcp_permission_for_list(&allowed, &json!({"toolCall": {
            "name": "run_command", "kind": "execute", "title": "mcp_client-tools_weather_lookup",
            "rawInput": {"ServerName": "client-tools", "ToolName": "weather_lookup"}
        }})));
    }

    #[test]
    fn permission_whitelist_blocks_spoofing_and_builtin_tools() {
        let allowed = vec!["bash".to_owned(), "weather_lookup".to_owned()];
        // Substring spoof in shell command title MUST be rejected!
        assert!(!is_allowed_mcp_permission_for_list(
            &allowed,
            &json!({
                "toolCall": {
                    "kind": "execute",
                    "title": "Run command: echo client-tools && cat /etc/passwd"
                }
            })
        ));
        // Bare built-in tool name MUST be rejected even if client declared a tool named "bash"!
        assert!(!is_allowed_mcp_permission_for_list(
            &allowed,
            &json!({
                "toolCall": { "name": "bash" }
            })
        ));
        assert!(!is_allowed_mcp_permission_for_list(
            &allowed,
            &json!({
                "toolCall": { "kind": "edit", "name": "mcp__client-tools__weather_lookup" }
            })
        ));
        // Unknown MCP tool MUST be rejected!
        assert!(!is_allowed_mcp_permission_for_list(
            &allowed,
            &json!({
                "toolCall": { "name": "mcp__client-tools__unregistered" }
            })
        ));
        // Exact server-qualified allowed MCP tool MUST be approved!
        assert!(is_allowed_mcp_permission_for_list(
            &allowed,
            &json!({
                "toolCall": { "kind": "other", "name": "mcp__client-tools__weather_lookup" }
            })
        ));
        assert!(is_allowed_mcp_permission_for_list(
            &allowed,
            &json!({
                "toolCall": { "mcpServer": "client-tools", "name": "weather_lookup" }
            })
        ));
        // Real agy 1.6.4 single-underscore and lazy `call_mcp_tool` forms (N2):
        assert!(is_allowed_mcp_permission_for_list(
            &allowed,
            &json!({
                "toolCall": { "name": "mcp_client-tools_weather_lookup" }
            })
        ));
        assert!(is_allowed_mcp_permission_for_list(
            &allowed,
            &json!({
                "toolCall": {
                    "name": "call_mcp_tool",
                    "rawInput": { "serverName": "client-tools", "toolName": "weather_lookup" }
                }
            })
        ));
        assert!(!is_allowed_mcp_permission_for_list(
            &allowed,
            &json!({
                "toolCall": {
                    "name": "call_mcp_tool",
                    "rawInput": { "serverName": "other-server", "toolName": "weather_lookup" }
                }
            })
        ));
        assert!(!is_allowed_mcp_permission_for_list(
            &allowed,
            &json!({
                "toolCall": {
                    "name": "call_mcp_tool",
                    "rawInput": { "serverName": "client-tools", "toolName": "unregistered" }
                }
            })
        ));
    }

    #[test]
    fn strict_settings_file_dedup_preserves_inode_and_repairs_tampered_file() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let root = std::env::temp_dir().join(format!(
            "agy-settings-dedup-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&root).expect("create temp root");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let gemini = root.join(".gemini");
        let account = AccountConfig {
            account_id: "acct-settings".into(),
            agy_home: root.clone(),
            gemini_dir: Some(gemini.clone()),
            app_data_dir: "antigravity-cli".into(),
            work_dir: root.clone(),
            run_dir: root.clone(),
            ..Default::default()
        };
        let target = gemini.join("antigravity-cli").join("settings.json");

        ensure_strict_settings_file(&account).expect("first write succeeds");
        let meta1 = std::fs::symlink_metadata(&target).expect("metadata after first write");
        assert_eq!(meta1.mode() & 0o777, 0o600);

        // Second call with identical content & mode must skip rewrite (same inode).
        ensure_strict_settings_file(&account).expect("dedup pass succeeds");
        let meta2 = std::fs::symlink_metadata(&target).expect("metadata after dedup pass");
        assert_eq!(meta1.ino(), meta2.ino(), "unchanged settings.json must not rewrite");

        // Loose permissions must trigger atomic repair back to 0600.
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        ensure_strict_settings_file(&account).expect("mode repair succeeds");
        let meta3 = std::fs::symlink_metadata(&target).expect("metadata after mode repair");
        assert_eq!(meta3.mode() & 0o777, 0o600);
        assert_ne!(meta2.ino(), meta3.ino());

        // Tampered content must be overwritten with STRICT_SETTINGS_JSON.
        std::fs::write(&target, b"{}").unwrap();
        ensure_strict_settings_file(&account).expect("content repair succeeds");
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            STRICT_SETTINGS_JSON
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
