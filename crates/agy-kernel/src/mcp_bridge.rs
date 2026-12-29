use crate::protocol::{MediaItem, bridge_tool_name, fold_object_root_schema};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

/// Brand-neutral MCP server identifier exposed to `agy acp`.
pub const MCP_SERVER_NAME: &str = "client-tools";
/// Tool arguments (e.g. whole-file writes) routinely exceed axum's 2 MiB default body limit.
const MAX_MCP_BODY_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub struct ClientTool {
    pub original_name: String,
    pub schema: Value,
    pub description: Option<String>,
}

#[derive(Debug, Clone)]
pub struct FunctionCall {
    pub call_id: String,
    pub account_id: String,
    pub conversation_id: String,
    pub original_tool_name: String,
    pub arguments: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveOutcome {
    Resolved,
    NotFound,
    ScopeMismatch,
    Replayed,
}

/// Client-supplied tool result, including media (e.g. a screenshot) attached to it.
struct ToolReply {
    value: Value,
    media: Vec<MediaItem>,
}

struct ParkedCall {
    account_id: String,
    conversation_id: String,
    original_tool_name: String,
    reply: oneshot::Sender<ToolReply>,
}

#[derive(Debug, Clone)]
struct BridgedToolMeta {
    original_name: String,
    tool_summary_alias: Option<String>,
}

fn schema_requires_tool_summary(schema: &Value) -> bool {
    let has_in_req = |v: &Value| {
        v.get("required")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|item| item.as_str() == Some("toolSummary")))
    };
    if has_in_req(schema) {
        return true;
    }
    if let Some(items) = schema.get("allOf").and_then(Value::as_array) {
        if items.iter().any(has_in_req) {
            return true;
        }
    }
    for key in ["oneOf", "anyOf"] {
        if let Some(items) = schema.get(key).and_then(Value::as_array) {
            let obj_items: Vec<&Value> = items
                .iter()
                .filter(|item| {
                    item.get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.eq_ignore_ascii_case("object"))
                        || item.get("properties").and_then(Value::as_object).is_some()
                })
                .collect();
            if !obj_items.is_empty() && obj_items.iter().all(|item| has_in_req(item)) {
                return true;
            }
        }
    }
    false
}

/// Prepares a client tool's JSON Schema for `agy`'s MCP toolbox.
///
/// `agy` reserves the top-level parameter `"toolSummary"` on every MCP tool: it appends
/// `"toolSummary"` to `required` (failing Draft 2020-12 if already present) and strips
/// `"toolSummary"` from `tools/call` arguments before forwarding to our MCP server.
/// When a caller's tool explicitly declares `"toolSummary"` (such as Orca's `run_command`),
/// we alias it to a non-colliding property name in `tools/list` and restore it back to
/// `"toolSummary"` in `tools/call` so the caller never loses a required parameter.
fn prepare_mcp_tool_schema(raw_schema: &Value) -> (Value, Option<String>) {
    let required_tool_summary = schema_requires_tool_summary(raw_schema);
    let mut folded = fold_object_root_schema(raw_schema);
    let Some(root) = folded.as_object_mut() else {
        return (folded, None);
    };
    let Some(props) = root.get_mut("properties").and_then(Value::as_object_mut) else {
        return (folded, None);
    };
    let Some(ts_prop) = props.remove("toolSummary") else {
        return (folded, None);
    };
    let alias = ["tool_summary", "client_tool_summary", "_client_toolSummary"]
        .into_iter()
        .find(|cand| !props.contains_key(*cand))
        .map(str::to_owned)
        .unwrap_or_else(|| {
            let mut n = 0usize;
            loop {
                let cand = format!("_client_toolSummary_{n}");
                if !props.contains_key(&cand) {
                    break cand;
                }
                n += 1;
            }
        });
    props.insert(alias.clone(), ts_prop);
    if required_tool_summary {
        let req = root
            .entry("required".to_owned())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(arr) = req.as_array_mut() {
            if !arr.iter().any(|v| v.as_str() == Some(alias.as_str())) {
                arr.push(Value::String(alias.clone()));
            }
        }
    }
    (folded, Some(alias))
}

struct StateData {
    token: String,
    account_id: String,
    conversation_id: String,
    tools: Mutex<Vec<ClientTool>>,
    by_bridge: Mutex<HashMap<String, BridgedToolMeta>>,
    pending: Mutex<HashMap<String, ParkedCall>>,
    consumed: Mutex<HashSet<String>>,
    calls_tx: Mutex<Option<mpsc::UnboundedSender<FunctionCall>>>,
    tool_choice_none: Mutex<bool>,
    tool_timeout: Duration,
    abandoned: AtomicBool,
    on_abandon: Mutex<Option<oneshot::Sender<()>>>,
}

#[derive(Clone)]
pub struct McpBridge {
    state: Arc<StateData>,
    pub url: String,
    task: Arc<JoinHandle<()>>,
}

impl McpBridge {
    pub async fn start(
        account_id: String,
        conversation_id: String,
        tools: Vec<ClientTool>,
        tool_choice_none: bool,
        tool_timeout: Duration,
    ) -> std::io::Result<(Self, mpsc::UnboundedReceiver<FunctionCall>)> {
        let mut token_bytes = [0u8; 24];
        getrandom::getrandom(&mut token_bytes)
            .map_err(|_| std::io::Error::other("CSPRNG unavailable"))?;
        let token = hex::encode(token_bytes);
        let mut by_bridge = HashMap::new();
        for tool in &tools {
            let (_, tool_summary_alias) = prepare_mcp_tool_schema(&tool.schema);
            by_bridge.insert(
                bridge_tool_name(&tool.original_name),
                BridgedToolMeta {
                    original_name: tool.original_name.clone(),
                    tool_summary_alias,
                },
            );
        }
        let (calls_tx, calls_rx) = mpsc::unbounded_channel();
        let state = Arc::new(StateData {
            token: token.clone(),
            account_id,
            conversation_id,
            tools: Mutex::new(tools),
            by_bridge: Mutex::new(by_bridge),
            pending: Mutex::new(HashMap::new()),
            consumed: Mutex::new(HashSet::new()),
            calls_tx: Mutex::new(Some(calls_tx)),
            tool_choice_none: Mutex::new(tool_choice_none),
            tool_timeout,
            abandoned: AtomicBool::new(false),
            on_abandon: Mutex::new(None),
        });
        let app = Router::new()
            .route("/mcp/{token}", post(handle_post).delete(handle_delete))
            .layer(DefaultBodyLimit::max(MAX_MCP_BODY_BYTES))
            .with_state(Arc::clone(&state));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok((
            Self {
                state,
                url: format!("http://{address}/mcp/{token}"),
                task: Arc::new(task),
            },
            calls_rx,
        ))
    }

    /// Rebinds the outgoing function-call receiver for a resumed or subsequent turn.
    pub fn rebind_call_stream(&self) -> mpsc::UnboundedReceiver<FunctionCall> {
        let (tx, rx) = mpsc::unbounded_channel();
        *self
            .state
            .calls_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(tx);
        rx
    }

    pub fn update_tools(&self, tools: Vec<ClientTool>, tool_choice_none: bool) {
        let mut by_bridge = HashMap::new();
        for tool in &tools {
            let (_, tool_summary_alias) = prepare_mcp_tool_schema(&tool.schema);
            by_bridge.insert(
                bridge_tool_name(&tool.original_name),
                BridgedToolMeta {
                    original_name: tool.original_name.clone(),
                    tool_summary_alias,
                },
            );
        }
        *self
            .state
            .tools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = tools;
        *self
            .state
            .by_bridge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = by_bridge;
        *self
            .state
            .tool_choice_none
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = tool_choice_none;
    }

    /// True when `tools` would produce the same `tools/list` answer agy already loaded.
    pub fn offers_same_tools(&self, tools: &[ClientTool]) -> bool {
        self.state
            .tools
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_slice()
            == tools
    }

    /// True when a tool result (by id, or by name when it carries no id) is still awaited
    /// by a live MCP `tools/call` HTTP request.
    pub fn awaits_result(&self, call_id: Option<&str>, tool_name: &str) -> bool {
        let pending = self
            .state
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match call_id {
            Some(id) => pending.get(id).is_some_and(|entry| !entry.reply.is_closed()),
            None => pending
                .values()
                .any(|entry| entry.original_tool_name == tool_name && !entry.reply.is_closed()),
        }
    }

    pub fn is_abandoned(&self) -> bool {
        self.state.abandoned.load(Ordering::Acquire)
    }

    pub fn set_abandon_notifier(&self, tx: Option<oneshot::Sender<()>>) {
        let mut slot = self
            .state
            .on_abandon
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(sender) = tx {
            if self.state.abandoned.load(Ordering::Acquire) {
                let _ = sender.send(());
                *slot = None;
            } else {
                *slot = Some(sender);
            }
        } else {
            *slot = None;
        }
    }

    pub fn is_bridged_tool(&self, candidate: &str) -> bool {
        let normalized = strip_mcp_prefix(candidate);
        self.state
            .by_bridge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(normalized)
    }

    pub fn resolve(
        &self,
        call_id: Option<&str>,
        tool_name: &str,
        account_id: &str,
        conversation_id: &str,
        value: Value,
        media: Vec<MediaItem>,
    ) -> (ResolveOutcome, Option<String>) {
        if self.state.account_id != account_id || self.state.conversation_id != conversation_id {
            return (ResolveOutcome::ScopeMismatch, None);
        }
        let mut consumed = self
            .state
            .consumed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cid) = call_id {
            if consumed.contains(cid) {
                return (ResolveOutcome::Replayed, Some(cid.to_owned()));
            }
        }
        let mut pending = self
            .state
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let resolved_key = if let Some(cid) = call_id {
            if pending.contains_key(cid) {
                Some(cid.to_owned())
            } else {
                None
            }
        } else {
            pending
                .iter()
                .find(|(_, entry)| entry.original_tool_name == tool_name)
                .map(|(k, _)| k.clone())
        };
        let Some(key) = resolved_key else {
            return (ResolveOutcome::NotFound, None);
        };
        let Some(parked) = pending.remove(&key) else {
            return (ResolveOutcome::NotFound, None);
        };
        if parked.account_id != account_id || parked.conversation_id != conversation_id {
            return (ResolveOutcome::ScopeMismatch, Some(key));
        }
        consumed.insert(key.clone());
        if parked.reply.send(ToolReply { value, media }).is_ok() {
            (ResolveOutcome::Resolved, Some(key))
        } else {
            (ResolveOutcome::NotFound, Some(key))
        }
    }

    pub fn pending_call_ids(&self) -> Vec<String> {
        self.state
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    pub fn pending_len(&self) -> usize {
        self.state
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    pub fn cancel_all(&self) {
        self.state
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    pub fn abort(&self) {
        self.set_abandon_notifier(None);
        self.task.abort();
        self.cancel_all();
    }
}

impl Drop for McpBridge {
    fn drop(&mut self) {
        if Arc::strong_count(&self.task) == 1 {
            self.task.abort();
            self.cancel_all();
        }
    }
}

fn strip_mcp_prefix(name: &str) -> &str {
    name.strip_prefix("mcp__client-tools__")
        .or_else(|| name.strip_prefix("mcp__client_tools__"))
        .or_else(|| name.strip_prefix("mcp_client-tools_"))
        .or_else(|| name.strip_prefix("mcp_client_tools_"))
        .or_else(|| name.strip_prefix("client-tools/"))
        .or_else(|| name.strip_prefix("client-tools:"))
        .unwrap_or(name)
}

async fn handle_delete(
    Path(token): Path<String>,
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !authorized(&state, &token, &headers) {
        return StatusCode::UNAUTHORIZED;
    }
    StatusCode::NO_CONTENT
}

async fn handle_post(
    Path(token): Path<String>,
    State(state): State<Arc<StateData>>,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Response {
    if !authorized(&state, &token, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"unauthorized"})),
        )
            .into_response();
    }
    // Streamable HTTP: notifications and responses carry no request id (or no method) and must
    // be acknowledged with an empty 202. Answering `notifications/cancelled` with a JSON-RPC
    // error whose id is null can make the MCP client drop the whole connection.
    if request.get("id").is_none_or(Value::is_null) || request.get("method").is_none() {
        return StatusCode::ACCEPTED.into_response();
    }
    handle_request(state, &request).await.into_response()
}

struct PendingCallGuard {
    state: Arc<StateData>,
    call_id: String,
    armed: bool,
}

impl PendingCallGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingCallGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.state
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.call_id);
        self.state.abandoned.store(true, Ordering::Release);
        if let Some(tx) = self
            .state
            .on_abandon
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = tx.send(());
        }
    }
}

async fn handle_request(state: Arc<StateData>, request: &Value) -> (StatusCode, Json<Value>) {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    match method {
        "initialize" => (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "serverInfo": {"name": MCP_SERVER_NAME, "version": env!("CARGO_PKG_VERSION")},
                    "capabilities": {"tools": {}}
                }
            })),
        ),
        "ping" => (
            StatusCode::OK,
            Json(json!({"jsonrpc": "2.0", "id": id, "result": {}})),
        ),
        "tools/list" => {
            let tools: Vec<Value> = state
                .tools
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .map(|tool| {
                    let (input_schema, _) = prepare_mcp_tool_schema(&tool.schema);
                    let mut entry = json!({
                        "name": bridge_tool_name(&tool.original_name),
                        "inputSchema": input_schema,
                        "_meta": {
                            "antigravity/alwaysLoad": true
                        }
                    });
                    if let Some(desc) = &tool.description {
                        entry["description"] = Value::String(desc.clone());
                    }
                    entry
                })
                .collect();
            (
                StatusCode::OK,
                Json(json!({"jsonrpc":"2.0","id":id,"result":{"tools":tools}})),
            )
        }
        "tools/call" => {
            let tool_choice_none = *state
                .tool_choice_none
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if tool_choice_none {
                return (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{"type":"text","text":"tool calls are disabled for this turn"}]
                        }
                    })),
                );
            }
            let params = request.get("params").cloned().unwrap_or(Value::Null);
            let raw_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let bridge_name = strip_mcp_prefix(raw_name);
            let meta = state
                .by_bridge
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(bridge_name)
                .cloned();
            let Some(meta) = meta else {
                return (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{"type":"text","text":"unknown client tool"}]
                        }
                    })),
                );
            };
            let original_name = meta.original_name;

            let call_id = format!("call_{}", uuid::Uuid::new_v4().simple());
            let (reply, receive) = oneshot::channel();
            state
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(
                    call_id.clone(),
                    ParkedCall {
                        account_id: state.account_id.clone(),
                        conversation_id: state.conversation_id.clone(),
                        original_tool_name: original_name.clone(),
                        reply,
                    },
                );
            let mut arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if let Some(obj) = arguments.as_object_mut() {
                if let Some(alias) = meta.tool_summary_alias.as_deref() {
                    // Restore aliased `toolSummary` after agy strips its reserved `toolSummary`.
                    if let Some(aliased_val) = obj.remove(alias) {
                        obj.insert("toolSummary".to_owned(), aliased_val);
                    }
                } else {
                    // Strip agy's auto-injected `toolSummary` for tools that did not declare it.
                    obj.remove("toolSummary");
                }
            }
            let call = FunctionCall {
                call_id: call_id.clone(),
                account_id: state.account_id.clone(),
                conversation_id: state.conversation_id.clone(),
                original_tool_name: original_name,
                arguments,
            };
            let sent = state
                .calls_tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .is_some_and(|tx| tx.send(call).is_ok());
            if !sent {
                state
                    .pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&call_id);
                return (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{"type":"text","text":"no request is waiting for client tools"}]
                        }
                    })),
                );
            }
            let mut guard = PendingCallGuard {
                state: Arc::clone(&state),
                call_id: call_id.clone(),
                armed: true,
            };
            match tokio::time::timeout(state.tool_timeout, receive).await {
                Ok(Ok(reply)) => {
                    guard.disarm();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": tool_result(reply)
                        })),
                    )
                }
                _ => {
                    guard.disarm();
                    state
                        .pending
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .remove(&call_id);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "isError": true,
                                "content": [{"type":"text","text":"tool call was cancelled or timed out"}]
                            }
                        })),
                    )
                }
            }
        }
        _ => (
            StatusCode::OK,
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32601, "message": "method not found"}
            })),
        ),
    }
}

fn tool_result(reply: ToolReply) -> Value {
    let text = match &reply.value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    let mut content = vec![json!({"type": "text", "text": text})];
    for item in reply.media {
        if item.mime_type.starts_with("image/") {
            content.push(json!({"type": "image", "mimeType": item.mime_type, "data": item.data}));
        } else if item.mime_type.starts_with("audio/") {
            content.push(json!({"type": "audio", "mimeType": item.mime_type, "data": item.data}));
        } else {
            content.push(json!({
                "type": "resource",
                "resource": {
                    "uri": "inline://media",
                    "mimeType": item.mime_type,
                    "blob": item.data
                }
            }));
        }
    }
    let mut result = json!({"content": content});
    // MCP requires `structuredContent` to be a JSON object.
    if reply.value.is_object() {
        result["structuredContent"] = reply.value;
    }
    result
}

fn authorized(state: &StateData, path_token: &str, headers: &HeaderMap) -> bool {
    let path_ok = state
        .token
        .as_bytes()
        .ct_eq(path_token.as_bytes())
        .unwrap_u8()
        == 1;
    let bearer_ok = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|value| state.token.as_bytes().ct_eq(value.as_bytes()).unwrap_u8() == 1);
    path_ok || bearer_ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn post_mcp_raw(url: &str, body: Value) -> (tokio::net::TcpStream, Vec<u8>) {
        let rest = url.strip_prefix("http://").unwrap();
        let (addr, path) = rest.split_once('/').unwrap();
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let payload = body.to_string();
        let req = format!(
            "POST /{path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        (stream, Vec::new())
    }

    #[tokio::test]
    async fn strips_injected_tool_summary_unless_schema_declares_it() {
        let tools = vec![
            ClientTool {
                original_name: "mcp__ext__run_command".into(),
                schema: json!({
                    "type": "object",
                    "properties": {
                        "CommandLine": {"type": "string"},
                        "toolSummary": {"type": "string"}
                    },
                    "required": ["CommandLine", "toolSummary"]
                }),
                description: None,
            },
            ClientTool {
                original_name: "mcp__ext__read_file".into(),
                schema: json!({
                    "type": "object",
                    "properties": {
                        "Path": {"type": "string"}
                    },
                    "required": ["Path"]
                }),
                description: None,
            },
        ];
        let (bridge, mut rx) = McpBridge::start(
            "acct1".into(),
            "conv1".into(),
            tools,
            false,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

        // 0. tools/list aliases declared toolSummary -> tool_summary and keeps it required,
        // while keeping root required free of "toolSummary" so agy's append never duplicates.
        let (mut s0, _) = post_mcp_raw(
            &bridge.url,
            json!({"jsonrpc": "2.0", "id": 0, "method": "tools/list", "params": {}}),
        )
        .await;
        let mut raw0 = Vec::new();
        s0.read_to_end(&mut raw0).await.unwrap();
        let body0 = std::str::from_utf8(&raw0)
            .unwrap()
            .split_once("\r\n\r\n")
            .unwrap()
            .1;
        let listed: Value = serde_json::from_str(body0).unwrap();
        let run_cmd = listed["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == "mcp__ext__run_command")
            .unwrap();
        assert!(run_cmd["inputSchema"]["properties"].get("toolSummary").is_none());
        assert!(run_cmd["inputSchema"]["properties"].get("tool_summary").is_some());
        assert_eq!(
            run_cmd["inputSchema"]["required"],
            json!(["CommandLine", "tool_summary"])
        );

        // 1. Tool declaring toolSummary restores aliased tool_summary -> toolSummary even after
        // agy strips its own reserved toolSummary parameter before calling tools/call.
        let (mut s1, _) = post_mcp_raw(
            &bridge.url,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "mcp__ext__run_command",
                    "arguments": {"CommandLine": "ls", "tool_summary": "List files"}
                }
            }),
        )
        .await;
        let call1 = rx.recv().await.unwrap();
        assert_eq!(call1.arguments["CommandLine"], "ls");
        assert_eq!(call1.arguments["toolSummary"], "List files");
        assert!(call1.arguments.get("tool_summary").is_none());
        bridge.resolve(
            Some(&call1.call_id),
            &call1.original_tool_name,
            "acct1",
            "conv1",
            json!({"ok": true}),
            vec![],
        );
        let mut resp1 = Vec::new();
        let _ = s1.read_to_end(&mut resp1).await;

        // 2. Tool NOT declaring toolSummary has agy's injected toolSummary stripped.
        let (mut s2, _) = post_mcp_raw(
            &bridge.url,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "mcp__ext__read_file",
                    "arguments": {"Path": "/tmp/a.txt", "toolSummary": "Read a.txt"}
                }
            }),
        )
        .await;
        let call2 = rx.recv().await.unwrap();
        assert_eq!(call2.arguments, json!({"Path": "/tmp/a.txt"}));
        bridge.resolve(
            Some(&call2.call_id),
            &call2.original_tool_name,
            "acct1",
            "conv1",
            json!({"ok": true}),
            vec![],
        );
        let mut resp2 = Vec::new();
        let _ = s2.read_to_end(&mut resp2).await;

        bridge.abort();
    }

    #[tokio::test]
    async fn client_disconnect_during_tool_call_marks_abandoned_and_notifies() {
        let tools = vec![ClientTool {
            original_name: "lookup".into(),
            schema: json!({"type": "object", "properties": {"q": {"type": "string"}}}),
            description: None,
        }];
        let (bridge, mut rx) = McpBridge::start(
            "acct1".into(),
            "conv1".into(),
            tools,
            false,
            Duration::from_secs(30),
        )
        .await
        .unwrap();
        let (abandon_tx, abandon_rx) = oneshot::channel();
        bridge.set_abandon_notifier(Some(abandon_tx));

        let (stream, _) = post_mcp_raw(
            &bridge.url,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "lookup", "arguments": {"q": "hi"}}
            }),
        )
        .await;
        let call = rx.recv().await.unwrap();
        assert!(bridge.awaits_result(Some(&call.call_id), "lookup"));
        assert!(!bridge.is_abandoned());

        // Simulate agy closing the HTTP POST when its internal 3m MCP deadline expires.
        drop(stream);
        tokio::time::timeout(Duration::from_secs(2), abandon_rx)
            .await
            .expect("disconnect must notify abandon hook")
            .expect("abandon sender should fire");
        assert!(bridge.is_abandoned());
        assert_eq!(bridge.pending_len(), 0);
        assert!(!bridge.awaits_result(Some(&call.call_id), "lookup"));
        bridge.abort();
    }
}
