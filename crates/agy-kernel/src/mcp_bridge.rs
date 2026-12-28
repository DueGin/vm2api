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
    sync::{Arc, Mutex},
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

struct StateData {
    token: String,
    account_id: String,
    conversation_id: String,
    tools: Mutex<Vec<ClientTool>>,
    by_bridge: Mutex<HashMap<String, String>>,
    pending: Mutex<HashMap<String, ParkedCall>>,
    consumed: Mutex<HashSet<String>>,
    calls_tx: Mutex<Option<mpsc::UnboundedSender<FunctionCall>>>,
    tool_choice_none: Mutex<bool>,
    tool_timeout: Duration,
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
            by_bridge.insert(
                bridge_tool_name(&tool.original_name),
                tool.original_name.clone(),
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
            by_bridge.insert(
                bridge_tool_name(&tool.original_name),
                tool.original_name.clone(),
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

    /// True when a tool result (by id, or by name when it carries no id) is still awaited.
    pub fn awaits_result(&self, call_id: Option<&str>, tool_name: &str) -> bool {
        let pending = self
            .state
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match call_id {
            Some(id) => pending.contains_key(id),
            None => pending
                .values()
                .any(|entry| entry.original_tool_name == tool_name),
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
    handle_request(&state, &request).await.into_response()
}

async fn handle_request(state: &StateData, request: &Value) -> (StatusCode, Json<Value>) {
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
                    let mut entry = json!({
                        "name": bridge_tool_name(&tool.original_name),
                        "inputSchema": fold_object_root_schema(&tool.schema),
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
            let original_name = state
                .by_bridge
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(bridge_name)
                .cloned();
            let Some(original_name) = original_name else {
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
            let call = FunctionCall {
                call_id: call_id.clone(),
                account_id: state.account_id.clone(),
                conversation_id: state.conversation_id.clone(),
                original_tool_name: original_name,
                arguments: params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({})),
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
            match tokio::time::timeout(state.tool_timeout, receive).await {
                Ok(Ok(reply)) => (
                    StatusCode::OK,
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": tool_result(reply)
                    })),
                ),
                _ => {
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
