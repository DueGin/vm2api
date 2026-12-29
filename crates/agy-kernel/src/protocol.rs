use crate::error::KernelError;
use crate::history::{HistoryDigest, HistoryHash, NormalizedAssistant};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::Digest;

pub const MIN_AGY_VERSION: &str = "1.6.0";
pub const MAX_PROMPT_TEXT_BYTES: usize = 190_000;
pub const MAX_SYSTEM_PROMPT_BYTES: usize = 4 * 1024 * 1024;
const MAX_ITEM_BYTES: usize = 20 * 1024 * 1024;
const MAX_AUDIO_BYTES: usize = 12 * 1024 * 1024;
const MAX_MEDIA_BYTES: usize = 30 * 1024 * 1024;

/// 100% synced with `config/agy-acp-spec.json` (`top_level_fields.allowed_body_keys`, 89 keys).
const ALLOWED_BODY_KEYS: &[&str] = &[
    "model",
    "stream",
    "contents",
    "messages",
    "input",
    "system",
    "systemInstruction",
    "system_instruction",
    "instructions",
    "system_prompt_mode",
    "crag_prompt",
    "tools",
    "toolConfig",
    "tool_config",
    "tool_choice",
    "generationConfig",
    "generation_config",
    "safetySettings",
    "safety_settings",
    "cachedContent",
    "cached_content",
    "web_search_options",
    "thinking",
    "thinking_budget",
    "thinkingBudget",
    "cache_control",
    "output_config",
    "output_format",
    "extra_body",
    "include",
    "text",
    "stream_options",
    "max_tokens",
    "max_completion_tokens",
    "max_output_tokens",
    "temperature",
    "top_p",
    "top_k",
    "stop",
    "stop_sequences",
    "conversation_id",
    "conversationId",
    "previous_response_id",
    "session_id",
    "thread_id",
    "thread",
    "conversation",
    "metadata",
    "client_metadata",
    "labels",
    "parallel_tool_calls",
    "reasoning",
    "reasoning_effort",
    "response_format",
    "subagents",
    "modalities",
    "store",
    "truncation",
    "user",
    "service_tier",
    "top_logprobs",
    "logprobs",
    "frequency_penalty",
    "presence_penalty",
    "seed",
    "n",
    "functions",
    "function_call",
    "context_management",
    "betas",
    "anthropic_version",
    "speed",
    "effort",
    "mcp_servers",
    "container",
    "tool_addition",
    "tool_removal",
    "prompt_cache_key",
    "prompt_cache_retention",
    "prediction",
    "audio",
    "logit_bias",
    "background",
    "verbosity",
    "safety_identifier",
    "max_tool_calls",
    "prompt",
    "_meta",
    "max_tokens_to_sample",
];

const ALLOWED_ENVELOPE_KEYS: &[&str] = &[
    "request_id",
    "stream",
    "conversation_id",
    "gateway_policy",
    "system_prompt_mode",
    "custom_agent_profile",
    "restart_resume",
    "body",
];

#[derive(Debug, Clone, Deserialize)]
pub struct Envelope {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub stream: bool,
    #[serde(default)]
    pub conversation_id: String,
    #[serde(default)]
    pub gateway_policy: Value,
    #[serde(default)]
    pub system_prompt_mode: String,
    #[serde(default)]
    pub custom_agent_profile: Option<Value>,
    #[serde(default)]
    pub restart_resume: bool,
    #[serde(default)]
    pub body: Value,
}

#[derive(Debug, Clone)]
pub struct FunctionResponseItem {
    pub call_id: Option<String>,
    pub name: String,
    pub response: Value,
}

#[derive(Debug, Clone)]
pub struct ParsedTurn {
    pub prompt_text: String,
    pub latest_user_text: String,
    pub system_prompt: String,
    pub tools: Vec<Value>,
    pub tools_declared: bool,
    pub tool_choice_none: bool,
    pub generation: Value,
    pub thinking_level: Option<String>,
    pub response_modalities: Vec<String>,
    pub function_responses: Vec<FunctionResponseItem>,
    /// Every trailing tool result answers a tool call that is itself present in the supplied
    /// history, so the turn can be rebuilt on a fresh ACP session without parked state.
    pub tool_results_self_contained: bool,
    pub media: Vec<MediaItem>,
    pub latest_user_media: Vec<MediaItem>,
    pub model: String,
    /// `H_0 ..= H_m` over the canonical same-role segments; see [`crate::history`].
    pub segment_hashes: Vec<HistoryHash>,
    /// `m`: number of same-role segments, the last one being the current turn.
    pub segment_count: usize,
    /// `H_{m-1}` when the current turn directly follows an assistant segment.
    pub prefix_hash_before_latest: Option<HistoryHash>,
    pub last_assistant_segment: Option<NormalizedAssistant>,
}

impl ParsedTurn {
    /// The current turn carries something that can be sent to a session already holding the
    /// history. Without it `acp_prompt_blocks` would fall back to the whole transcript.
    pub fn has_delta(&self) -> bool {
        !self.latest_user_text.is_empty() || !self.latest_user_media.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct Turn {
    pub envelope: Envelope,
    pub contents: Vec<Value>,
    pub parsed: ParsedTurn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaItem {
    pub mime_type: String,
    pub data: String,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq, Eq)]
pub struct Usage {
    /// Uncached input.
    pub input_tokens: u64,
    /// Total output, thinking included (agy `outputTokens`, `kin_provider_result`).
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
    pub thinking_tokens: u64,
}

impl Usage {
    pub fn is_zero(&self) -> bool {
        self.input_tokens == 0
            && self.output_tokens == 0
            && self.cache_read_input_tokens == 0
            && self.thinking_tokens == 0
    }

    /// Incremental usage since `prior` within a cumulative ACP `session/prompt` turn.
    pub fn delta_since(&self, prior: &Self) -> Self {
        Self {
            input_tokens: self.input_tokens.saturating_sub(prior.input_tokens),
            output_tokens: self.output_tokens.saturating_sub(prior.output_tokens),
            cache_read_input_tokens: self
                .cache_read_input_tokens
                .saturating_sub(prior.cache_read_input_tokens),
            thinking_tokens: self.thinking_tokens.saturating_sub(prior.thinking_tokens),
        }
    }

    /// Monotonically advances a cumulative watermark from a newer snapshot.
    pub fn advance_from(&mut self, cumulative: &Self) {
        self.input_tokens = self.input_tokens.max(cumulative.input_tokens);
        self.output_tokens = self.output_tokens.max(cumulative.output_tokens);
        self.cache_read_input_tokens = self
            .cache_read_input_tokens
            .max(cumulative.cache_read_input_tokens);
        self.thinking_tokens = self.thinking_tokens.max(cumulative.thinking_tokens);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderResult {
    pub conversation_id: String,
    pub response_id: String,
    pub reported_model: String,
    pub awaiting_tool_results: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_tool_drain: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
    pub usage_complete: bool,
}

pub fn parse_envelope(bytes: &[u8], max_bytes: usize) -> Result<Envelope, KernelError> {
    if bytes.len() > max_bytes {
        return Err(KernelError::new(
            http::StatusCode::PAYLOAD_TOO_LARGE,
            "gemini_invalid_request",
            "request body exceeds configured limit",
        ));
    }
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|e| KernelError::bad_request(format!("invalid request JSON: {e}")))?;
    let object = value
        .as_object()
        .ok_or_else(|| KernelError::bad_request("request envelope must be a JSON object"))?;
    if let Some(unknown) = object
        .keys()
        .find(|key| !ALLOWED_ENVELOPE_KEYS.contains(&key.as_str()))
    {
        return Err(KernelError::bad_request(format!(
            "unknown request envelope field: {unknown}"
        )));
    }
    let envelope: Envelope = serde_json::from_value(value)
        .map_err(|e| KernelError::bad_request(format!("invalid request envelope: {e}")))?;
    if envelope.custom_agent_profile.is_some() {
        return Err(KernelError::unsupported(
            "custom_agent_profile requires acp_custom_agent_v1 capability",
        ));
    }
    Ok(envelope)
}

pub fn parse_turn(body: &Value, model_default: &str) -> Result<ParsedTurn, KernelError> {
    let object = body
        .as_object()
        .ok_or_else(|| KernelError::bad_request("body must be a JSON object"))?;
    if let Some(unknown) = object
        .keys()
        .find(|key| !ALLOWED_BODY_KEYS.contains(&key.as_str()))
    {
        return Err(KernelError::bad_request(format!(
            "request contains an unsupported top-level field: {unknown}"
        )));
    }
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(model_default)
        .to_owned();
    let system_prompt = body
        .get("systemInstruction")
        .or_else(|| body.get("system_instruction"))
        .or_else(|| body.get("system"))
        .or_else(|| body.get("instructions"))
        .map(extract_text)
        .unwrap_or_default();
    if system_prompt.len() > MAX_SYSTEM_PROMPT_BYTES {
        return Err(KernelError::bad_request("system prompt exceeds 4 MiB"));
    }

    let mut prompt_text = String::new();
    let mut media = Vec::new();
    let mut function_responses = Vec::new();
    let mut latest_user_text = String::new();
    let mut latest_user_media = Vec::new();
    let mut tool_results_self_contained = false;
    let mut history = HistoryDigest::empty();

    if let Some(contents) = body
        .get("contents")
        .or_else(|| body.get("messages"))
        .or_else(|| body.get("input"))
    {
        if let Some(arr) = contents.as_array() {
            // Every contiguous trailing user/tool/function entry belongs to the current turn:
            // parallel tool results and consecutive user messages may arrive as separate items.
            // Everything before that is history.
            let trailing_start = arr
                .iter()
                .rposition(|item| {
                    !matches!(
                        item.get("role").and_then(Value::as_str),
                        Some("user" | "tool" | "function") | None
                    )
                })
                .map_or(0, |idx| idx + 1);
            // A single ACP prompt has no per-message roles, so label speakers once the
            // transcript contains assistant turns. Plain user-only prompts stay verbatim.
            let label_speakers = arr[..trailing_start].iter().any(is_assistant_item);
            let mut history_text = String::new();
            let mut latest_text = String::new();
            for (idx, item) in arr.iter().enumerate() {
                let mut text = String::new();
                let mut item_media = Vec::new();
                let mut responses = Vec::new();
                collect_content(item, &mut text, &mut item_media, &mut responses)?;
                let is_latest = idx >= trailing_start;
                let rendered = if is_latest {
                    latest_user_text.push_str(&text);
                    latest_user_media.extend(item_media.iter().cloned());
                    &mut latest_text
                } else {
                    &mut history_text
                };
                media.append(&mut item_media);
                if label_speakers && !text.is_empty() {
                    rendered.push_str(if is_assistant_item(item) {
                        "[Assistant]\n"
                    } else {
                        "[User]\n"
                    });
                }
                rendered.push_str(&text);
                for response in &responses {
                    let name = if response.name.is_empty() {
                        "tool"
                    } else {
                        &response.name
                    };
                    rendered.push_str(&format!("[Tool Result {name}]: {}\n", response.response));
                }
                if is_latest {
                    function_responses.append(&mut responses);
                }
            }
            tool_results_self_contained =
                tool_results_match_history(&arr[..trailing_start], &function_responses);
            prompt_text = join_prompt_within_budget(&history_text, &latest_text);
            history = HistoryDigest::from_items(arr);
        } else {
            history = HistoryDigest::from_prompt(contents);
            collect_content(
                contents,
                &mut prompt_text,
                &mut media,
                &mut function_responses,
            )?;
        }
    } else if let Some(raw_prompt) = body.get("prompt").and_then(Value::as_str) {
        prompt_text.push_str(raw_prompt);
        latest_user_text.push_str(raw_prompt);
        history = HistoryDigest::from_prompt(&Value::String(raw_prompt.to_owned()));
    }

    if prompt_text.len() > MAX_PROMPT_TEXT_BYTES {
        prompt_text = truncate_utf8(&prompt_text, MAX_PROMPT_TEXT_BYTES);
    }
    if latest_user_text.len() > MAX_PROMPT_TEXT_BYTES {
        latest_user_text = truncate_utf8(&latest_user_text, MAX_PROMPT_TEXT_BYTES);
    }
    validate_media(&media)?;

    let tools_declared = body.get("tools").is_some();
    let tools = body
        .get("tools")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let choice = body
        .get("tool_choice")
        .or_else(|| body.get("toolConfig"))
        .or_else(|| body.get("tool_config"));
    let tool_choice_none = choice.is_some_and(|v| {
        v == "none"
            || v.get("type").and_then(Value::as_str) == Some("none")
            || v.get("functionCallingConfig")
                .and_then(|v| v.get("mode"))
                .and_then(Value::as_str)
                == Some("NONE")
    });
    let generation = body
        .get("generationConfig")
        .or_else(|| body.get("generation_config"))
        .cloned()
        .unwrap_or(Value::Null);
    let thinking_level = generation
        .get("thinkingConfig")
        .or_else(|| generation.get("thinking_config"))
        .and_then(|v| v.get("thinkingLevel").or_else(|| v.get("thinking_level")))
        .and_then(Value::as_str)
        .or_else(|| body.get("reasoning_effort").and_then(Value::as_str))
        .or_else(|| {
            body.get("reasoning")
                .and_then(|v| v.get("effort"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            body.get("output_config")
                .and_then(|v| v.get("effort"))
                .and_then(Value::as_str)
        })
        .or_else(|| body.get("effort").and_then(Value::as_str))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let response_modalities = generation
        .get("responseModalities")
        .or_else(|| body.get("modalities"))
        .and_then(Value::as_array)
        .map(|v| {
            v.iter()
                .filter_map(Value::as_str)
                .map(|s| s.to_ascii_uppercase())
                .collect()
        })
        .unwrap_or_default();

    Ok(ParsedTurn {
        prompt_text: prompt_text.trim_end().to_owned(),
        latest_user_text: latest_user_text.trim_end().to_owned(),
        system_prompt,
        tools,
        tools_declared,
        tool_choice_none,
        generation,
        thinking_level,
        response_modalities,
        function_responses,
        tool_results_self_contained,
        media,
        latest_user_media,
        model,
        segment_count: history.segment_count(),
        prefix_hash_before_latest: history.prefix_before_latest(),
        segment_hashes: history.hashes,
        last_assistant_segment: history.last_assistant,
    })
}

fn is_assistant_item(item: &Value) -> bool {
    matches!(
        item.get("role").and_then(Value::as_str),
        Some("model" | "assistant")
    )
}

fn tool_results_match_history(history: &[Value], responses: &[FunctionResponseItem]) -> bool {
    let calls: Vec<(Option<&str>, &str)> = history
        .iter()
        .filter(|item| is_assistant_item(item))
        .filter_map(|item| item.get("parts").and_then(Value::as_array))
        .flatten()
        .filter_map(|part| part.get("functionCall"))
        .map(|call| {
            (
                call.get("id").and_then(Value::as_str),
                call.get("name").and_then(Value::as_str).unwrap_or(""),
            )
        })
        .collect();
    !responses.is_empty()
        && responses.iter().all(|response| {
            calls.iter().any(|(id, name)| match (response.call_id.as_deref(), id) {
                (Some(wanted), Some(id)) => wanted == *id,
                _ => !name.is_empty() && response.name == *name,
            })
        })
}

/// Fits `history + latest` into the ACP prompt limit by dropping the *oldest* text first, so an
/// overlong transcript never loses the message the user is actually waiting on.
fn join_prompt_within_budget(history: &str, latest: &str) -> String {
    const MARKER: &str = "[Earlier conversation truncated]\n";
    if history.len() + latest.len() <= MAX_PROMPT_TEXT_BYTES {
        return format!("{history}{latest}");
    }
    let budget = MAX_PROMPT_TEXT_BYTES.saturating_sub(latest.len() + MARKER.len());
    if budget == 0 {
        return latest.to_owned();
    }
    let mut start = history.len().saturating_sub(budget);
    while !history.is_char_boundary(start) {
        start += 1;
    }
    format!("{MARKER}{}{latest}", &history[start..])
}

pub fn parse_enveloped_turn(envelope: Envelope, model_default: &str) -> Result<Turn, KernelError> {
    let parsed = parse_turn(&envelope.body, model_default)?;
    let contents = envelope
        .body
        .get("contents")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    Ok(Turn {
        envelope,
        contents,
        parsed,
    })
}

fn collect_content(
    value: &Value,
    text: &mut String,
    media: &mut Vec<MediaItem>,
    responses: &mut Vec<FunctionResponseItem>,
) -> Result<(), KernelError> {
    match value {
        Value::Array(items) => {
            for item in items {
                collect_content(item, text, media, responses)?;
            }
        }
        Value::Object(object) => {
            if let Some(parts) = object.get("parts").and_then(Value::as_array) {
                for part in parts {
                    collect_part(part, text, media, responses);
                }
            } else if let Some(content) = object.get("content") {
                if object.get("type").and_then(Value::as_str) == Some("tool_result") {
                    let call_id = object
                        .get("tool_use_id")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let name = object
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    responses.push(FunctionResponseItem {
                        call_id,
                        name,
                        response: content.clone(),
                    });
                } else {
                    collect_content(content, text, media, responses)?;
                }
            } else if let Some(fr) = object.get("functionResponse") {
                push_function_response(fr, responses);
            } else if let Some(string) = object.get("text").and_then(Value::as_str) {
                text.push_str(string);
                text.push('\n');
            }
        }
        Value::String(string) => {
            text.push_str(string);
            text.push('\n');
        }
        _ => {}
    }
    Ok(())
}

fn push_function_response(fr: &Value, responses: &mut Vec<FunctionResponseItem>) {
    let call_id = fr
        .get("id")
        .or_else(|| fr.get("call_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let name = fr
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let response = fr.get("response").cloned().unwrap_or_else(|| json!({}));
    responses.push(FunctionResponseItem {
        call_id,
        name,
        response,
    });
}

fn collect_part(
    part: &Value,
    text: &mut String,
    media: &mut Vec<MediaItem>,
    responses: &mut Vec<FunctionResponseItem>,
) {
    if part.get("thought").and_then(Value::as_bool) == Some(true) {
        return;
    }
    if let Some(value) = part.get("text").and_then(Value::as_str) {
        text.push_str(value);
        text.push('\n');
    }
    if let Some(call) = part.get("functionCall") {
        let name = call.get("name").and_then(Value::as_str).unwrap_or("tool");
        let args = call.get("args").cloned().unwrap_or_else(|| json!({}));
        text.push_str(&format!("[Tool Call {name}]: {args}\n"));
    }
    if let Some(data) = part.get("inlineData").or_else(|| part.get("inline_data")) {
        let mime = data
            .get("mimeType")
            .or_else(|| data.get("mime_type"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let payload = data.get("data").and_then(Value::as_str).unwrap_or("");
        media.push(MediaItem {
            mime_type: normalize_mime(mime),
            data: payload.to_owned(),
        });
    }
    if let Some(response) = part.get("functionResponse") {
        push_function_response(response, responses);
    }
}

fn validate_media(media: &[MediaItem]) -> Result<(), KernelError> {
    let mut total = 0usize;
    for item in media {
        let image = ["image/png", "image/jpeg", "image/webp", "image/gif"]
            .contains(&item.mime_type.as_str());
        let audio = [
            "audio/wav",
            "audio/mp3",
            "audio/mpeg",
            "audio/m4a",
            "audio/mp4",
            "audio/aac",
            "audio/ogg",
            "audio/opus",
            "audio/flac",
            "audio/aiff",
            "audio/webm",
            "audio/amr",
            "audio/l16",
        ]
        .contains(&item.mime_type.as_str());
        let video = [
            "video/mp4",
            "video/webm",
            "video/quicktime",
            "video/mov",
            "video/x-msvideo",
            "video/avi",
            "video/x-ms-wmv",
            "video/wmv",
            "video/x-flv",
            "video/3gpp",
            "video/mpeg",
            "video/mpg",
        ]
        .contains(&item.mime_type.as_str());
        if !image && !audio && !video {
            return Err(KernelError::bad_request(
                "inline media MIME type is not allowed",
            ));
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&item.data)
            .map_err(|_| KernelError::bad_request("inline media is not valid base64"))?;
        if decoded.len() > MAX_ITEM_BYTES || (audio && decoded.len() > MAX_AUDIO_BYTES) {
            return Err(KernelError::bad_request(
                "inline media item exceeds its size limit",
            ));
        }
        total = total
            .checked_add(decoded.len())
            .ok_or_else(|| KernelError::bad_request("inline media size overflow"))?;
        if total > MAX_MEDIA_BYTES {
            return Err(KernelError::bad_request(
                "inline media exceeds 30 MiB per turn",
            ));
        }
    }
    Ok(())
}

pub(crate) fn normalize_mime(mime: &str) -> String {
    match mime.trim().to_ascii_lowercase().as_str() {
        "audio/x-wav" | "audio/wave" | "audio/vnd.wave" => "audio/wav".to_owned(),
        "audio/x-m4a" => "audio/m4a".to_owned(),
        "audio/x-flac" => "audio/flac".to_owned(),
        "audio/x-aiff" => "audio/aiff".to_owned(),
        "audio/mpga" => "audio/mpeg".to_owned(),
        other => other.to_owned(),
    }
}

fn extract_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .map(extract_text)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Object(object) => object
            .get("parts")
            .or_else(|| object.get("text"))
            .map(extract_text)
            .unwrap_or_default(),
        _ => String::new(),
    }
}

fn truncate_utf8(value: &str, max: usize) -> String {
    let mut end = max.min(value.len());
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

/// Builds a genuine ACP `ContentBlock[]` array for `session/prompt`.
///
/// SECURITY INVARIANT: Never embeds loopback MCP URLs or tokens into prompt text!
pub fn acp_prompt_blocks(
    turn: &ParsedTurn,
    inline_system: bool,
    warm_delta_only: bool,
) -> Vec<Value> {
    let mut blocks = Vec::new();
    if inline_system && !turn.system_prompt.is_empty() && !warm_delta_only {
        blocks.push(json!({
            "type": "text",
            "text": format!("[System Instructions]\n{}\n", turn.system_prompt)
        }));
    }
    let text = if warm_delta_only && turn.has_delta() {
        &turn.latest_user_text
    } else {
        &turn.prompt_text
    };
    if !text.is_empty() {
        blocks.push(json!({"type": "text", "text": text}));
    }
    let media_slice = if warm_delta_only {
        &turn.latest_user_media
    } else {
        &turn.media
    };
    for item in media_slice {
        if item.mime_type.starts_with("image/") {
            blocks.push(json!({
                "type": "image",
                "mimeType": item.mime_type,
                "data": item.data
            }));
        } else if item.mime_type.starts_with("audio/") {
            blocks.push(json!({
                "type": "audio",
                "mimeType": item.mime_type,
                "data": item.data
            }));
        } else {
            blocks.push(json!({
                "type": "resource",
                "resource": {
                    "uri": "inline://media",
                    "mimeType": item.mime_type,
                    "blob": item.data
                }
            }));
        }
    }
    blocks
}

pub fn parse_usage_from_acp(result: &Value) -> Option<Usage> {
    let candidate = result
        .get("_meta")
        .and_then(|m| m.get("antigravity"))
        .and_then(|a| a.get("turnUsage").or_else(|| a.get("turn_usage")))
        .or_else(|| result.get("usage"))
        .or_else(|| result.get("usageMetadata"))?;
    let obj = candidate.as_object()?;
    let pick = |keys: &[&str]| -> Option<u64> {
        keys.iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_u64))
    };
    let input = pick(&[
        "input_tokens",
        "inputTokens",
        "promptTokenCount",
        "prompt_tokens",
    ]);
    let output = pick(&[
        "output_tokens",
        "outputTokens",
        "candidatesTokenCount",
        "completion_tokens",
    ]);
    let cache = pick(&[
        "cache_read_input_tokens",
        "cacheReadInputTokens",
        "cachedReadTokens",
        "cachedContentTokenCount",
    ])
    .unwrap_or(0);
    let thinking = pick(&[
        "thinking_tokens",
        "thinkingTokens",
        "thoughtTokens",
        "thoughtsTokenCount",
        "reasoning_tokens",
    ])
    .unwrap_or(0);
    if input.is_none() && output.is_none() && cache == 0 && thinking == 0 {
        return None;
    }
    Some(Usage {
        input_tokens: input.unwrap_or(0),
        output_tokens: output.unwrap_or(0),
        cache_read_input_tokens: cache,
        thinking_tokens: thinking,
    })
}

pub fn map_acp_stop_reason(raw: Option<&str>) -> &'static str {
    match raw.map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("max_tokens") | Some("length") => "MAX_TOKENS",
        Some("safety") | Some("refusal") => "SAFETY",
        _ => "STOP",
    }
}

pub fn semver_meets_min(actual: &str, min: &str) -> bool {
    let parse = |s: &str| -> Option<(u64, u64, u64)> {
        let core = s.trim().trim_start_matches('v').split('-').next()?;
        let mut parts = core.split('.');
        let major = parts.next()?.parse().ok()?;
        let minor = parts.next()?.parse().ok()?;
        let patch = parts.next().unwrap_or("0").parse().ok()?;
        Some((major, minor, patch))
    };
    match (parse(actual), parse(min)) {
        (Some(a), Some(m)) => a >= m,
        _ => false,
    }
}

pub fn gemini_text_event(text: &str, thought: bool) -> String {
    let p = if thought {
        json!({"text": text, "thought": true})
    } else {
        json!({"text": text})
    };
    format!(
        "data: {}\n\n",
        json!({"candidates":[{"index":0,"content":{"role":"model","parts":[p]}}]})
    )
}

pub fn gemini_image_event(mime: &str, data: &str) -> String {
    format!(
        "data: {}\n\n",
        json!({"candidates":[{"index":0,"content":{"role":"model","parts":[{"inlineData":{"mimeType":mime,"data":data}}]}}]})
    )
}

pub fn gemini_function_call_event(call_id: &str, name: &str, args: Value) -> String {
    format!(
        "data: {}\n\n",
        json!({"candidates":[{"index":0,"content":{"role":"model","parts":[{"functionCall":{"id":call_id,"name":name,"args":args}}]}}]})
    )
}

pub fn gemini_finish_event(reason: &str, usage: Option<&Usage>) -> String {
    let mut frame = json!({"candidates":[{"index":0,"finishReason":reason}]});
    if let Some(usage) = usage {
        frame["usageMetadata"] = json!({
            "promptTokenCount": usage.input_tokens + usage.cache_read_input_tokens,
            // Gemini counts thoughts outside candidates; sending the total would double-bill them.
            "candidatesTokenCount": usage.output_tokens.saturating_sub(usage.thinking_tokens),
            "cachedContentTokenCount": usage.cache_read_input_tokens,
            "thoughtsTokenCount": usage.thinking_tokens
        });
    }
    format!("data: {frame}\n\n")
}

pub fn provider_event(result: &ProviderResult) -> String {
    format!(
        "event: kin_provider_result\ndata: {}\n\n",
        serde_json::to_string(result).unwrap_or_else(|_| "{}".into())
    )
}

pub fn partial_error_event() -> String {
    format!(
        "event: error\ndata: {}\n\n",
        json!({
            "error": {
                "code": "partial_output_nonretryable",
                "message": "upstream stream terminated after visible output",
                "retryable": false
            },
            "partial_output_nonretryable": true
        })
    )
}

pub fn encode_text_sse(text: &str, thought: bool) -> String {
    gemini_text_event(text, thought)
}

pub fn encode_provider_result(result: &ProviderResult) -> String {
    provider_event(result)
}

pub fn encode_error_sse(error: &KernelError) -> String {
    format!(
        "event: error\ndata: {}\n\n",
        json!({"error":{"code":error.code,"message":error.message,"retryable":error.retryable}})
    )
}

pub fn encode_partial_error_sse() -> String {
    partial_error_event()
}

pub fn bridge_tool_name(original: &str) -> String {
    let valid = !original.is_empty()
        && original.len() <= 64
        && original
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        && !looks_like_hashed_suffix(original);
    if valid {
        return original.to_owned();
    }
    let suffix = format!(
        "_{}",
        &hex::encode(sha2::Sha256::digest(original.as_bytes()))[..12]
    );
    let keep = 64usize.saturating_sub(suffix.len());
    let mut prefix: String = original
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-')
        .take(keep)
        .collect();
    if prefix.is_empty() {
        prefix.push_str("tool");
    }
    format!("{prefix}{suffix}")
}

fn looks_like_hashed_suffix(name: &str) -> bool {
    name.len() > 13
        && name.as_bytes()[name.len() - 13] == b'_'
        && name[name.len() - 12..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Folds root-level `oneOf` / `anyOf` / `allOf` JSON Schemas into an object root and
/// recursively sanitizes the schema to satisfy `agy`'s JSON Schema Draft 2020-12 toolbox
/// validator (deduplicating `required` / `enum`, stripping root `toolSummary` from `required`
/// because `agy` unconditionally appends `"toolSummary"` to every MCP tool's `required` list,
/// lowercasing OpenAPI uppercase types, and repairing draft-04/07 incompatibilities).
pub fn fold_object_root_schema(schema: &Value) -> Value {
    let folded = fold_object_root_inner(schema);
    sanitize_mcp_json_schema(&folded, 0, true)
}

fn fold_object_root_inner(schema: &Value) -> Value {
    let is_obj_root = schema
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("object"));
    if is_obj_root
        && schema.get("oneOf").is_none()
        && schema.get("anyOf").is_none()
        && schema.get("allOf").is_none()
    {
        return schema.clone();
    }
    for key in ["oneOf", "anyOf", "allOf"] {
        if let Some(items) = schema.get(key).and_then(Value::as_array) {
            let mut merged_props = Map::new();
            let mut intersected_required: Option<Vec<String>> = None;
            let mut found_object = false;
            for item in items {
                let is_obj = item
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.eq_ignore_ascii_case("object"))
                    || item.get("properties").and_then(Value::as_object).is_some();
                if !is_obj {
                    continue;
                }
                found_object = true;
                if let Some(props) = item.get("properties").and_then(Value::as_object) {
                    for (k, v) in props {
                        merged_props.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
                let mut variant_req = Vec::new();
                if let Some(arr) = item.get("required").and_then(Value::as_array) {
                    for entry in arr.iter().filter_map(Value::as_str) {
                        if !variant_req.iter().any(|seen: &String| seen == entry) {
                            variant_req.push(entry.to_owned());
                        }
                    }
                }
                intersected_required = Some(match intersected_required {
                    None => variant_req,
                    Some(prev) if key == "allOf" => {
                        let mut union = prev;
                        for r in variant_req {
                            if !union.contains(&r) {
                                union.push(r);
                            }
                        }
                        union
                    }
                    Some(prev) => prev
                        .into_iter()
                        .filter(|r| variant_req.contains(r))
                        .collect(),
                });
            }
            if found_object {
                let mut out = Map::new();
                out.insert("type".into(), Value::String("object".into()));
                out.insert("properties".into(), Value::Object(merged_props));
                if let Some(req) = intersected_required {
                    if !req.is_empty() {
                        out.insert(
                            "required".into(),
                            Value::Array(req.into_iter().map(Value::String).collect()),
                        );
                    }
                }
                return Value::Object(out);
            }
        }
    }
    let mut result = schema.as_object().cloned().unwrap_or_default();
    result.insert("type".into(), Value::String("object".into()));
    Value::Object(result)
}

fn normalize_json_schema_type(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "array" => Some("array"),
        "boolean" => Some("boolean"),
        "integer" => Some("integer"),
        "null" => Some("null"),
        "number" => Some("number"),
        "object" => Some("object"),
        "string" => Some("string"),
        _ => None,
    }
}

fn non_negative_u64(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    if let Some(f) = v.as_f64() {
        if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= (u64::MAX as f64) {
            return Some(f as u64);
        }
    }
    if let Some(s) = v.as_str() {
        return s.trim().parse::<u64>().ok();
    }
    None
}

fn sanitize_mcp_json_schema(schema: &Value, depth: usize, strip_root_tool_summary: bool) -> Value {
    if depth > 24 {
        return if depth == 0 {
            json!({"type": "object", "properties": {}})
        } else {
            json!({})
        };
    }
    let Some(obj) = schema.as_object() else {
        return if depth == 0 {
            json!({"type": "object", "properties": {}})
        } else if schema.is_boolean() {
            schema.clone()
        } else {
            json!({})
        };
    };

    let mut out = Map::new();
    for (k, v) in obj {
        match k.as_str() {
            // Strip draft-04/07 metaschema URIs and OpenAPI-only `nullable` that can clash with
            // agy's strict JSON Schema Draft 2020-12 validator.
            "$schema" | "nullable" => {}
            "type" => {
                if let Some(t) = v.as_str().and_then(normalize_json_schema_type) {
                    out.insert(k.clone(), Value::String(t.to_owned()));
                } else if let Some(arr) = v.as_array() {
                    let mut types: Vec<&'static str> = Vec::new();
                    for item in arr {
                        if let Some(t) = item.as_str().and_then(normalize_json_schema_type) {
                            if !types.contains(&t) {
                                types.push(t);
                            }
                        }
                    }
                    if types.len() == 1 {
                        out.insert(k.clone(), Value::String(types[0].to_owned()));
                    } else if !types.is_empty() {
                        out.insert(
                            k.clone(),
                            Value::Array(
                                types.into_iter().map(|t| Value::String(t.to_owned())).collect(),
                            ),
                        );
                    }
                }
            }
            "required" => {
                if let Some(arr) = v.as_array() {
                    let mut req: Vec<Value> = Vec::new();
                    let mut seen: Vec<&str> = Vec::new();
                    for item in arr {
                        let Some(name) = item.as_str() else {
                            continue;
                        };
                        // `agy` unconditionally appends `"toolSummary"` to every MCP tool's root
                        // `required` list without deduplicating, causing Draft 2020-12
                        // `uniqueItems` failure when the caller already required `"toolSummary"`.
                        if depth == 0 && strip_root_tool_summary && name == "toolSummary" {
                            continue;
                        }
                        if !seen.contains(&name) {
                            seen.push(name);
                            req.push(Value::String(name.to_owned()));
                        }
                    }
                    if !req.is_empty() {
                        out.insert(k.clone(), Value::Array(req));
                    }
                }
            }
            "enum" => {
                if let Some(arr) = v.as_array() {
                    let mut vals: Vec<Value> = Vec::new();
                    for item in arr {
                        if !vals.contains(item) {
                            vals.push(item.clone());
                        }
                    }
                    if !vals.is_empty() {
                        out.insert(k.clone(), Value::Array(vals));
                    }
                }
            }
            "properties" | "patternProperties" | "$defs" | "definitions" => {
                if let Some(map) = v.as_object() {
                    let mut clean = Map::with_capacity(map.len());
                    for (pk, pv) in map {
                        clean.insert(pk.clone(), sanitize_mcp_json_schema(pv, depth + 1, false));
                    }
                    out.insert(k.clone(), Value::Object(clean));
                }
            }
            "additionalProperties" | "not" | "if" | "then" | "else" => {
                if v.is_boolean() {
                    out.insert(k.clone(), v.clone());
                } else if v.is_object() {
                    out.insert(k.clone(), sanitize_mcp_json_schema(v, depth + 1, false));
                }
            }
            "items" => {
                if v.is_boolean() {
                    out.insert(k.clone(), v.clone());
                } else if v.is_object() {
                    out.insert(k.clone(), sanitize_mcp_json_schema(v, depth + 1, false));
                } else if let Some(arr) = v.as_array() {
                    // Draft 2020-12 forbids array-valued `items`; lift tuple schemas to `prefixItems`.
                    let cleaned: Vec<Value> = arr
                        .iter()
                        .filter(|elem| elem.is_object() || elem.is_boolean())
                        .map(|elem| sanitize_mcp_json_schema(elem, depth + 1, false))
                        .collect();
                    if !cleaned.is_empty() && !out.contains_key("prefixItems") {
                        out.insert("prefixItems".to_owned(), Value::Array(cleaned));
                    }
                }
            }
            "prefixItems" | "oneOf" | "anyOf" | "allOf" => {
                if let Some(arr) = v.as_array() {
                    let cleaned: Vec<Value> = arr
                        .iter()
                        .filter(|elem| elem.is_object() || elem.is_boolean())
                        .map(|elem| sanitize_mcp_json_schema(elem, depth + 1, false))
                        .collect();
                    if !cleaned.is_empty() {
                        out.insert(k.clone(), Value::Array(cleaned));
                    }
                }
            }
            "minLength" | "maxLength" | "minItems" | "maxItems" | "minProperties"
            | "maxProperties" => {
                if let Some(n) = non_negative_u64(v) {
                    out.insert(k.clone(), Value::from(n));
                }
            }
            "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" => {
                // Draft-04 used boolean `exclusiveMinimum`/`exclusiveMaximum`; Draft 2020-12 requires numbers.
                if v.is_number() {
                    out.insert(k.clone(), v.clone());
                }
            }
            "multipleOf" => {
                if v.as_f64().is_some_and(|n| n.is_finite() && n > 0.0) {
                    out.insert(k.clone(), v.clone());
                }
            }
            "uniqueItems" => {
                if v.is_boolean() {
                    out.insert(k.clone(), v.clone());
                }
            }
            "title" | "description" | "format" | "pattern" => {
                if v.is_string() {
                    out.insert(k.clone(), v.clone());
                }
            }
            _ => {
                out.insert(k.clone(), v.clone());
            }
        }
    }

    if depth == 0 {
        out.insert("type".to_owned(), Value::String("object".to_owned()));
        if !out.get("properties").is_some_and(Value::is_object) {
            out.insert("properties".to_owned(), Value::Object(Map::new()));
        }
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_validation_rejects_mime_and_accepts_image() {
        assert!(
            parse_turn(
                &json!({"contents":[{"parts":[{"inlineData":{"mimeType":"image/png","data":"aGVsbG8="}}]}]}),
                "m"
            )
            .is_ok()
        );
        assert!(
            parse_turn(
                &json!({"contents":[{"parts":[{"inlineData":{"mimeType":"image/svg+xml","data":"aGVsbG8="}}]}]}),
                "m"
            )
            .is_err()
        );
        assert!(parse_turn(&json!({"bad":true}), "m").is_err());
    }

    #[test]
    fn acp_prompt_blocks_never_embed_urls_and_format_media() {
        let turn = parse_turn(
            &json!({
                "model": "gemini-4-neon",
                "systemInstruction": {"parts": [{"text": "Be precise"}]},
                "contents": [{"role": "user", "parts": [
                    {"text": "Hello"},
                    {"inlineData": {"mimeType": "image/png", "data": "aGVsbG8="}}
                ]}]
            }),
            "m",
        )
        .unwrap();
        let blocks = acp_prompt_blocks(&turn, false, false);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0]["type"], "text");
        assert_eq!(blocks[0]["text"], "Hello");
        assert_eq!(blocks[1]["type"], "image");
        assert_eq!(blocks[1]["mimeType"], "image/png");
    }

    #[test]
    fn overlong_history_keeps_the_latest_user_message() {
        let turn = parse_turn(
            &json!({"contents": [
                {"role": "user", "parts": [{"text": format!("OLDEST{}", "é".repeat(150_000))}]},
                {"role": "model", "parts": [{"text": "ANSWER"}]},
                {"role": "user", "parts": [{"text": "LATEST-QUESTION"}]}
            ]}),
            "m",
        )
        .unwrap();
        assert!(turn.prompt_text.len() <= MAX_PROMPT_TEXT_BYTES);
        assert!(turn.prompt_text.ends_with("LATEST-QUESTION"));
        assert!(turn.prompt_text.contains("[Assistant]\nANSWER"));
        assert!(turn.prompt_text.starts_with("[Earlier conversation truncated]"));
        assert!(!turn.prompt_text.contains("OLDEST"));
    }

    #[test]
    fn current_turn_spans_all_trailing_user_items_and_excludes_history() {
        let turn = parse_turn(
            &json!({"contents": [
                {"role": "user", "parts": [{"text": "original question"}]},
                {"role": "model", "parts": [
                    {"text": "private reasoning", "thought": true},
                    {"functionCall": {"id": "c1", "name": "lookup", "args": {"q": 1}}}
                ]},
                {"role": "tool", "parts": [{"functionResponse": {"id": "c1", "name": "lookup", "response": {"ok": true}}}]},
                {"role": "user", "parts": [{"text": "note A"}]},
                {"role": "user", "parts": [{"text": "note B"}]}
            ]}),
            "m",
        )
        .unwrap();
        // The delta carries both notes and never re-sends the original question.
        assert_eq!(turn.latest_user_text, "note A\nnote B");
        assert_eq!(turn.function_responses.len(), 1);
        assert!(turn.tool_results_self_contained);
        // A rebuilt prompt keeps the call, its result, and speaker attribution.
        assert!(turn.prompt_text.contains("[User]\noriginal question"));
        assert!(turn.prompt_text.contains("[Tool Call lookup]: {\"q\":1}"));
        assert!(turn.prompt_text.contains("[Tool Result lookup]: {\"ok\":true}"));
        assert!(!turn.prompt_text.contains("private reasoning"));

        let orphan = parse_turn(
            &json!({"contents": [{"role": "user", "parts": [
                {"functionResponse": {"id": "c1", "name": "lookup", "response": {}}}
            ]}]}),
            "m",
        )
        .unwrap();
        assert!(!orphan.tool_results_self_contained);
    }

    #[test]
    fn warm_image_only_turn_does_not_resend_history() {
        let turn = parse_turn(
            &json!({"contents": [
                {"role": "user", "parts": [{"text": "old text"}]},
                {"role": "model", "parts": [{"text": "old answer"}]},
                {"role": "user", "parts": [{"inlineData": {"mimeType": "image/png", "data": "aGVsbG8="}}]}
            ]}),
            "m",
        )
        .unwrap();
        let blocks = acp_prompt_blocks(&turn, false, true);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0]["type"], "image");
    }

    #[test]
    fn fold_object_root_merges_one_of_properties_and_intersects_required() {
        let folded = fold_object_root_schema(&json!({
            "oneOf": [
                {"type": "object", "properties": {"shared": {"type": "string"}, "a": {"type": "number"}}, "required": ["shared", "a"]},
                {"type": "object", "properties": {"shared": {"type": "string"}, "b": {"type": "boolean"}}, "required": ["shared", "b"]}
            ]
        }));
        assert_eq!(folded["type"], "object");
        assert!(folded["properties"]["shared"].is_object());
        assert!(folded["properties"]["a"].is_object());
        assert!(folded["properties"]["b"].is_object());
        assert_eq!(folded["required"], json!(["shared"]));
    }

    #[test]
    fn fold_object_root_sanitizes_tool_summary_duplicates_and_draft_2020_12() {
        let sanitized = fold_object_root_schema(&json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "type": "OBJECT",
            "properties": {
                "CommandLine": {"type": "STRING", "minLength": "1"},
                "toolSummary": {"type": "STRING", "nullable": true},
                "WaitMsBeforeAsync": {"type": "INTEGER", "exclusiveMinimum": true, "minimum": 500},
                "nested": {
                    "type": "OBJECT",
                    "required": ["a", "b", "a", "toolSummary"],
                    "properties": {
                        "a": {"type": "STRING", "enum": ["x", "y", "x"]},
                        "b": {"type": "ARRAY", "items": [{"type": "STRING"}]},
                        "toolSummary": {"type": "STRING"}
                    }
                }
            },
            "required": ["CommandLine", "toolSummary", "WaitMsBeforeAsync", "CommandLine"]
        }));
        assert_eq!(sanitized["type"], "object");
        assert!(sanitized.get("$schema").is_none());
        // Root `toolSummary` is removed from `required` so `agy`'s own append does not duplicate it,
        // while `CommandLine` is deduplicated and nested `toolSummary` stays intact.
        assert_eq!(sanitized["required"], json!(["CommandLine", "WaitMsBeforeAsync"]));
        assert_eq!(sanitized["properties"]["CommandLine"]["type"], "string");
        assert_eq!(sanitized["properties"]["CommandLine"]["minLength"], 1);
        assert_eq!(sanitized["properties"]["toolSummary"]["type"], "string");
        assert!(sanitized["properties"]["toolSummary"].get("nullable").is_none());
        assert_eq!(sanitized["properties"]["WaitMsBeforeAsync"]["type"], "integer");
        assert!(sanitized["properties"]["WaitMsBeforeAsync"].get("exclusiveMinimum").is_none());
        assert_eq!(
            sanitized["properties"]["nested"]["required"],
            json!(["a", "b", "toolSummary"])
        );
        assert_eq!(
            sanitized["properties"]["nested"]["properties"]["a"]["enum"],
            json!(["x", "y"])
        );
        assert_eq!(
            sanitized["properties"]["nested"]["properties"]["b"]["prefixItems"],
            json!([{"type": "string"}])
        );
    }

    #[test]
    fn semver_comparison_works() {
        assert!(semver_meets_min("1.6.4", "1.6.0"));
        assert!(semver_meets_min("1.6.0", "1.6.0"));
        assert!(!semver_meets_min("1.5.27", "1.6.0"));
        assert!(!semver_meets_min("unknown", "1.6.0"));
    }

    #[test]
    fn real_agy_usage_is_split_without_double_counting_thoughts() {
        // Captured from agy 1.6.4 for upstream prompt=10, cached=3, candidates=2, thoughts=5.
        let usage = parse_usage_from_acp(&json!({"stopReason": "end_turn", "usage": {
            "inputTokens": 7, "outputTokens": 7, "cachedReadTokens": 3,
            "cachedWriteTokens": 0, "thoughtTokens": 5, "totalTokens": 17
        }}))
        .unwrap();
        assert_eq!((usage.output_tokens, usage.thinking_tokens), (7, 5));
        let frame = gemini_finish_event("STOP", Some(&usage));
        let event: Value = serde_json::from_str(frame.trim().strip_prefix("data: ").unwrap()).unwrap();
        assert_eq!(
            event["usageMetadata"],
            json!({"promptTokenCount": 10, "candidatesTokenCount": 2, "cachedContentTokenCount": 3, "thoughtsTokenCount": 5})
        );
    }

    #[test]
    fn usage_prefers_antigravity_turn_usage() {
        let res = json!({
            "usage": {"inputTokens": 999, "outputTokens": 999},
            "_meta": {"antigravity": {"turnUsage": {"inputTokens": 12, "outputTokens": 7, "cachedReadTokens": 4, "thinkingTokens": 3}}}
        });
        let usage = parse_usage_from_acp(&res).unwrap();
        assert_eq!(
            usage,
            Usage {
                input_tokens: 12,
                output_tokens: 7,
                cache_read_input_tokens: 4,
                thinking_tokens: 3,
            }
        );
    }

    #[test]
    fn usage_delta_and_usage_update_parsing_match_real_agy_wire() {
        // Initial zero placeholder emitted by agy at turn start has no _meta.antigravity.turnUsage.
        assert!(parse_usage_from_acp(&json!({
            "sessionUpdate": "usage_update",
            "used": 0,
            "size": 1048576
        }))
        .is_none());

        let step1 = parse_usage_from_acp(&json!({
            "sessionUpdate": "usage_update",
            "used": 1280,
            "size": 1048576,
            "_meta": {"antigravity": {"turnUsage": {
                "inputTokens": 1000, "outputTokens": 80, "cachedReadTokens": 200, "thoughtTokens": 30
            }}}
        }))
        .unwrap();
        let step2_cum = parse_usage_from_acp(&json!({
            "sessionUpdate": "usage_update",
            "used": 1600,
            "size": 1048576,
            "_meta": {"antigravity": {"turnUsage": {
                "inputTokens": 1400, "outputTokens": 180, "cachedReadTokens": 1300, "thoughtTokens": 70
            }}}
        }))
        .unwrap();
        let mut reported = Usage::default();
        let d1 = step1.delta_since(&reported);
        reported.advance_from(&step1);
        assert_eq!(
            d1,
            Usage {
                input_tokens: 1000,
                output_tokens: 80,
                cache_read_input_tokens: 200,
                thinking_tokens: 30,
            }
        );
        // Same-step repeated call yields zero delta.
        assert!(step1.delta_since(&reported).is_zero());

        let d2 = step2_cum.delta_since(&reported);
        reported.advance_from(&step2_cum);
        assert_eq!(
            d2,
            Usage {
                input_tokens: 400,
                output_tokens: 100,
                cache_read_input_tokens: 1100,
                thinking_tokens: 40,
            }
        );
    }
}
