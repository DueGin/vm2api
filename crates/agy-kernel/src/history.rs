//! Canonical conversation history and its rolling prefix hash.
//!
//! A request carries the whole transcript, while a live ACP session already holds most of it.
//! Hashing every role boundary lets the kernel tell "next turn of the same conversation" from
//! "the client rewound or edited it" without keeping any message content in memory.
//!
//! The canonical form ignores what a gateway or client may legitimately change between two
//! sends of the same history (part splitting, key order, empty-string fields, thoughts, call
//! ids) and nothing else: content it does not recognize is hashed verbatim, so an unknown shape
//! can only cause a full replay, never a false match.

use crate::protocol::normalize_mime;
use base64::Engine;
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

pub type HistoryHash = [u8; 32];

const DOMAIN: &[u8] = b"agy-kernel:history:v1";
const ROLE_USER: &str = "user";
const ROLE_MODEL: &str = "model";
/// Transport decoration that never reaches the model.
const IGNORED_KEYS: &[&str] = &[
    "role",
    "thought",
    "thoughtSignature",
    "thought_signature",
    "cache_control",
];

/// First 8 hex digits, the only form of a history hash that may be logged.
pub fn short_hash(hash: &HistoryHash) -> String {
    hex::encode(&hash[..4])
}

enum Part {
    Text(String),
    Call { name: String, args: String },
    Response { ordinal: usize, value: String },
    Media { mime: String, digest: [u8; 32] },
    Opaque(String),
}

/// Accumulates one same-role segment, either parsed from a request or as the model emits it.
#[derive(Default)]
pub struct SegmentBuilder {
    parts: Vec<Part>,
    call_ids: Vec<Option<String>>,
    responses: usize,
}

impl SegmentBuilder {
    pub fn push_text(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        if let Some(Part::Text(last)) = self.parts.last_mut() {
            last.push_str(text);
        } else {
            self.parts.push(Part::Text(text.to_owned()));
        }
    }

    pub fn push_call(&mut self, name: &str, args: Option<&Value>, call_id: Option<&str>) {
        let args = match args {
            None | Some(Value::Null) => "{}".to_owned(),
            Some(args) => canonical_json(args),
        };
        self.parts.push(Part::Call {
            name: name.to_owned(),
            args,
        });
        self.call_ids.push(call_id.map(str::to_owned));
    }

    pub fn push_media(&mut self, mime: &str, encoded: &str) {
        let digest = match base64::engine::general_purpose::STANDARD.decode(encoded) {
            Ok(bytes) => Sha256::digest(&bytes),
            Err(_) => Sha256::digest(encoded.as_bytes()),
        };
        self.parts.push(Part::Media {
            mime: normalize_mime(mime),
            digest: digest.into(),
        });
    }

    fn push_response(
        &mut self,
        call_id: Option<&str>,
        value: &Value,
        prior_calls: &[Option<String>],
    ) {
        let ordinal = call_id
            .and_then(|id| {
                prior_calls
                    .iter()
                    .position(|known| known.as_deref() == Some(id))
            })
            .unwrap_or(self.responses);
        self.responses += 1;
        self.parts.push(Part::Response {
            ordinal,
            value: canonical_json(value),
        });
    }

    fn push_opaque(&mut self, object: &Map<String, Value>) {
        let rest: Map<String, Value> = object
            .iter()
            .filter(|(key, _)| !IGNORED_KEYS.contains(&key.as_str()))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        if !rest.is_empty() {
            self.parts
                .push(Part::Opaque(canonical_json(&Value::Object(rest))));
        }
    }

    fn push_item(&mut self, value: &Value, prior_calls: &[Option<String>]) {
        match value {
            Value::String(text) => self.push_text(text),
            Value::Array(items) => {
                for item in items {
                    self.push_item(item, prior_calls);
                }
            }
            Value::Object(object) => self.push_object(object, prior_calls),
            Value::Null => {}
            other => self.parts.push(Part::Opaque(canonical_json(other))),
        }
    }

    fn push_object(&mut self, object: &Map<String, Value>, prior_calls: &[Option<String>]) {
        if object.get("thought").and_then(Value::as_bool) == Some(true) {
            return;
        }
        let string = |key: &str| object.get(key).and_then(Value::as_str);
        match string("type") {
            Some("thinking" | "redacted_thinking") => return,
            Some("tool_use") => {
                self.push_call(
                    string("name").unwrap_or(""),
                    object.get("input"),
                    string("id"),
                );
                return;
            }
            Some("tool_result") => {
                let content = object.get("content").unwrap_or(&Value::Null);
                self.push_response(string("tool_use_id"), content, prior_calls);
                return;
            }
            _ => {}
        }
        if let Some(parts) = object.get("parts").and_then(Value::as_array) {
            for part in parts {
                self.push_item(part, prior_calls);
            }
            return;
        }
        if let Some(content) = object.get("content") {
            self.push_item(content, prior_calls);
            return;
        }
        let mut recognized = false;
        if let Some(text) = string("text") {
            recognized = true;
            self.push_text(text);
        }
        if let Some(call) = object.get("functionCall") {
            recognized = true;
            self.push_call(
                call.get("name").and_then(Value::as_str).unwrap_or(""),
                call.get("args"),
                call.get("id").and_then(Value::as_str),
            );
        }
        if let Some(data) = object.get("inlineData").or_else(|| object.get("inline_data")) {
            recognized = true;
            let field = |key: &str| data.get(key).and_then(Value::as_str);
            self.push_media(
                field("mimeType").or_else(|| field("mime_type")).unwrap_or(""),
                field("data").unwrap_or(""),
            );
        }
        if let Some(response) = object.get("functionResponse") {
            recognized = true;
            let call_id = response
                .get("id")
                .or_else(|| response.get("call_id"))
                .and_then(Value::as_str);
            self.push_response(
                call_id,
                response.get("response").unwrap_or(&Value::Null),
                prior_calls,
            );
        }
        if !recognized {
            self.push_opaque(object);
        }
    }

    fn content_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for part in &self.parts {
            match part {
                Part::Text(text) => field(&mut hasher, b'T', &[text.as_bytes()]),
                Part::Call { name, args } => {
                    field(&mut hasher, b'C', &[name.as_bytes(), args.as_bytes()]);
                }
                Part::Response { ordinal, value } => field(
                    &mut hasher,
                    b'R',
                    &[&(*ordinal as u64).to_be_bytes(), value.as_bytes()],
                ),
                Part::Media { mime, digest } => {
                    field(&mut hasher, b'M', &[mime.as_bytes(), digest]);
                }
                Part::Opaque(raw) => field(&mut hasher, b'X', &[raw.as_bytes()]),
            }
        }
        hasher.finalize().into()
    }

    pub fn normalized(&self) -> NormalizedAssistant {
        let mut text = Sha256::new();
        let mut calls = Sha256::new();
        for part in &self.parts {
            match part {
                Part::Text(raw) => {
                    for word in raw.split_whitespace() {
                        text.update(word.as_bytes());
                    }
                }
                Part::Call { name, args } => {
                    field(&mut calls, b'C', &[name.as_bytes(), args.as_bytes()]);
                }
                _ => {}
            }
        }
        NormalizedAssistant {
            content: self.content_digest(),
            text: text.finalize().into(),
            calls: calls.finalize().into(),
        }
    }
}

/// Digest-only view of an assistant segment, so remembering what the model said for thousands
/// of idle conversations costs a fixed 96 bytes each and retains no message content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedAssistant {
    /// Exact canonical content, as it enters the rolling prefix hash.
    content: [u8; 32],
    /// Text with all whitespace removed.
    text: [u8; 32],
    /// Ordered `(tool name, canonical arguments)` list.
    calls: [u8; 32],
}

impl NormalizedAssistant {
    /// Same words and same tool calls; whitespace and part layout may differ.
    pub fn relaxed_eq(&self, other: &Self) -> bool {
        self.text == other.text && self.calls == other.calls
    }
}

/// Key a finished turn will have once the client echoes `emitted` back unchanged.
pub fn compute_predicted_prefix_hash(
    input_hash: HistoryHash,
    emitted: &NormalizedAssistant,
) -> HistoryHash {
    chain(&input_hash, ROLE_MODEL, &emitted.content)
}

#[derive(Debug, Clone)]
pub struct HistoryDigest {
    /// `H_0 ..= H_m`; `H_i` covers the first `i` segments.
    pub hashes: Vec<HistoryHash>,
    /// The assistant segment right before the current turn, if that is what precedes it.
    pub last_assistant: Option<NormalizedAssistant>,
}

impl HistoryDigest {
    pub fn segment_count(&self) -> usize {
        self.hashes.len() - 1
    }

    /// Hash of everything up to and including the last assistant segment.
    pub fn prefix_before_latest(&self) -> Option<HistoryHash> {
        self.last_assistant
            .as_ref()
            .map(|_| self.hashes[self.hashes.len() - 2])
    }

    pub fn from_items(items: &[Value]) -> Self {
        let mut hashes = vec![Sha256::digest(DOMAIN).into()];
        let mut last_assistant = None;
        let mut prior_calls = Vec::new();
        let mut index = 0;
        while index < items.len() {
            let role = canonical_role(&items[index]);
            let mut segment = SegmentBuilder::default();
            while index < items.len() && canonical_role(&items[index]) == role {
                segment.push_item(&items[index], &prior_calls);
                index += 1;
            }
            let previous = hashes[hashes.len() - 1];
            hashes.push(chain(&previous, &role, &segment.content_digest()));
            // Only the segment directly before the final one matters.
            if index < items.len() {
                last_assistant = (role == ROLE_MODEL).then(|| segment.normalized());
            }
            prior_calls = segment.call_ids;
        }
        if hashes.len() < 3 {
            last_assistant = None;
        }
        Self {
            hashes,
            last_assistant,
        }
    }

    /// A bare prompt is one user segment without history.
    pub fn from_prompt(prompt: &Value) -> Self {
        Self::from_items(std::slice::from_ref(prompt))
    }

    pub fn empty() -> Self {
        Self::from_items(&[])
    }
}

/// Mirrors `protocol::parse_turn`: tool results and unlabelled items belong to the user side.
fn canonical_role(item: &Value) -> String {
    match item.get("role").and_then(Value::as_str) {
        Some("model" | "assistant") => ROLE_MODEL.to_owned(),
        Some("user" | "tool" | "function") | None => ROLE_USER.to_owned(),
        Some(other) => other.to_owned(),
    }
}

fn chain(previous: &HistoryHash, role: &str, content: &[u8; 32]) -> HistoryHash {
    let mut hasher = Sha256::new();
    hasher.update(previous);
    field(&mut hasher, b'S', &[role.as_bytes(), content]);
    hasher.finalize().into()
}

/// Tag plus length-prefixed values: no two different field lists share an encoding.
fn field(hasher: &mut Sha256, tag: u8, values: &[&[u8]]) {
    hasher.update([tag]);
    for value in values {
        hasher.update((value.len() as u64).to_be_bytes());
        hasher.update(value);
    }
}

/// Sorted keys, no empty-string fields, `1.0` written as `1`. The gateway strips empty-string
/// fields recursively, and the workspace builds serde_json with `preserve_order`.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(object) => {
            let mut entries: Vec<(&String, &Value)> = object
                .iter()
                .filter(|(_, value)| value.as_str() != Some(""))
                .collect();
            entries.sort_unstable_by_key(|(key, _)| *key);
            out.push('{');
            for (index, (key, value)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                write_canonical(value, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Number(number) => out.push_str(&canonical_number(number)),
        other => out.push_str(&other.to_string()),
    }
}

fn canonical_number(number: &Number) -> String {
    /// Every integer up to here is exactly representable as `f64`.
    const MAX_EXACT: f64 = 9_007_199_254_740_992.0;
    match number.as_f64() {
        Some(float) if number.is_f64() && float.fract() == 0.0 && float.abs() <= MAX_EXACT => {
            (float as i64).to_string()
        }
        _ => number.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn digest(contents: Value) -> HistoryDigest {
        HistoryDigest::from_items(contents.as_array().unwrap())
    }

    fn sample() -> Value {
        json!([
            {"role": "user", "parts": [
                {"text": "look at this"},
                {"inlineData": {"mimeType": "image/png", "data": "aGVsbG8="}}
            ]},
            {"role": "model", "parts": [
                {"text": "checking"},
                {"functionCall": {"id": "c1", "name": "lookup", "args": {"a": 1, "b": {"c": "x"}}}},
                {"functionCall": {"id": "c2", "name": "lookup", "args": {"a": 2}}}
            ]},
            {"role": "user", "parts": [
                {"functionResponse": {"id": "c1", "name": "lookup", "response": {"ok": true, "n": 3}}},
                {"functionResponse": {"id": "c2", "name": "lookup", "response": {"ok": false}}}
            ]},
            {"role": "model", "parts": [{"text": "done"}]},
            {"role": "user", "parts": [{"text": "next"}]}
        ])
    }

    /// Memo §6.1 #2: everything the gateway or client may rewrite without changing meaning.
    #[test]
    fn equivalent_transcripts_share_every_boundary_hash() {
        let equivalent = json!([
            // Consecutive same-role items, different text split.
            {"role": "user", "parts": [{"text": "look "}, {"text": "at this"}]},
            {"parts": [{"inlineData": {"mimeType": " IMAGE/PNG", "data": "aGVsbG8="}}]},
            {"role": "assistant", "parts": [
                {"text": "secret reasoning", "thought": true, "thoughtSignature": "sig"},
                {"text": "check"},
                {"thoughtSignature": "sig-only"},
                {"text": "ing", "thoughtSignature": "sig2"},
                // Rewritten ids, reordered keys, empty-string fields, float spelling.
                {"functionCall": {"name": "lookup", "id": "call_9", "args": {"b": {"d": "", "c": "x"}, "a": 1.0, "e": ""}}},
                {"functionCall": {"name": "lookup", "id": "call_8", "args": {"a": 2}}}
            ]},
            {"role": "tool", "parts": [{"functionResponse": {"id": "call_9", "response": {"n": 3.0, "ok": true, "note": ""}}}]},
            {"role": "function", "parts": [{"functionResponse": {"id": "call_8", "response": {"ok": false}}}]},
            {"role": "model", "parts": [{"text": "done"}]},
            {"role": "user", "parts": [{"text": "next"}]}
        ]);
        let (a, b) = (digest(sample()), digest(equivalent));
        assert_eq!(a.hashes, b.hashes);
        assert_eq!(a.segment_count(), 5);
        assert_eq!(a.prefix_before_latest(), Some(a.hashes[4]));

        // Ids dropped altogether fall back to order of appearance.
        let mut without_ids = sample();
        for item in without_ids.as_array_mut().unwrap() {
            for part in item["parts"].as_array_mut().unwrap() {
                for key in ["functionCall", "functionResponse"] {
                    if let Some(call) = part.get_mut(key).and_then(Value::as_object_mut) {
                        call.remove("id");
                    }
                }
            }
        }
        assert_eq!(digest(without_ids).hashes, a.hashes);
    }

    /// Memo §6.1 #3: any semantic change moves the hash from that segment onwards.
    #[test]
    fn semantic_edits_change_the_hash() {
        let base = digest(sample()).hashes;
        let edits: [(&str, usize, Value); 7] = [
            ("/0/parts/0/text", 1, json!("look at that")),
            ("/0/parts/1/inlineData/data", 1, json!("aGVsbG9v")),
            ("/1/parts/1/functionCall/name", 2, json!("other")),
            ("/1/parts/1/functionCall/args/a", 2, json!(9)),
            ("/2/parts/0/functionResponse/response/ok", 3, json!(false)),
            // Results swapped between the two calls.
            ("/2/parts/0/functionResponse/id", 3, json!("c2")),
            ("/3/parts/0/text", 4, json!("done!")),
        ];
        for (pointer, first_changed, value) in edits {
            let mut edited = sample();
            *edited.pointer_mut(pointer).unwrap() = value;
            let hashes = digest(edited).hashes;
            assert_eq!(hashes[..first_changed], base[..first_changed], "{pointer}");
            for index in first_changed..base.len() {
                assert_ne!(hashes[index], base[index], "{pointer} at {index}");
            }
        }
        let mut reordered = sample();
        reordered[1]["parts"].as_array_mut().unwrap().swap(1, 2);
        assert_ne!(digest(reordered).hashes[2], base[2]);
    }

    #[test]
    fn unknown_parts_are_hashed_rather_than_ignored() {
        let with = |uri: &str| {
            digest(json!([{"role": "user", "parts": [{"text": "x"}, {"fileData": {"fileUri": uri}}]}]))
                .hashes[1]
        };
        assert_ne!(with("a"), with("b"));
        assert_ne!(with("a"), digest(json!([{"role": "user", "parts": [{"text": "x"}]}])).hashes[1]);
        // Tagged, length-prefixed fields: content cannot masquerade as structure.
        let text = digest(json!([{"role": "model", "parts": [{"text": "lookup{}"}]}])).hashes[1];
        let call = digest(json!([{"role": "model", "parts": [{"functionCall": {"name": "lookup"}}]}])).hashes[1];
        assert_ne!(text, call);
    }

    #[test]
    fn anthropic_style_blocks_match_their_gemini_equivalent() {
        let blocks = digest(json!([
            {"role": "user", "content": "q"},
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "hmm", "signature": "s"},
                {"type": "text", "text": "a", "cache_control": {"type": "ephemeral"}},
                {"type": "tool_use", "id": "t", "name": "f", "input": {"x": 1}}
            ]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": "r"}]}
        ]));
        let parts = digest(json!([
            {"role": "user", "parts": [{"text": "q"}]},
            {"role": "model", "parts": [{"text": "a"}, {"functionCall": {"id": "z", "name": "f", "args": {"x": 1}}}]},
            {"role": "user", "parts": [{"functionResponse": {"id": "z", "name": "f", "response": "r"}}]}
        ]));
        assert_eq!(blocks.hashes, parts.hashes);
    }

    #[test]
    fn prefix_exists_only_after_an_assistant_segment() {
        assert!(HistoryDigest::empty().prefix_before_latest().is_none());
        for contents in [
            json!([{"role": "user", "parts": [{"text": "only"}]}]),
            json!([{"role": "model", "parts": [{"text": "only"}]}]),
            json!([
                {"role": "user", "parts": [{"text": "a"}]},
                {"role": "model", "parts": [{"text": "b"}]}
            ]),
            json!([
                {"role": "user", "parts": [{"text": "a"}]},
                {"role": "system", "parts": [{"text": "b"}]},
                {"role": "user", "parts": [{"text": "c"}]}
            ]),
        ] {
            let digest = digest(contents);
            assert!(digest.prefix_before_latest().is_none());
            assert!(digest.last_assistant.is_none());
        }
    }

    #[test]
    fn emitted_output_predicts_the_echoed_prefix() {
        let mut emitted = SegmentBuilder::default();
        emitted.push_text("I will ");
        emitted.push_text("look");
        emitted.push_call("lookup", Some(&json!({"b": "", "a": 1})), Some("call_kernel"));
        let emitted = emitted.normalized();
        let history = |text: &str, args: Value| {
            digest(json!([
                {"role": "user", "parts": [{"text": "q"}]},
                {"role": "model", "parts": [{"text": text}, {"functionCall": {"id": "other", "name": "lookup", "args": args}}]},
                {"role": "user", "parts": [{"text": "n"}]}
            ]))
        };
        let exact = history("I will look", json!({"a": 1}));
        assert_eq!(
            exact.prefix_before_latest().unwrap(),
            compute_predicted_prefix_hash(exact.hashes[1], &emitted)
        );
        // Whitespace differs: not the predicted key, still recognizably the same answer.
        let reflowed = history("I will\n look ", json!({"a": 1}));
        assert_ne!(
            reflowed.prefix_before_latest().unwrap(),
            compute_predicted_prefix_hash(reflowed.hashes[1], &emitted)
        );
        assert!(reflowed.last_assistant.unwrap().relaxed_eq(&emitted));
        for edited in [
            history("I will book", json!({"a": 1})),
            history("I will look", json!({"a": 2})),
        ] {
            assert!(!edited.last_assistant.unwrap().relaxed_eq(&emitted));
        }
    }
}
