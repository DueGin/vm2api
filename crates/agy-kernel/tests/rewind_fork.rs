//! Conversation rewind: history guard, `session/fork` checkpoints and session file cleanup.
//!
//! `SHOW` makes the mock report the exact transcript its model would see, so these tests assert
//! on context, not on which branch the kernel took. Numbers refer to the design's test matrix.

mod common;

use agy_kernel::{
    config::HistoryGuardMode,
    server::{self, ServerState},
};
use axum::http::StatusCode;
use common::*;
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    time::{Duration, SystemTime},
};

struct Kernel {
    fx: TestFixture,
    state: ServerState,
    app: axum::Router,
}

impl Kernel {
    fn new() -> Self {
        Self::with(|_| {})
    }

    fn with(adjust: impl FnOnce(&mut TestFixture)) -> Self {
        let mut fx = TestFixture::new(&["acct1", "acct2"]);
        adjust(&mut fx);
        fx.config.validate().unwrap();
        let state = ServerState::new(fx.config.clone());
        let app = server::router(state.clone());
        Self { fx, state, app }
    }

    fn chat(&self, conversation: &str) -> Chat {
        Chat {
            app: self.app.clone(),
            account: "acct1".into(),
            conversation: conversation.into(),
            headers: Vec::new(),
            contents: Vec::new(),
            extra: json!({}),
        }
    }

    fn app_dir(&self) -> PathBuf {
        let account = &self.fx.config.accounts[0];
        account.gemini_dir().join(&account.app_data_dir)
    }

    /// Every JSON-RPC request of this kind that any mock process of account 1 received.
    fn rpc(&self, method: &str) -> Vec<Value> {
        fs::read_to_string(self.app_dir().join("mock-rpc.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|entry| entry["method"] == method)
            .collect()
    }

    fn inject(&self, control: Value) {
        fs::write(self.app_dir().join("mock-control.json"), control.to_string()).unwrap();
    }

    async fn stats(&self) -> Value {
        health_json(&self.app).await["pool"].clone()
    }

    async fn assert_stats(&self, expected: Value) {
        let stats = self.stats().await;
        for (key, value) in expected.as_object().unwrap() {
            let actual = stats["history_guard"].get(key).unwrap_or(&stats[key]);
            assert_eq!(actual, value, "{key} in {stats}");
        }
    }

    async fn drop_live_processes(&self) {
        // Expire the warm process but keep what is remembered about its session.
        let pool = self.state.accounts.get("acct1").unwrap();
        pool.set_idle_ttl(1);
        tokio::time::sleep(Duration::from_millis(1050)).await;
        pool.reap_expired().await;
        pool.set_idle_ttl(120);
        assert_eq!(self.stats().await["idle_slots"], 0);
    }

    fn session_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = agy_kernel::session_disk::scan(&self.app_dir())
            .into_keys()
            .collect();
        ids.sort();
        ids
    }
}

#[derive(Clone)]
struct Chat {
    app: axum::Router,
    account: String,
    conversation: String,
    headers: Vec<(&'static str, String)>,
    contents: Vec<Value>,
    /// Merged into the request body.
    extra: Value,
}

impl Chat {
    async fn post(&self) -> (StatusCode, String) {
        let id = uuid::Uuid::new_v4().to_string();
        let mut request = turn_request(&id, &self.conversation, "");
        request["body"]["contents"] = json!(self.contents);
        request["body"]
            .as_object_mut()
            .unwrap()
            .extend(self.extra.as_object().unwrap().clone());
        let headers: Vec<(&str, &str)> =
            self.headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let uri = format!("/internal/v1/accounts/{}/messages", self.account);
        post_json(&self.app, &uri, request, &headers).await
    }

    /// Sends the current contents and appends the answer, exactly as a client would.
    async fn send(&mut self) -> String {
        let (status, sse) = self.post().await;
        assert_eq!(status, StatusCode::OK, "{sse}");
        assert!(!sse.contains("event: error"), "{sse}");
        assert_eq!(sse.matches("event: kin_provider_result").count(), 1, "{sse}");
        self.contents.push(model_message(&sse));
        text_of(&sse)
    }

    fn user(&mut self, parts: Value) {
        self.contents.push(json!({"role": "user", "parts": parts}));
    }

    async fn say(&mut self, text: &str) -> String {
        self.user(json!([{"text": text}]));
        self.send().await
    }

    async fn talk(&mut self, texts: &[&str]) {
        for text in texts {
            self.say(text).await;
        }
    }

    /// Asks what the model sees. The question itself becomes part of the conversation.
    async fn show(&mut self) -> Value {
        let text = self.say("SHOW").await;
        let json = &text[text.find("SEEN:").expect("SEEN report") + 5..];
        serde_json::from_str(json).unwrap()
    }

    async fn answer_tool(&mut self, response: Value) -> String {
        let call = self.contents.last().unwrap()["parts"]
            .as_array()
            .unwrap()
            .iter()
            .rev()
            .find_map(|part| part.get("functionCall"))
            .expect("a pending call")
            .clone();
        self.user(json!([{"functionResponse": {
            "id": call["id"], "name": call["name"], "response": response
        }}]));
        self.send().await
    }

    /// Drops everything after the first `turns` question/answer pairs.
    fn rewind(&mut self, turns: usize) {
        self.contents.truncate(turns * 2);
    }

    fn gateway(&mut self, conversation: &str, base: &str, state: &str) {
        self.conversation = conversation.into();
        self.headers = vec![
            ("x-craggemini-lineage-base", base.into()),
            ("x-craggemini-lineage-state", state.into()),
        ];
    }
}

/// #1: ordinary use never resets, re-spawns or forks.
#[tokio::test]
async fn m01_ten_ordinary_turns_stay_on_one_process() {
    let kernel = Kernel::new();
    let mut chat = kernel.chat("steady");
    let first = chat.show().await;
    for turn in 2..=10 {
        let seen = chat.show().await;
        assert_eq!(seen["pid"], first["pid"]);
        assert_eq!(seen["prompts"].as_array().unwrap().len(), turn);
    }
    kernel
        .assert_stats(json!({
            "mode": "enforce", "continued": 9, "resets": 0, "fork_ok": 0, "fork_fallback": 0,
            "lineage_count": 1, "checkpoint_count": 10
        }))
        .await;
    assert_eq!(kernel.rpc("session/new").len(), 1);
    kernel.state.accounts.shutdown_all().await;
}

/// #4: every HTTP request of a multi-step tool turn advances the head; only its end is a
/// checkpoint, and that checkpoint contains the whole turn.
#[tokio::test]
async fn m04_tool_loops_continue_without_resets_and_make_one_checkpoint() {
    let kernel = Kernel::new();
    let mut chat = kernel.chat("loop");
    chat.extra = json!({"tools": client_tools()});
    chat.say("MODE:TOOL_LOOP").await;
    for step in 0..2 {
        chat.answer_tool(json!({"r": step, "blank": ""})).await;
        kernel.assert_stats(json!({"checkpoint_count": 0})).await;
    }
    let done = chat.answer_tool(json!({"r": 2})).await;
    assert!(done.contains("loop-done:"), "{done}");
    kernel
        .assert_stats(json!({"checkpoint_count": 1, "resets": 0, "tool_history_mismatch": 0}))
        .await;
    let after_loop = chat.contents.len();
    chat.say("DELETED").await;
    kernel.assert_stats(json!({"continued": 1, "resets": 0})).await;
    assert_eq!(kernel.rpc("session/new").len(), 1);

    chat.contents.truncate(after_loop);
    let seen = chat.show().await;
    assert_eq!(seen["prompts"], json!(["MODE:TOOL_LOOP", "SHOW"]));
    assert!(seen["answers"][0].as_str().unwrap().contains("loop-done:"), "{seen}");
    kernel.assert_stats(json!({"fork_ok": 1, "resets": 1})).await;
    kernel.state.accounts.shutdown_all().await;
}

/// #5: same conversation id, every possible rewind point, including forks of forks.
#[tokio::test]
async fn m05_rewind_on_the_same_id_forks_at_the_right_turn() {
    let kernel = Kernel::new();
    let mut chat = kernel.chat("same-id");
    chat.extra = json!({"systemInstruction": {"parts": [{"text": "RULES"}]}});
    chat.talk(&["one", "two", "three", "DELETED"]).await;
    let mut pid = None;
    for keep in [3, 2, 1] {
        chat.rewind(keep);
        let seen = chat.show().await;
        let expected: Vec<&str> = ["one", "two", "three"][..keep]
            .iter()
            .copied()
            .chain(["SHOW"])
            .collect();
        assert_eq!(seen["prompts"], json!(expected));
        assert_eq!(seen["system"], json!(["RULES"]), "inherited exactly once");
        assert_eq!(seen["cwds"].as_array().unwrap().len(), 1, "stable workspace");
        assert_ne!(Some(&seen["pid"]), pid.as_ref(), "a process forks at most once");
        pid = Some(seen["pid"].clone());
        // The branch is an ordinary conversation afterwards.
        assert_eq!(chat.show().await["pid"], pid.clone().unwrap());
    }
    let forks = kernel.rpc("session/fork");
    assert_eq!(forks.len(), 3);
    let source = &forks[0]["params"]["sessionId"];
    for (fork, step) in forks.iter().zip(["step-5", "step-3", "step-1"]) {
        let params = &fork["params"];
        assert_eq!(&params["sessionId"], source, "the original still holds the prefix");
        assert_eq!(
            params["_meta"],
            json!({"jetbrains": {"air": {"fork": {"version": 1, "messageId": step}}}})
        );
        assert_eq!(params["mcpServers"], json!([]));
    }
    kernel
        .assert_stats(json!({"fork_ok": 3, "fork_fallback": 0, "resets": 3}))
        .await;
    assert_eq!(kernel.rpc("session/new").len(), 1);

    // Regenerating the last answer is a rewind by one turn.
    chat.rewind(1);
    chat.talk(&["again"]).await;
    chat.rewind(1);
    chat.say("again").await;
    assert_eq!(chat.show().await["prompts"], json!(["one", "again", "SHOW"]));
    kernel.state.accounts.shutdown_all().await;
}

/// #6: the gateway moves a rewind to a new conversation id and names the lineage it came from.
#[tokio::test]
async fn m06_rewind_under_a_new_conversation_id_forks_from_the_lineage() {
    let kernel = Kernel::new();
    let mut original = kernel.chat("cs_base");
    original.gateway("cs_base", "cs_base", "unverified");
    original.say("one").await;
    original.gateway("cs_base", "cs_base", "verified");
    original.talk(&["two", "three"]).await;

    let mut branch = original.clone();
    branch.rewind(1);
    branch.gateway("cs_branch", "cs_base", "branched");
    assert_eq!(branch.show().await["prompts"], json!(["one", "SHOW"]));

    // Forking again from the branch: the checkpoint lives in the same lineage.
    branch.gateway("cs_branch", "cs_base", "verified");
    branch.say("side").await;
    let mut second = branch.clone();
    second.rewind(2);
    second.gateway("cs_second", "cs_base", "branched");
    assert_eq!(second.show().await["prompts"], json!(["one", "SHOW", "SHOW"]));

    // The original never noticed.
    assert_eq!(original.show().await["prompts"], json!(["one", "two", "three", "SHOW"]));
    kernel
        .assert_stats(json!({"fork_ok": 2, "resets": 0, "lineage_count": 1}))
        .await;
    kernel.state.accounts.shutdown_all().await;
}

/// #7: identical history in another lineage, tenant or account must not match.
#[tokio::test]
async fn m07_other_lineages_and_accounts_never_share_checkpoints() {
    let kernel = Kernel::new();
    let mut chat = kernel.chat("cs_a");
    chat.gateway("cs_a", "cs_a", "unverified");
    chat.talk(&["one", "two"]).await;
    chat.rewind(1);
    let mut others = [chat.clone(), chat.clone(), chat.clone()];
    others[0].gateway("cs_x", "cs_other_tenant", "branched");
    others[1].headers.clear();
    others[1].conversation = "cs_direct".into();
    others[2].account = "acct2".into();
    others[2].gateway("cs_y", "cs_a", "branched");
    for other in &mut others {
        let seen = other.show().await;
        let prompts = seen["prompts"].as_array().unwrap();
        assert_eq!(prompts.len(), 1, "full replay: {seen}");
        assert!(prompts[0].as_str().unwrap().contains("[User]\none"), "{seen}");
    }
    assert!(kernel.rpc("session/fork").is_empty());

    // An unusable base is ignored together with the claim that came with it.
    let mut oversized = chat.clone();
    oversized.gateway("cs_a", &"b".repeat(257), "verified");
    oversized.contents[1]["parts"] = json!([{"text": "rewritten"}]);
    let seen = oversized.show().await;
    assert_eq!(seen["prompts"].as_array().unwrap().len(), 1, "{seen}");
    kernel.state.accounts.shutdown_all().await;
}

/// #8: the new history was never a state of any session, so it is replayed.
#[tokio::test]
async fn m08_edited_or_compacted_history_is_replayed() {
    let user = |text: &str| json!({"role": "user", "parts": [{"text": text}]});
    let model = |text: &str| json!({"role": "model", "parts": [{"text": text}]});
    type Edit = Box<dyn Fn(&mut Vec<Value>)>;
    let edits: [(&str, Edit); 4] = [
        ("assistant", Box::new(move |c| c[1] = model("EDITED"))),
        ("compacted", Box::new(move |c| {
            *c = vec![user("SUMMARY"), model("ok")];
        })),
        ("first message", Box::new(move |c| *c = Vec::new())),
        ("first message, answers kept", Box::new(move |c| c[0] = user("EDITED"))),
    ];
    for (name, edit) in edits {
        let kernel = Kernel::new();
        let mut chat = kernel.chat("edit");
        chat.talk(&["one", "DELETED"]).await;
        chat.rewind(1);
        edit(&mut chat.contents);
        let seen = chat.show().await;
        assert_eq!(seen["prompts"].as_array().unwrap().len(), 1, "{name}: {seen}");
        assert!(!seen.to_string().contains("DELETED"), "{name}: {seen}");
        kernel.assert_stats(json!({"fork_ok": 0, "resets": 1})).await;
        kernel.state.accounts.shutdown_all().await;
    }

    // Reflowed whitespace is not an edit.
    let kernel = Kernel::new();
    let mut chat = kernel.chat("reflow");
    chat.say("one").await;
    let answer = chat.contents[1]["parts"][1]["text"].as_str().unwrap().to_owned();
    chat.contents[1] = model(&answer.replace(':', ": \n"));
    assert_eq!(chat.show().await["prompts"], json!(["one", "SHOW"]));
    kernel.assert_stats(json!({"continued": 1, "resets": 0})).await;
    kernel.state.accounts.shutdown_all().await;
}

/// #9: the pending call's process is stopped first, then the earlier turn is forked.
#[tokio::test]
async fn m09_rewind_while_a_tool_call_is_pending() {
    let kernel = Kernel::new();
    let mut chat = kernel.chat("parked");
    chat.extra = json!({"tools": client_tools()});
    chat.say("one").await;
    chat.say("MODE:TOOL_CALL DELETED").await;
    wait_for_pool_counts(&kernel.app, 0, 1).await;
    let parked = mock_record(&kernel.fx, ".mock-tool.json");

    // Under a new id the parked process is left alone.
    let mut branch = chat.clone();
    branch.rewind(1);
    branch.gateway("parked-branch", "parked", "branched");
    assert_eq!(branch.show().await["prompts"], json!(["one", "SHOW"]));
    assert_eq!(kernel.stats().await["parked_continuations"], 1);

    chat.rewind(1);
    assert_eq!(chat.show().await["prompts"], json!(["one", "SHOW"]));
    wait_for_pool_counts(&kernel.app, 0, 0).await;
    assert_mock_stopped(&parked).await;
    kernel.assert_stats(json!({"fork_ok": 2, "fork_fallback": 0})).await;
    kernel.state.accounts.shutdown_all().await;
}

/// #10: agy would keep the old system prompt active next to the new one.
#[tokio::test]
async fn m10_changed_system_prompt_is_never_forked_or_resumed() {
    let kernel = Kernel::new();
    let system = |text: &str| json!({"systemInstruction": {"parts": [{"text": text}]}});
    let mut chat = kernel.chat("system");
    chat.extra = system("OLD-RULES");
    chat.talk(&["one", "two"]).await;
    chat.extra = system("NEW-RULES");
    chat.rewind(1);
    assert_eq!(chat.show().await["system"], json!(["NEW-RULES"]));
    // Also without a rewind, on a live process and on a remembered session.
    chat.extra = system("THIRD-RULES");
    assert_eq!(chat.show().await["system"], json!(["THIRD-RULES"]));
    kernel.drop_live_processes().await;
    chat.extra = system("FOURTH-RULES");
    assert_eq!(chat.show().await["system"], json!(["FOURTH-RULES"]));
    assert!(kernel.rpc("session/fork").is_empty());
    assert!(kernel.rpc("session/resume").is_empty());
    kernel.state.accounts.shutdown_all().await;
}

/// #11: tools and model come from the current request, not from the forked session.
#[tokio::test]
async fn m11_fork_uses_the_requests_tools_and_model() {
    let kernel = Kernel::new();
    let mut chat = kernel.chat("tools");
    chat.extra = json!({"tools": client_tools(), "model": "model-a"});
    chat.talk(&["one", "two"]).await;
    let tool = json!([{"functionDeclarations": [{"name": "brand_new", "parameters": {"type": "object"}}]}]);
    chat.extra = json!({"tools": tool, "model": "model-b", "reasoning_effort": "high"});
    chat.rewind(1);
    let seen = chat.show().await;
    assert_eq!(seen["prompts"], json!(["one", "SHOW"]));
    assert_eq!(seen["tools"], json!(["mcp_client-tools_brand_new"]), "not renamed by agy");
    assert_eq!(seen["model"], "model-b");
    let fork = &kernel.rpc("session/fork")[0];
    assert_eq!(fork["params"]["_meta"]["antigravity"], json!({"eagerMcpServers": ["client-tools"]}));
    let last = |method: &str| kernel.rpc(method).pop().unwrap();
    assert_eq!(last("session/set_config_option")["pid"], fork["pid"]);

    chat.say("MODE:TOOL_CALL").await;
    let answer = chat.answer_tool(json!({"text": "it-works"})).await;
    assert!(answer.contains("it-works"), "{answer}");
    kernel.state.accounts.shutdown_all().await;
}

/// #12: an empty id would silently fork from the end of the conversation.
#[tokio::test]
async fn m12_turns_without_a_valid_message_id_are_replayed_not_forked() {
    for mode in ["MODE:NO_MESSAGE_ID", "MODE:EMPTY_MESSAGE_ID"] {
        let kernel = Kernel::new();
        let mut chat = kernel.chat("no-id");
        chat.talk(&[mode, "DELETED"]).await;
        kernel.assert_stats(json!({"checkpoint_count": 1})).await;
        chat.rewind(1);
        let seen = chat.show().await;
        assert!(!seen.to_string().contains("DELETED"), "{seen}");
        assert!(kernel.rpc("session/fork").is_empty(), "{mode}");
        kernel.state.accounts.shutdown_all().await;
    }
}

/// #13: whatever goes wrong with the fork, the client gets one ordinary, correct answer.
#[tokio::test]
async fn m13_failed_forks_fall_back_to_a_full_replay() {
    // (injection, same process continues, checkpoint survives)
    for (injected, reuses_process, survives) in [
        (json!(-32602), true, false),
        (json!(-32002), true, false),
        (json!("unsupported"), true, true),
        (json!("hang"), false, true),
        (json!("exit"), false, true),
    ] {
        let kernel = Kernel::with(|fx| fx.config.fork_timeout_ms = 1_500);
        let mut chat = kernel.chat("broken");
        chat.talk(&["one", "two", "DELETED"]).await;
        kernel.inject(json!({"fork": injected}));
        chat.rewind(2);
        let seen = chat.show().await;
        assert_eq!(seen["prompts"].as_array().unwrap().len(), 1, "{injected}: {seen}");
        let replay = seen["prompts"][0].as_str().unwrap();
        assert!(replay.contains("one") && replay.contains("two"), "{replay}");
        assert!(!replay.contains("DELETED"), "{replay}");
        kernel.assert_stats(json!({"fork_ok": 0, "fork_fallback": 1})).await;

        let opened = kernel.rpc("session/new").pop().unwrap();
        match kernel.rpc("session/fork").pop() {
            None => assert_eq!(injected, "unsupported"),
            Some(fork) => assert_eq!(fork["pid"] == opened["pid"], reuses_process, "{injected}"),
        }

        kernel.inject(json!({}));
        chat.rewind(2);
        chat.show().await;
        let forks = kernel.stats().await["fork_ok"].as_u64().unwrap();
        assert_eq!(forks == 1, survives, "{injected}");

        // Losing the whole session drops its other checkpoints; a bad step only its own.
        chat.rewind(1);
        chat.show().await;
        let forks = kernel.stats().await["fork_ok"].as_u64().unwrap() - forks;
        assert_eq!(forks == 1, injected != -32002, "{injected}");
        kernel.state.accounts.shutdown_all().await;
    }
}

/// #14: only complete turns can be returned to.
#[tokio::test]
async fn m14_failed_and_cancelled_turns_leave_no_checkpoint() {
    for mode in ["MODE:PARTIAL_CRASH", "MODE:R3_CANCELLED", "MODE:R3_NOTICE"] {
        let kernel = Kernel::new();
        let mut chat = kernel.chat("failing");
        chat.say("one").await;
        chat.user(json!([{"text": mode}]));
        let (_, body) = chat.post().await;
        assert!(body.contains("error"), "{body}");
        wait_for_pool_counts(&kernel.app, 0, 0).await;
        kernel.assert_stats(json!({"checkpoint_count": 1})).await;
        // The turn before the failure is still there, natively.
        chat.rewind(1);
        assert_eq!(chat.show().await["prompts"], json!(["one", "SHOW"]));
        kernel.assert_stats(json!({"fork_ok": 1})).await;
        kernel.state.accounts.shutdown_all().await;
    }
}

/// #15: two branches of one lineage run at the same time.
#[tokio::test]
async fn m15_concurrent_branches_do_not_affect_each_other() {
    let kernel = Kernel::new();
    let mut root = kernel.chat("cs_root");
    root.gateway("cs_root", "cs_root", "unverified");
    root.talk(&["one", "two"]).await;
    let branch = |keep: usize, id: &str| {
        let mut chat = root.clone();
        chat.rewind(keep);
        chat.gateway(id, "cs_root", "branched");
        chat
    };
    let (mut a, mut b) = (branch(1, "cs_left"), branch(2, "cs_right"));
    let run = |chat: &mut Chat, name: &'static str| {
        let mut chat = chat.clone();
        async move {
            chat.say(name).await;
            chat.headers[1].1 = "verified".into();
            chat.show().await
        }
    };
    let (left, right) = tokio::join!(run(&mut a, "LEFT"), run(&mut b, "RIGHT"));
    assert_eq!(left["prompts"], json!(["one", "LEFT", "SHOW"]));
    assert_eq!(right["prompts"], json!(["one", "two", "RIGHT", "SHOW"]));
    assert_ne!(left["session"], right["session"]);
    kernel.assert_stats(json!({"fork_ok": 2, "lineage_count": 1})).await;
    kernel.state.accounts.shutdown_all().await;
}

/// #16: the gateway restarted and routes the rewind back to the original id, unverified; then
/// the kernel lost its own index as well.
#[tokio::test]
async fn m16_lost_lineage_tables_never_leak_deleted_turns() {
    let kernel = Kernel::new();
    let mut chat = kernel.chat("cs_base");
    chat.gateway("cs_base", "cs_base", "verified");
    chat.talk(&["one", "two", "DELETED"]).await;
    chat.rewind(2);
    chat.gateway("cs_base", "cs_base", "unverified");
    assert_eq!(chat.show().await["prompts"], json!(["one", "two", "SHOW"]));

    chat.say("DELETED-TOO").await;
    kernel.state.accounts.get("acct1").unwrap().recycle_idle().await;
    kernel.assert_stats(json!({"lineage_count": 0, "checkpoint_count": 0})).await;
    chat.rewind(2);
    let seen = chat.show().await;
    assert_eq!(seen["prompts"].as_array().unwrap().len(), 1);
    assert!(!seen.to_string().contains("DELETED"), "{seen}");
    kernel.assert_stats(json!({"fork_ok": 1})).await;
    kernel.state.accounts.shutdown_all().await;
}

/// #17 (size limits are unit-tested in `lineage.rs`): an idle conversation is forgotten.
#[tokio::test]
async fn m17_checkpoints_and_remembered_sessions_expire() {
    let kernel = Kernel::with(|fx| fx.config.checkpoint_ttl_secs = 3);
    let mut chat = kernel.chat("idle");
    chat.talk(&["one", "two"]).await;
    // Within the TTL the ended process is resumed and its checkpoints still work.
    kernel.drop_live_processes().await;
    assert_eq!(chat.show().await["prompts"], json!(["one", "two", "SHOW"]));
    assert_eq!(kernel.rpc("session/resume").len(), 1);

    kernel.drop_live_processes().await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    chat.rewind(2);
    let mut rewound = chat.clone();
    rewound.rewind(1);
    for chat in [&mut chat, &mut rewound] {
        let seen = chat.show().await;
        assert_eq!(seen["prompts"].as_array().unwrap().len(), 1, "{seen}");
        chat.conversation = "other".into();
    }
    assert_eq!(kernel.rpc("session/resume").len(), 1);
    kernel.state.accounts.shutdown_all().await;
}

/// The gateway's verdict wins over the kernel's comparison, except for the number of turns.
#[tokio::test]
async fn verified_requests_survive_masked_answers_and_teach_the_echoed_key() {
    let kernel = Kernel::new();
    let mut chat = kernel.chat("cs_mask");
    chat.gateway("cs_mask", "cs_mask", "verified");
    chat.say("secret one").await;
    chat.contents[1] = json!({"role": "model", "parts": [{"text": "[MASKED]"}]});
    chat.say("two").await;
    kernel.assert_stats(json!({"continued": 1, "resets": 0})).await;

    // The client rewinds to the masked rendering it was given.
    chat.rewind(1);
    chat.gateway("cs_mask2", "cs_mask", "branched");
    assert_eq!(chat.show().await["prompts"], json!(["secret one", "SHOW"]));
    kernel.assert_stats(json!({"fork_ok": 1})).await;

    // "Verified" cannot hide that the session holds a turn the request does not.
    chat.headers[1].1 = "verified".into();
    chat.rewind(1);
    assert_eq!(chat.show().await["prompts"], json!(["secret one", "SHOW"]));
    kernel.assert_stats(json!({"fork_ok": 2, "resets": 1})).await;

    // The same masking without the gateway's word is a mismatch.
    let mut unverified = kernel.chat("cs_unverified");
    unverified.say("one").await;
    unverified.contents[1] = json!({"role": "model", "parts": [{"text": "[MASKED]"}]});
    let seen = unverified.show().await;
    assert_eq!(seen["prompts"].as_array().unwrap().len(), 1);
    kernel.state.accounts.shutdown_all().await;
}

/// The tool result still reaches its call, but the stale context does not outlive the turn.
#[tokio::test]
async fn history_edited_during_a_pending_call_is_repaired_on_the_next_turn() {
    let kernel = Kernel::new();
    let mut chat = kernel.chat("edit-pending");
    chat.extra = json!({"tools": client_tools()});
    chat.say("ORIGINAL").await;
    chat.say("MODE:TOOL_CALL").await;
    chat.contents[0] = json!({"role": "user", "parts": [{"text": "REPLACED"}]});
    let answer = chat.answer_tool(json!({"text": "tool-says"})).await;
    assert!(answer.contains("tool-says"));
    kernel
        .assert_stats(json!({"tool_history_mismatch": 1, "checkpoint_count": 1}))
        .await;
    let seen = chat.show().await;
    let prompts = seen["prompts"].to_string();
    // (The mock's own first answer quotes the original question.)
    assert!(prompts.contains(r"[User]\nREPLACED") && !prompts.contains(r"\nORIGINAL"), "{seen}");
    kernel.assert_stats(json!({"resets": 1, "fork_ok": 0})).await;
    kernel.state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn shadow_counts_mismatches_and_off_ignores_them() {
    for (mode, mismatches) in [(HistoryGuardMode::Shadow, 1), (HistoryGuardMode::Off, 0)] {
        let kernel = Kernel::with(|fx| fx.config.history_guard = mode);
        let mut chat = kernel.chat("legacy");
        chat.talk(&["one", "two"]).await;
        chat.rewind(1);
        let seen = chat.show().await;
        assert_eq!(seen["prompts"], json!(["one", "two", "SHOW"]), "legacy behaviour");
        kernel
            .assert_stats(json!({
                "mode": mode, "shadow_mismatch": mismatches, "resets": 0, "continued": 0,
                "fork_ok": 0, "checkpoint_count": 0
            }))
            .await;
        kernel.state.accounts.shutdown_all().await;
    }

    // The guard works without forking.
    let kernel = Kernel::with(|fx| fx.config.session_fork = false);
    let mut chat = kernel.chat("no-fork");
    chat.talk(&["one", "DELETED"]).await;
    chat.rewind(1);
    let seen = chat.show().await;
    assert!(!seen.to_string().contains("DELETED"), "{seen}");
    assert!(kernel.rpc("session/fork").is_empty());
    kernel.state.accounts.shutdown_all().await;
}

#[tokio::test]
async fn health_reports_fork_support_only_when_agy_has_it() {
    for supported in [true, false] {
        let kernel = Kernel::new();
        // The probe uses its own directories, so capability comes from a patched binary.
        if !supported {
            let bin = &kernel.fx.config.agy_bin;
            let script = fs::read_to_string(bin).unwrap();
            fs::write(bin, script.replace(r#"else {"fork": {}}"#, "else {}")).unwrap();
        }
        kernel.state.probe_agy_capabilities().await;
        let health = health_json(&kernel.app).await;
        for name in ["acp_session_fork_v1", "session_fork"] {
            assert_eq!(health["protocol_capabilities"][name], supported);
            let listed = health["capabilities"].as_array().unwrap().contains(&json!(name));
            assert_eq!(listed, supported);
        }
    }
}

/// One directory per lineage, gone when the lineage is.
#[tokio::test]
async fn workspaces_follow_the_lineage() {
    let kernel = Kernel::new();
    let workspaces = || {
        fs::read_dir(&kernel.fx.config.accounts[0].work_dir)
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_type().unwrap().is_dir())
            .map(|entry| entry.path())
            .collect::<Vec<_>>()
    };
    let mut chat = kernel.chat("cwd");
    let first = chat.show().await;
    kernel.drop_live_processes().await;
    assert_eq!(chat.show().await["cwds"], first["cwds"], "same after resume");
    chat.rewind(1);
    assert_eq!(chat.show().await["cwds"], first["cwds"], "same after fork");
    assert_eq!(workspaces(), [PathBuf::from(first["cwds"][0].as_str().unwrap())]);

    chat.headers = vec![("x-craggemini-session-reset", "1".into())];
    let reset = chat.show().await;
    assert_ne!(reset["cwds"], first["cwds"]);
    assert_eq!(reset["prompts"].as_array().unwrap().len(), 1);
    assert_eq!(workspaces(), [PathBuf::from(reset["cwds"][0].as_str().unwrap())]);

    // Stateless calls clean up after themselves.
    let mut compact = kernel.chat("cwd");
    compact.headers = vec![("x-craggemini-session-ephemeral", "1".into())];
    compact.show().await;
    kernel.assert_stats(json!({"lineage_count": 1})).await;
    assert_eq!(workspaces().len(), 1);
    kernel.state.accounts.shutdown_all().await;
    assert!(workspaces().is_empty());
}

/// P3: a fork keeps using its source's uploaded media, so both live and die together.
#[tokio::test]
async fn disk_cleanup_never_separates_a_fork_from_its_source() {
    let kernel = Kernel::with(|fx| {
        fx.config.checkpoint_ttl_secs = 1;
        fx.config.disk_retention_secs = 5;
    });
    let pool = kernel.state.accounts.get("acct1").unwrap();
    let mut chat = kernel.chat("cs_media");
    chat.gateway("cs_media", "cs_media", "unverified");
    chat.user(json!([{"text": "look"}, {"inlineData": {"mimeType": "image/png", "data": "aGVsbG8="}}]));
    chat.send().await;
    chat.say("two").await;
    let source = kernel.session_ids();
    let mut branch = chat.clone();
    branch.rewind(1);
    branch.gateway("cs_fork", "cs_media", "branched");
    assert_eq!(branch.show().await["media"], json!([true]));
    kernel.assert_stats(json!({"fork_ok": 1})).await;

    // The source looks ancient and its own process is gone; the fork is still running.
    pool.take_warm_session(&agy_kernel::fingerprint::scoped_conversation_key(
        &kernel.fx.config.accounts[0],
        "cs_media",
        0,
    ))
    .await
    .unwrap()
    .shutdown()
    .await;
    age_session(&kernel, &source[0], Duration::from_secs(48 * 3600));
    let unrelated = uuid::Uuid::new_v4().to_string();
    let orphan = kernel.app_dir().join("conversations").join(format!("{unrelated}.db"));
    fs::write(&orphan, b"orphan").unwrap();
    age_session(&kernel, &unrelated, Duration::from_secs(48 * 3600));

    let report = pool.clean_session_files().await;
    assert_eq!(report.deleted_sessions, 1, "only the orphan");
    assert!(!orphan.exists());
    branch.gateway("cs_fork", "cs_media", "verified");
    assert_eq!(branch.show().await["media"], json!([true]));

    // Idle, but the fork is within retention: the source stays, even without its lineage.
    pool.set_idle_ttl(1);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    pool.reap_expired().await;
    pool.reap_expired().await;
    kernel.assert_stats(json!({"idle_slots": 0})).await;
    tokio::time::sleep(Duration::from_millis(1000)).await;
    pool.reap_expired().await;
    kernel.assert_stats(json!({"lineage_count": 0})).await;
    assert_eq!(pool.clean_session_files().await.deleted_sessions, 0);
    assert_eq!(kernel.session_ids().len(), 2);

    // Then the group goes as a whole.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(pool.clean_session_files().await.deleted_sessions, 2);
    assert!(kernel.session_ids().is_empty());
    assert!(!kernel.app_dir().join("brain").join(&source[0]).exists());
    kernel.assert_stats(json!({"session_disk_bytes": 0, "session_disk_deleted": 3})).await;
    kernel.state.accounts.shutdown_all().await;
}

/// The byte budget spares recent sessions, and losing files anyway only costs a replay.
#[tokio::test]
async fn vanished_session_files_cause_a_replay() {
    let kernel = Kernel::with(|fx| fx.config.max_disk_bytes_per_account = 1);
    let pool = kernel.state.accounts.get("acct1").unwrap();
    let mut chat = kernel.chat("evicted");
    chat.talk(&["one", "two"]).await;
    let sessions = kernel.session_ids();
    // Freshly used: protected even though the budget is exhausted.
    assert_eq!(pool.clean_session_files().await.deleted_sessions, 0);
    kernel.drop_live_processes().await;
    assert_eq!(pool.clean_session_files().await.deleted_sessions, 0);

    // The files vanish behind the kernel's back: resume and fork both fail cleanly.
    assert!(agy_kernel::session_disk::remove(&kernel.app_dir(), &sessions[0]));
    let mut rewound = chat.clone();
    rewound.rewind(1);
    let seen = chat.show().await;
    assert_eq!(seen["prompts"].as_array().unwrap().len(), 1, "{seen}");
    let seen = rewound.show().await;
    assert!(!seen.to_string().contains("two"), "{seen}");
    kernel.assert_stats(json!({"fork_ok": 0, "fork_fallback": 1})).await;
    kernel.state.accounts.shutdown_all().await;
}

fn age_session(kernel: &Kernel, session: &str, age: Duration) {
    let then = SystemTime::now() - age;
    let conversations = kernel.app_dir().join("conversations");
    let mut pending = vec![
        conversations.join(format!("{session}.db")),
        kernel.app_dir().join("brain").join(session),
    ];
    while let Some(path) = pending.pop() {
        if !path.exists() {
            continue;
        }
        if path.is_dir() {
            pending.extend(fs::read_dir(&path).unwrap().flatten().map(|e| e.path()));
        }
        fs::File::open(&path).unwrap().set_modified(then).unwrap();
    }
}
