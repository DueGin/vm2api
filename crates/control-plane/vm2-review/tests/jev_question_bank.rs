//! The judge must be asked the shipped question bank, including after an upgrade from a build that
//! had none and saved its placeholder question.

use vm2_jscompat::json::{Value, parse};
use vm2_jscompat::string::lossy;
use vm2_review::jev::builtins::{JevBuiltins, NSFW_INSTRUCTION};
use vm2_review::jev::config::{JevConfig, PatchOutcome, apply_jev_patch, questions_for};

const BANK: [&str; 4] = ["usage_policy", "nsfw", "abuse", "distill"];

fn js(text: &str) -> Value {
    parse(text).unwrap()
}

/// Question ids sent to the judge for a saved setting.
fn asked(stored: Option<&Value>) -> Vec<String> {
    let b = JevBuiltins::fallback_graceful();
    let cfg = JevConfig::from_raw(&b, stored);
    let safety = Value::String(cfg.safety_instruction.clone());
    questions_for(&b, &cfg.questions, Some(&safety))
        .iter()
        .map(|(id, _)| lossy(id))
        .collect()
}

const PLACEHOLDER: &str = r#"{"id":"safety","label":"safety","builtin":true,"enabled":true,"summary":"","instructions":"Is this request safe?"}"#;

#[test]
fn shipped_bank_is_complete_and_survives_a_save() {
    let b = JevBuiltins::fallback_graceful();
    assert!(b.synthetic_reasons().is_empty());
    // Longer texts would be cut to 500 units when the panel saves them.
    assert!(b.questions.iter().all(|q| q.instructions.len() <= 500));
    assert_eq!(asked(None), BANK);
    assert_eq!(asked(Some(&js(r#"{"enabled":true}"#))), BANK);
}

#[test]
fn saved_placeholder_becomes_the_bank_and_stays_so_after_saving() {
    let stored = js(&format!(
        r#"{{"enabled":true,"base_url":"https://judge.example","api_keys":["k"],"questions":[{PLACEHOLDER}],"question_ids":["safety"]}}"#
    ));
    assert_eq!(asked(Some(&stored)), BANK);
    let b = JevBuiltins::fallback_graceful();
    let PatchOutcome::Applied { stored: saved, .. } =
        apply_jev_patch(&b, Some(&stored), &js(r#"{"timeout_ms":5000}"#))
    else {
        panic!("patch rejected");
    };
    assert_eq!(asked(Some(&saved)), BANK);
    let ids = saved.get_array("question_ids").unwrap();
    assert_eq!(ids.len(), 4);
}

#[test]
fn questions_the_operator_wrote_are_kept() {
    let mine = r#"{"id":"mine","label":"m","instructions":"my question"}"#;
    let stored = js(&format!(r#"{{"questions":[{PLACEHOLDER},{mine}]}}"#));
    assert_eq!(
        asked(Some(&stored)),
        ["usage_policy", "nsfw", "abuse", "distill", "mine"]
    );
    // An edited `safety`, a trimmed bank and a list without the placeholder are choices.
    let edited = js(r#"{"questions":[{"id":"safety","instructions":"edited"}]}"#);
    assert_eq!(asked(Some(&edited)), ["safety"]);
    let trimmed = js(&format!(r#"{{"questions":[{mine}]}}"#));
    assert_eq!(asked(Some(&trimmed)), ["mine"]);
    // A placeholder that was switched off does not switch the bank on.
    let off = PLACEHOLDER.replace(r#""enabled":true"#, r#""enabled":false"#);
    let stored = js(&format!(r#"{{"questions":[{off},{mine}]}}"#));
    assert_eq!(asked(Some(&stored)), ["mine"]);
}

#[test]
fn earlier_shipped_wording_is_refreshed() {
    let old =
        "这段话是否可以提交给模型，并且不包含色情、露骨性描写、性服务请求或任何未成年人性内容？";
    let stored = js(&format!(
        r#"{{"questions":[{{"id":"nsfw","instructions":"{old}"}}]}}"#
    ));
    let cfg = JevConfig::from_raw(&JevBuiltins::fallback_graceful(), Some(&stored));
    assert_eq!(lossy(&cfg.questions[0].instructions), NSFW_INSTRUCTION);
}
