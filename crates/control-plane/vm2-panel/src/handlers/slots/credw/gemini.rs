//! The Google account of a Docker Gemini slot:
//! `POST /vms/:id/gemini/credential` and `POST /vms/:id/gemini/refresh`.
//!
//! The terminal sign-in commits through the same [`SlotCredRuntime::gemini_import_credential`].
//!
//! [`SlotCredRuntime::gemini_import_credential`]: super::port::SlotCredRuntime::gemini_import_credential

use super::commit::CommitCtx;
use super::port::CodexCredError;
use super::{actor_of, commit_ctx, err, ok, read_existing, seg4, summary, vm_not_found};
use crate::auth::AuthContext;
use crate::body::read_json_body;
use crate::handlers::RequestMeta;
use crate::state::PanelState;
use axum::Extension;
use axum::body::Body;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use vm2_slot::json_bridge::from_serde;

/// Refuse a Claude / Codex credential route on a Gemini slot: it would write a credential file
/// no Gemini kernel reads.
pub(crate) fn refuse_gemini(vm: &Value) -> Option<Response> {
    vm2_slot::kind::is_gemini_vm(&from_serde(vm)).then(|| {
        err(
            400,
            "gemini_slot_unsupported",
            "Gemini 槽位不支持该操作，请使用 Google 授权",
        )
    })
}

/// The slot of the request, only when it is a Gemini slot.
fn gemini_slot(state: &PanelState, meta: &RequestMeta) -> Result<(CommitCtx, String), Response> {
    let cx = commit_ctx(state)?;
    let id = seg4(&meta.path);
    let vm = read_existing(&cx, &id).ok_or_else(vm_not_found)?;
    if !vm2_slot::kind::is_gemini_vm(&from_serde(&vm)) {
        return Err(err(
            400,
            "gemini_slot_required",
            "仅 Gemini 容器槽位支持该操作",
        ));
    }
    Ok((cx, id))
}

/// `{ vm: summarizeVm(latest), email, models }`.
fn answer(cx: &CommitCtx, id: &str, done: Result<Value, CodexCredError>) -> Response {
    match done {
        Ok(done) => {
            cx.rt.invalidate_live_credentials();
            let vm = read_existing(cx, id).unwrap_or(Value::Null);
            ok(json!({
                "vm": summary(cx, &vm),
                "email": done.get("email").cloned().unwrap_or(Value::Null),
                "models": done.get("models").cloned().unwrap_or_else(|| json!([])),
            }))
        }
        Err(e) => err(e.status, &e.code, &e.message),
    }
}

/// `POST /api/panel/vms/:id/gemini/credential` (`{ oauth_account }`).
pub async fn import_credential(
    State(state): State<PanelState>,
    Extension(meta): Extension<RequestMeta>,
    Extension(auth): Extension<AuthContext>,
    body: Body,
) -> Response {
    let (cx, id) = match gemini_slot(&state, &meta) {
        Ok(slot) => slot,
        Err(r) => return r,
    };
    let mut body = match read_json_body(body, 128 * 1024).await {
        Ok(b) => b,
        Err(e) => return e.into_response(),
    };
    let account = if body.get("oauth_account").is_some_and(Value::is_object) {
        body["oauth_account"].take()
    } else if body.is_object()
        && (body.get("refresh_token").is_some()
            || body.get("access_token").is_some()
            || body.get("token").is_some_and(Value::is_object))
    {
        body
    } else {
        Value::Null
    };
    if !account.is_object() {
        return err(
            400,
            "invalid_gemini_credential",
            "oauth_account 必须是 JSON 对象",
        );
    }
    let done = cx
        .rt
        .gemini_import_credential(&id, account, &actor_of(&auth), "oauth_import")
        .await;
    answer(&cx, &id, done)
}

/// `POST /api/panel/vms/:id/gemini/refresh`.
pub async fn refresh(
    State(state): State<PanelState>,
    Extension(meta): Extension<RequestMeta>,
) -> Response {
    let (cx, id) = match gemini_slot(&state, &meta) {
        Ok(slot) => slot,
        Err(r) => return r,
    };
    let done = cx.rt.gemini_refresh_credential(&id).await;
    answer(&cx, &id, done)
}
