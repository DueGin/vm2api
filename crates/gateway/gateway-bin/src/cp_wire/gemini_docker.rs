//! The Google account of a Docker Open AGY slot: sign-in commit, refresh and clear.
//!
//! [`commit_docker_gemini_oauth`] is the one way a credential gets into a slot. The terminal
//! sign-in ([`super::console::VmConsoleSlot`]) and `POST /vms/:id/gemini/credential` both end
//! here, through [`super::p6r::P6Runtime`]. Every step runs on the slot's queue. A credential
//! that was written is kept even when the model probe or the kernel start fails: both are retried
//! by the refresh route and the kernel watchdog.

use base64::Engine as _;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use vm2_hostports::BoxFut;
use vm2_panel::handlers::slots::credw::port::CodexCredError as CredError;
use vm2_slot::env::SlotEnv;
use vm2_slot::jscompat_local::json::{JsObject, JsValue};
use vm2_slot::json_bridge::{from_serde, to_serde};
use vm2_slot::lifecycle::SlotLifecycle;
use vm2_slot::open_agy_cred::{
    MAX_CREDENTIAL_BYTES, StoredCredential, clear_credential, read_credential, write_credential,
};
use vm2_slot::vm_file::Patch;

/// Both `agy models` calls together.
const MODEL_PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const KERNEL_START_TIMEOUT_MS: u64 = 30_000;
/// OAuth fields of a flat credential; `agy` reads them from its nested `token` object.
const TOKEN_FIELDS: [&str; 5] = [
    "access_token",
    "refresh_token",
    "id_token",
    "token_type",
    "scope",
];

/// What `agy models` said.
#[derive(Clone, Debug, PartialEq)]
pub enum ModelProbe {
    Models(Vec<String>),
    /// `agy` itself reports that the account is not signed in.
    SignedOut,
    Failed(String),
}

/// The running side of a slot.
pub trait SlotGuest: Send + Sync {
    fn running<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, bool>;
    fn models<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, ModelProbe>;
    fn stop_kernel<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, Result<(), String>>;
    fn health<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, Value>;
    fn restart_kernel<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, Value>;
}

/// [`SlotGuest`] over the slot's container and the process's kernel supervisor.
pub struct DockerGuest {
    pub docker: Arc<dyn vm2_hostports::host::DockerHosts>,
    pub supervisor: Arc<vm2_hostports::kernel::KernelSupervisor>,
    pub env: SlotEnv,
}

impl DockerGuest {
    async fn run_agy(&self, vm: &Value, args: &[&str], timeout: Duration) -> Result<String, String> {
        use vm2_slot::slot_exec::{SlotExecOpts, SlotRun, cli_view};
        let docker = self.docker.docker_for(vm).await?;
        let js = from_serde(vm);
        let home = vm2_slot::kind::slot_home(&js, &Default::default(), &self.env);
        let mut env = vm2_slot::spec::open_agy_guest_env(&home);
        env.push(format!("HOME={home}"));
        // `timeout` ends the process inside the container too.
        let secs = timeout.as_secs().max(1).to_string();
        let mut argv: Vec<String> = ["timeout", "-k", "1", &secs]
            .map(str::to_owned)
            .into_iter()
            .collect();
        argv.push(vm2_slot::spec::OPEN_AGY_GUEST_CLI.into());
        argv.extend(args.iter().map(|a| (*a).to_owned()));
        let limit = timeout + Duration::from_secs(1);
        let run = SlotRun {
            argv,
            opts: SlotExecOpts {
                env,
                ..SlotExecOpts::default()
            },
            stdin: None,
            timeout: limit,
            max_output: 1 << 20,
        };
        let out = cli_view(
            &docker.run_in_slot(vm, &run).await,
            limit.as_millis() as u64,
        );
        if out.ok {
            return Ok(out.stdout);
        }
        let said = [out.error, out.stdout].join("\n");
        let said: String = said.trim().chars().take(600).collect();
        Err(if said.is_empty() {
            format!("agy exited with {:?}", out.code)
        } else {
            said
        })
    }
}

impl SlotGuest for DockerGuest {
    fn running<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, bool> {
        Box::pin(async move {
            let Ok(docker) = self.docker.docker_for(vm).await else {
                return false;
            };
            let name = vm2_slot::slot_exec::slot_exec_container(&from_serde(vm));
            let info = docker.inspect_container(&name).await.ok().flatten();
            info.is_some_and(|i| i.pointer("/State/Running") == Some(&Value::Bool(true)))
        })
    }

    fn models<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, ModelProbe> {
        Box::pin(async move {
            let started = std::time::Instant::now();
            // agy 1.6.4 has no `--json` for `models`; it refuses the flag before any request.
            let mut last = self
                .run_agy(vm, &["models", "--json"], MODEL_PROBE_TIMEOUT)
                .await;
            let left = MODEL_PROBE_TIMEOUT.saturating_sub(started.elapsed());
            if matches!(&last, Err(e) if !signed_out(e)) && left >= Duration::from_secs(1) {
                last = self.run_agy(vm, &["models"], left).await;
            }
            match last {
                Ok(text) => ModelProbe::Models(parse_models(&text)),
                Err(e) if signed_out(&e) => ModelProbe::SignedOut,
                Err(e) => ModelProbe::Failed(e),
            }
        })
    }

    fn stop_kernel<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, Result<(), String>> {
        Box::pin(self.supervisor.stop_open_agy(vm))
    }

    fn health<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, Value> {
        Box::pin(self.supervisor.health(vm, 1500))
    }

    fn restart_kernel<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, Value> {
        Box::pin(self.supervisor.restart(vm, KERNEL_START_TIMEOUT_MS, false))
    }
}

fn signed_out(error: &str) -> bool {
    let e = error.to_ascii_lowercase();
    ["please sign in", "not signed in", "not logged in"]
        .iter()
        .any(|s| e.contains(s))
}

/// Model ids in the output of `agy models`: JSON (ids, or objects with one), else the ids in
/// the printed text.
pub fn parse_models(text: &str) -> Vec<String> {
    static ANSI: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"\x1b\[[0-9;?]*[A-Za-z]").expect("static regex"));
    static ID: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"\b(?:gemini|claude|gpt)-[a-z0-9][a-z0-9._-]{0,90}").expect("static regex")
    });
    fn collect(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) => out.push(s.trim().to_owned()),
            Value::Array(items) => items.iter().for_each(|v| collect(v, out)),
            Value::Object(m) => {
                let id = ["id", "model", "slug", "name"]
                    .iter()
                    .find_map(|k| m.get(*k).filter(|v| v.is_string()));
                let list = ["models", "data"].iter().find_map(|k| m.get(*k));
                if let Some(v) = id.or(list) {
                    collect(v, out);
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    match serde_json::from_str::<Value>(text.trim()) {
        Ok(doc) => collect(&doc, &mut found),
        Err(_) => {
            let plain = ANSI.replace_all(text, "");
            found.extend(ID.find_iter(&plain).map(|m| m.as_str().to_owned()));
        }
    }
    let mut out: Vec<String> = Vec::new();
    for id in found {
        let id = id.strip_prefix("models/").unwrap_or(&id);
        let id = id.trim_end_matches(['.', '-']).to_ascii_lowercase();
        let ok = !id.is_empty()
            && id.len() <= 100
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        if ok && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

fn text<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn jwt_email(token: &str) -> Option<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let payload = token.split('.').nth(1)?.trim_end_matches('=');
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    text(&claims, "email").map(str::to_owned)
}

fn valid_email(email: &str) -> bool {
    email.len() <= 254
        && email.contains('@')
        && !email.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// The account of a credential document: what Google signed first, then the stored hints. The
/// kernel compares identities in the same order.
fn credential_email(doc: &Value) -> Option<String> {
    let token = doc.get("token").filter(|t| t.is_object());
    let sources = || [Some(doc), token].into_iter().flatten();
    sources()
        .find_map(|s| jwt_email(text(s, "id_token")?))
        .or_else(|| {
            ["principal_email", "email", "id_token_email"]
                .iter()
                .find_map(|k| sources().find_map(|s| text(s, k)))
                .map(str::to_owned)
        })
        .filter(|e| valid_email(e))
}

fn has_token(doc: &Value, key: &str) -> bool {
    let token = doc.get("token").filter(|t| t.is_object()).unwrap_or(doc);
    text(token, key).is_some()
}

/// RFC 3339 of an expiry given as a string, epoch seconds or epoch milliseconds.
fn expiry_rfc3339(token: &Value) -> Option<String> {
    let v = ["expiry", "expiry_date", "expires_at", "expiresAt"]
        .iter()
        .find_map(|k| token.get(*k).filter(|v| !v.is_null()))?;
    if let Some(s) = v.as_str().map(str::trim) {
        if s.contains('T') && vm2_core::jscompat_local::time::date_parse(s).is_some() {
            return Some(s.to_owned());
        }
    }
    let n = v
        .as_f64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
        .filter(|n| n.is_finite() && *n > 0.0)?;
    let ms = if n >= 1e10 { n } else { n * 1000.0 };
    vm2_core::jscompat_local::time::iso_millis(ms)
}

/// A credential ready to be written.
#[derive(Clone)]
struct Incoming {
    unified: bool,
    unified_explicit: bool,
    doc: Value,
    email: Option<String>,
}

const KEYRING_PREFIXES: [&str; 2] = ["go-keyring-base64:", "go-keyring-encoded:"];

/// Decode plain JSON or `go-keyring-base64:` / `go-keyring-encoded:` payloads written by `agy`.
fn decode_stored_credential(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_CREDENTIAL_BYTES {
        return None;
    }
    for prefix in KEYRING_PREFIXES {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let encoded = rest.trim();
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(encoded))
                .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(encoded))
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded))
                .ok()?;
            if decoded.len() > MAX_CREDENTIAL_BYTES {
                return None;
            }
            return serde_json::from_slice(&decoded).ok();
        }
    }
    serde_json::from_str(trimmed).ok()
}

/// Accept the terminal's `{ provider, unified, token_json }` or a pasted `oauth_account`.
fn normalize(oauth: &Value, now_ms: i64) -> Result<Incoming, CredError> {
    let invalid = |m: &str| CredError::new(400, "invalid_gemini_credential", m);
    let doc = oauth.get("token_json").unwrap_or(oauth);
    let Some(fields) = doc.as_object() else {
        return Err(invalid("Gemini 凭据必须是 JSON 对象"));
    };
    let explicit_unified = [oauth.get("unified"), doc.get("unified")]
        .into_iter()
        .flatten()
        .find_map(Value::as_bool);
    let unified = explicit_unified.unwrap_or(false);
    let unified_explicit = explicit_unified.is_some();
    let mut doc = Value::Object(fields.clone());
    // A pasted account may wrap the credential document of an export.
    if doc.get("token").is_none()
        && !has_token(&doc, "access_token")
        && !has_token(&doc, "refresh_token")
        && let Some(inner) = doc.get("credential").filter(|c| c.is_object()).cloned()
    {
        doc = inner;
    }
    let (access, refresh) = (
        has_token(&doc, "access_token"),
        has_token(&doc, "refresh_token"),
    );
    if !access && !refresh {
        return Err(invalid("Gemini 凭据缺少 refresh_token 或 access_token"));
    }
    if !doc.get("token").is_some_and(Value::is_object) {
        // `agy` stores the OAuth token nested. The flat fields stay for readers of that layout.
        let mut token = Map::new();
        for key in TOKEN_FIELDS {
            if let Some(v) = text(&doc, key) {
                token.insert(key.into(), json!(v));
            }
        }
        token.entry("token_type").or_insert(json!("Bearer"));
        match expiry_rfc3339(&doc) {
            Some(expiry) => {
                token.insert("expiry".into(), json!(expiry));
            }
            // An access token of unknown age: have it refreshed before the first use.
            None if access && refresh => {
                let now = vm2_slot::util::iso_from_ms(now_ms);
                token.insert("expiry".into(), json!(now));
            }
            None => {}
        }
        doc["token"] = Value::Object(token);
        if text(&doc, "auth_method").is_none() {
            doc["auth_method"] = json!("consumer");
        }
    }
    let email = credential_email(&doc);
    if doc.to_string().len() > MAX_CREDENTIAL_BYTES {
        return Err(invalid("Gemini 凭据过大"));
    }
    Ok(Incoming {
        unified,
        unified_explicit,
        doc,
        email,
    })
}

/// The pieces of the control plane the credential steps need.
#[derive(Clone)]
pub struct DockerGemini {
    pub lifecycle: Arc<SlotLifecycle>,
    pub guest: Arc<dyn SlotGuest>,
    pub project_root: PathBuf,
    pub env: SlotEnv,
    pub on_resync: super::slots::ResyncCallback,
    pub now_ms: Arc<dyn Fn() -> i64 + Send + Sync>,
}

/// Result of a commit or refresh.
#[derive(Clone, Debug, PartialEq)]
pub struct Account {
    pub vm: Value,
    pub email: Option<String>,
    pub models: Vec<String>,
    /// Another account than before.
    pub swapped: bool,
}

/// Commit a Google credential into Docker Gemini slot `vm_id`. Shared by the terminal sign-in
/// and the panel's credential import.
pub async fn commit_docker_gemini_oauth(
    cx: &DockerGemini,
    vm_id: &str,
    oauth: Value,
) -> Result<Account, CredError> {
    let incoming = normalize(&oauth, (cx.now_ms)())?;
    let (cx2, id) = (cx.clone(), vm_id.to_owned());
    cx.on_queue(vm_id, async move { cx2.commit(&id, incoming).await })
        .await
}

async fn write_and_probe_credential(
    root: &str,
    env: &SlotEnv,
    guest: &dyn SlotGuest,
    vm: &Value,
    incoming: &Incoming,
    running: bool,
) -> Result<Option<ModelProbe>, CredError> {
    let js_vm = from_serde(vm);
    write_credential(
        root,
        &js_vm,
        env,
        incoming.unified,
        &format!("{}\n", incoming.doc),
    )
    .map_err(|e| CredError::new(500, "gemini_credential_write_failed", e.to_string()))?;

    let mut probe = if running {
        Some(guest.models(vm).await)
    } else {
        None
    };
    // A bare `1//...` refresh token without an explicit `unified` hint may belong to
    // `agy >= 1.5.2x` unified sign-in (`antigravity-oauth-token-unified`). When the default
    // consumer layout is rejected as signed-out, probe the unified layout automatically.
    if running
        && !incoming.unified_explicit
        && has_token(&incoming.doc, "refresh_token")
        && probe == Some(ModelProbe::SignedOut)
    {
        let alt_unified = !incoming.unified;
        let mut alt_doc = incoming.doc.clone();
        if let Some(obj) = alt_doc.as_object_mut() {
            obj.insert("unified".into(), json!(alt_unified));
        }
        if write_credential(
            root,
            &js_vm,
            env,
            alt_unified,
            &format!("{}\n", alt_doc),
        )
        .is_ok()
        {
            let alt_probe = guest.models(vm).await;
            if alt_probe != ModelProbe::SignedOut {
                probe = Some(alt_probe);
            } else {
                // Both layouts signed out: restore the original layout deterministically.
                let _ = write_credential(
                    root,
                    &js_vm,
                    env,
                    incoming.unified,
                    &format!("{}\n", incoming.doc),
                );
            }
        }
    }
    Ok(probe)
}

impl DockerGemini {
    fn root(&self) -> std::borrow::Cow<'_, str> {
        self.project_root.to_string_lossy()
    }

    async fn on_queue<T: Send + 'static>(
        &self,
        id: &str,
        job: impl std::future::Future<Output = Result<T, CredError>> + Send + 'static,
    ) -> Result<T, CredError> {
        match self.lifecycle.exec.run(id, move || job).await {
            Ok(done) => {
                // The scheduler must see what changed even when a step failed half way.
                (self.on_resync)("gemini_slot_account");
                done
            }
            Err(e) => Err(CredError::new(409, "migration_busy", e.to_string())),
        }
    }

    fn read(&self, id: &str) -> Result<Value, CredError> {
        let record = vm2_slot::vm_file::is_valid_vm_id(id)
            .then(|| self.lifecycle.deps.store.read(id).ok().flatten())
            .flatten()
            .map(|r| to_serde(&JsValue::Object(r)));
        let Some(vm) = record else {
            return Err(CredError::new(404, "vm_not_found", "vm not found"));
        };
        if !vm2_schedcfg::gemini_docker::is_docker_gemini_slot(&vm) {
            return Err(CredError::new(
                400,
                "gemini_slot_required",
                "仅 Gemini 容器槽位支持该操作",
            ));
        }
        Ok(vm)
    }

    async fn patch(
        &self,
        id: &str,
        f: impl FnOnce(&mut JsObject, &mut JsObject) + Send,
    ) -> Result<Value, CredError> {
        let failed = |e: String| CredError::new(500, "vm_record_write_failed", e);
        self.lifecycle
            .patch_record(id, |record| {
                let mut agy = match record.get("open_agy") {
                    Some(JsValue::Object(o)) => o.clone(),
                    _ => JsObject::new(),
                };
                f(record, &mut agy);
                record.set("open_agy", agy);
                Patch::Mutated
            })
            .await
            .map_err(failed)?
            .map(|r| to_serde(&JsValue::Object(r)))
            .ok_or_else(|| CredError::new(404, "vm_not_found", "vm not found"))
    }

    /// Rewrite kernel.json; `true` when the kernel must be restarted to follow it.
    fn write_config(&self, vm: &Value) -> Result<bool, String> {
        let js = from_serde(vm);
        let id = vm["id"].as_str().unwrap_or_default();
        let path = vm2_slot::naming::slot_paths(&self.root(), id, &js, &self.env).kernel_config;
        let before = std::fs::read(&path).ok();
        vm2_slot::kernel_config::write_open_agy_kernel_config(&self.root(), &js, None, &self.env)?;
        Ok(before != std::fs::read(&path).ok())
    }

    fn stored(&self, vm: &Value) -> Option<(StoredCredential, Value)> {
        let stored = read_credential(&self.root(), &from_serde(vm), &self.env)
            .inspect_err(|error| tracing::warn!(vm = ?vm["id"], %error, "Open AGY credential unreadable"))
            .ok()
            .flatten()?;
        let doc = decode_stored_credential(&stored.body)?;
        Some((stored, doc))
    }

    fn cached_project_id(&self, vm: &Value) -> Option<String> {
        use std::io::Read as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let id = vm["id"].as_str()?;
        if !vm2_slot::vm_file::is_valid_vm_id(id) {
            return None;
        }
        let home = vm2_slot::naming::slot_paths(&self.root(), id, &from_serde(vm), &self.env).home_dir;
        let path = Path::new(&home).join(".gemini/antigravity-cli/cache/default_project_id.txt");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)
            .ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() > 256 {
            return None;
        }
        let mut raw = String::new();
        file.take(257).read_to_string(&mut raw).ok()?;
        let trimmed = raw.trim();
        let valid = !trimmed.is_empty()
            && trimmed.len() <= 128
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b));
        valid.then(|| trimmed.to_owned())
    }

    async fn commit(&self, id: &str, incoming: Incoming) -> Result<Account, CredError> {
        let vm = self.read(id)?;
        let previous = vm.pointer("/open_agy/email").and_then(Value::as_str);
        let swapped = previous.map(str::to_lowercase) != incoming.email.as_deref().map(str::to_lowercase);
        let running = self.guest.running(&vm).await;
        if running {
            // A running `agy` could write the old account's refreshed token over the new one.
            if let Err(error) = self.guest.stop_kernel(&vm).await {
                tracing::warn!(vm = %id, %error, "could not stop the Open AGY kernel before a sign-in");
            }
        }
        let mut last_error = None;
        let probe = write_and_probe_credential(
            &self.root(),
            &self.env,
            self.guest.as_ref(),
            &vm,
            &incoming,
            running,
        )
        .await?;
        let models = match &probe {
            Some(ModelProbe::Models(models)) => models.clone(),
            Some(ModelProbe::SignedOut) => {
                last_error = Some("agy 未接受该凭据，请重新授权".to_owned());
                Vec::new()
            }
            Some(ModelProbe::Failed(error)) => {
                tracing::warn!(vm = %id, %error, "Open AGY model probe failed after a sign-in");
                Vec::new()
            }
            None => Vec::new(),
        };
        // `agy` may just have refreshed the token and written the account next to it.
        let stored = self.stored(&vm).map(|(_, doc)| doc);
        let project_id = self.cached_project_id(&vm).or_else(|| {
            stored
                .as_ref()
                .and_then(|d| text(d, "project_id"))
                .or_else(|| text(&incoming.doc, "project_id"))
                .map(str::to_owned)
        });
        let email = incoming
            .email
            .or_else(|| stored.as_ref().and_then(credential_email));
        let usable = stored.is_some_and(|doc| {
            has_token(&doc, "access_token") || has_token(&doc, "refresh_token")
        });
        if !usable && last_error.is_none() {
            last_error = Some("凭据缺少可用的 OAuth token，请重新授权".to_owned());
        }
        let now = (self.now_ms)();
        let vm = self
            .patch(id, |record, agy| {
                let generation = agy.get("credential_generation").and_then(JsValue::as_f64);
                agy.set("auth_state", "authorized");
                agy.set("auth_method", "oauth");
                agy.set("kernel_backend", "open_agy");
                agy.set("docker_slot", true);
                agy.set("billing_ready", true);
                agy.set("runtime_ready", false);
                agy.set("credential_generation", generation.unwrap_or(0.0) + 1.0);
                agy.set("authorized_at", vm2_slot::util::iso_from_ms(now));
                set_account(record, agy, email.as_deref());
                if swapped {
                    agy.set("project_id", JsValue::Null);
                    agy.set("plan", JsValue::Null);
                }
                if let Some(pid) = project_id.as_deref() {
                    agy.set("project_id", pid);
                }
                // The models of another account say nothing about this one.
                set_models(agy, &models, swapped);
                set_checked(agy, now, last_error.as_deref());
                record.remove("auto_stop");
                vm2_slot::schedule_state::migrate_schedule_record(record);
                if !vm2_slot::schedule_state::keeps_exit_released_marker(record) {
                    let by = "credential_import";
                    let _ = vm2_slot::schedule_state::apply_clear_unschedulable(record, by, now);
                    vm2_slot::schedule_state::derive_schedule_fields(record, false);
                }
            })
            .await?;
        self.write_config(&vm)
            .map_err(|e| CredError::new(500, "open_agy_config_failed", e))?;
        let vm = if running {
            self.start_kernel(id, vm).await?
        } else {
            vm
        };
        Ok(account(vm, swapped))
    }

    /// Restart the kernel and record how it went.
    async fn start_kernel(&self, id: &str, vm: Value) -> Result<Value, CredError> {
        let started = self.guest.restart_kernel(&vm).await;
        let ok = started["ok"] == true;
        let error = ["error", "reason"]
            .iter()
            .find_map(|k| text(&started, k))
            .unwrap_or("Open AGY kernel failed to start")
            .to_owned();
        if !ok {
            tracing::warn!(vm = %id, %error, "Open AGY kernel did not start");
        }
        self.patch(id, |_, agy| {
            agy.set("runtime_ready", ok);
            if !ok {
                agy.set("last_error", error.as_str());
            }
        })
        .await
    }

    /// `POST /vms/:id/gemini/refresh`: read the account and its models again and bring the
    /// kernel back when it is down or runs with older settings.
    pub async fn refresh(&self, vm_id: &str) -> Result<Account, CredError> {
        let (cx, id) = (self.clone(), vm_id.to_owned());
        self.on_queue(vm_id, async move { cx.refresh_locked(&id).await })
            .await
    }

    async fn refresh_locked(&self, id: &str) -> Result<Account, CredError> {
        let vm = self.read(id)?;
        let now = (self.now_ms)();
        if self.stored(&vm).is_none() {
            self.patch(id, |record, agy| {
                agy.set("auth_state", "unverified");
                agy.set("runtime_ready", false);
                agy.set("billing_ready", false);
                set_checked(agy, now, Some("槽位没有 Google 凭据"));
                record.set("has_token", false);
                vm2_slot::schedule_state::migrate_schedule_record(record);
                let reason = "no_credential";
                let _ = vm2_slot::schedule_state::apply_unschedulable(record, reason, None, now);
            })
            .await?;
            return Err(CredError::new(
                409,
                "no_credential",
                "槽位尚未授权 Google 账号",
            ));
        }
        let running = self.guest.running(&vm).await;
        let probe = if running {
            Some(self.guest.models(&vm).await)
        } else {
            None
        };
        let signed_out = probe == Some(ModelProbe::SignedOut);
        let (models, last_error) = match probe {
            Some(ModelProbe::Models(models)) => (models, None),
            Some(ModelProbe::SignedOut) => (Vec::new(), Some("Google 授权已失效，请重新授权".into())),
            Some(ModelProbe::Failed(error)) => (Vec::new(), Some(error)),
            None => (Vec::new(), None),
        };
        let email = self.stored(&vm).and_then(|(_, doc)| credential_email(&doc));
        let project_id = self.cached_project_id(&vm);
        let vm = self
            .patch(id, |record, agy| {
                // Only `agy` can say that a login ended; a probe that failed otherwise cannot.
                let state = if signed_out { "reauth_required" } else { "authorized" };
                agy.set("auth_state", state);
                agy.set("billing_ready", !signed_out);
                record.set("has_token", !signed_out);
                if email.is_some() {
                    set_account(record, agy, email.as_deref());
                }
                if let Some(pid) = project_id.as_deref() {
                    agy.set("project_id", pid);
                }
                set_models(agy, &models, false);
                set_checked(agy, now, last_error.as_deref());
                if signed_out {
                    agy.set("runtime_ready", false);
                } else {
                    vm2_slot::schedule_state::migrate_schedule_record(record);
                    let by = "credential_present";
                    let _ = vm2_slot::schedule_state::apply_clear_unschedulable(record, by, now);
                }
            })
            .await?;
        let changed = self
            .write_config(&vm)
            .map_err(|e| CredError::new(500, "open_agy_config_failed", e))?;
        if !running || signed_out {
            return Ok(account(vm, false));
        }
        let health = self.guest.health(&vm).await;
        let up = vm2_hostports::kernel::runtime_ready(&health, false);
        // New settings can wait for the next start; a turn in progress cannot be resumed.
        let busy = health
            .pointer("/pool/active_slots")
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 0);
        let vm = if !up || (changed && !busy) {
            self.start_kernel(id, vm).await?
        } else {
            self.patch(id, |_, agy| agy.set("runtime_ready", true))
                .await?
        };
        Ok(account(vm, false))
    }

    /// Stop the kernel and delete the credential files; the container keeps running. The caller
    /// is on the slot's queue and resets the record. Returns the project-relative paths removed.
    pub async fn clear(&self, vm: &Value) -> Result<Vec<String>, CredError> {
        let id = vm["id"].as_str().unwrap_or_default();
        if self.guest.running(vm).await {
            // A kernel left behind would write its refreshed token back.
            self.guest
                .stop_kernel(vm)
                .await
                .map_err(|e| CredError::new(500, "gemini_kernel_stop_failed", e))?;
        }
        let removed = clear_credential(&self.root(), &from_serde(vm), &self.env)
            .map_err(|e| CredError::new(500, "gemini_credential_clear_failed", e.to_string()))?;
        let dir = super::inference::open_agy_credential_dir(Path::new(""), id);
        Ok(removed
            .into_iter()
            .map(|name| dir.join(name).to_string_lossy().into_owned())
            .collect())
    }
}

/// Tell a running kernel its new concurrency, so a limit change does not cut the turns in
/// progress. A kernel that is down reads kernel.json when it starts.
pub async fn scale_kernel(project_root: &Path, vm: &Value) {
    let exec = vm2_kernelops::health::KernelExec::new(project_root, vm);
    let paths = vm2_kernelops::health::kernel_paths(&exec);
    let Some(socket) = paths.socket_path.filter(|s| s.exists()) else {
        return;
    };
    let read = |p: Option<PathBuf>| p.and_then(|p| std::fs::read_to_string(p).ok());
    let token = read(paths.token_path).unwrap_or_default();
    let config = read(paths.config_path).unwrap_or_default();
    let config: Value = serde_json::from_str(&config).unwrap_or_default();
    let limit = &config["accounts"][0]["max_concurrency"];
    let id = vm["id"].as_str().unwrap_or_default();
    let step = Some(Duration::from_secs(2));
    let sent = vm2_sched_helpers::dataplane::uds::KernelClient::default()
        .request(
            &socket,
            http::Method::POST,
            &format!("/internal/v1/accounts/{id}/scale"),
            &[("x-kin-internal-token", token.trim().to_owned())],
            json!({ "max_concurrency": limit }).to_string().into(),
            step,
            step,
        )
        .await;
    if let Err(error) = sent {
        tracing::warn!(vm = %id, ?error, "could not scale the Open AGY kernel");
    }
}

fn set_account(record: &mut JsObject, agy: &mut JsObject, email: Option<&str>) {
    let email = email.map_or(JsValue::Null, JsValue::from);
    agy.set("email", email.clone());
    agy.set("principal_email", email.clone());
    record.set("email", email);
    record.set("has_token", true);
}

/// Keep the known models when the probe brought none, unless they belong to another account.
fn set_models(agy: &mut JsObject, models: &[String], reset: bool) {
    if models.is_empty() && !reset && agy.get("models").is_some() {
        return;
    }
    let list = models.iter().map(|m| JsValue::from(m.as_str())).collect();
    agy.set("models", JsValue::Array(list));
    agy.set("models_discovered", !models.is_empty());
}

fn set_checked(agy: &mut JsObject, now: i64, error: Option<&str>) {
    agy.set("last_checked_at", vm2_slot::util::iso_from_ms(now));
    agy.set("last_error", error.map_or(JsValue::Null, JsValue::from));
}

fn account(vm: Value, swapped: bool) -> Account {
    let models = vm.pointer("/open_agy/models").and_then(Value::as_array);
    let models = models.into_iter().flatten();
    Account {
        email: text(&vm["open_agy"], "email").map(str::to_owned),
        models: models
            .filter_map(|m| m.as_str().map(str::to_owned))
            .collect(),
        swapped,
        vm,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b64(value: &Value) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        URL_SAFE_NO_PAD.encode(value.to_string())
    }

    #[test]
    fn a_pasted_account_is_nested_the_way_agy_stores_it() {
        let id_token = format!(
            "h.{}.s",
            b64(&json!({"email": "user@example.org"}))
        );
        let got = normalize(
            &json!({
                "refresh_token": "1//refresh",
                "access_token": "ya29.access",
                "expiry_date": 1_800_000_000_000u64,
                "token_type": "Bearer",
                "scope": "openid email",
                "id_token": id_token,
                "email": "hint@example.org",
                "unified": true,
                "is_gcp_tos": false,
            }),
            0,
        )
        .unwrap();
        assert!(got.unified);
        assert_eq!(got.email.as_deref(), Some("user@example.org"));
        assert_eq!(got.doc["token"]["refresh_token"], "1//refresh");
        assert_eq!(got.doc["token"]["access_token"], "ya29.access");
        assert_eq!(got.doc["token"]["token_type"], "Bearer");
        assert_eq!(got.doc["token"]["scope"], "openid email");
        assert_eq!(got.doc["token"]["id_token"], id_token);
        assert_eq!(got.doc["token"]["expiry"], "2027-01-15T08:00:00.000Z");
        assert_eq!(got.doc["auth_method"], "consumer");
        // Hints outside the token stay where the caller put them.
        assert_eq!(got.doc["is_gcp_tos"], false);
        assert_eq!(credential_email(&got.doc).as_deref(), Some("user@example.org"));
    }

    #[test]
    fn a_document_from_agy_is_kept_as_it_is() {
        let doc = json!({"token": {"access_token": "a", "refresh_token": "r", "expiry": "2030-01-01T00:00:00Z"},
            "auth_method": "consumer", "principal_email": "p@example.org"});
        let got = normalize(&json!({"provider": "gemini", "unified": false, "token_json": doc}), 0).unwrap();
        assert_eq!(got.doc, doc);
        assert_eq!(got.email.as_deref(), Some("p@example.org"));
        // An epoch-seconds expiry becomes the RFC 3339 string agy reads.
        let got = normalize(&json!({"refresh_token": "r", "access_token": "a", "expires_at": 1_900_000_000u64}), 0).unwrap();
        assert_eq!(got.doc["token"]["expiry"], "2030-03-17T17:46:40.000Z");
        // An access token of unknown age is due for a refresh before first use.
        let got = normalize(&json!({"refresh_token": "r", "access_token": "a"}), 42).unwrap();
        assert_eq!(got.doc["token"]["expiry"], vm2_slot::util::iso_from_ms(42));
    }

    #[test]
    fn nothing_without_a_token_or_in_the_wrong_shape_is_accepted() {
        for bad in [
            json!(null),
            json!("refresh_token"),
            json!({"refresh_token": ""}),
            json!({"token": {"access_token": "  "}}),
            json!({"token": "not an object", "access_token": ""}),
        ] {
            let err = normalize(&bad, 0).err().expect("must be refused");
            assert_eq!((err.status, err.code.as_str()), (400, "invalid_gemini_credential"), "{bad}");
        }
        // An export's `credential` wrapper is unwrapped.
        let got = normalize(&json!({"credential": {"refresh_token": "r"}}), 0).unwrap();
        assert_eq!(got.doc["token"]["refresh_token"], "r");
    }

    #[test]
    fn agy_model_output_is_read_as_json_or_text() {
        let list = parse_models(r#"{"models":[{"id":"gemini-3-pro"},{"id":"models/gemini-3-flash"},"gemini-3-pro"]}"#);
        assert_eq!(list, ["gemini-3-pro", "gemini-3-flash"]);
        let arr = parse_models(r#"[{"name":"gemini-2.5-flash"},{"slug":"claude-sonnet-4-6"}]"#);
        assert_eq!(arr, ["gemini-2.5-flash", "claude-sonnet-4-6"]);
        let text = "\x1b[1mAvailable models:\x1b[0m\n  * gemini-3-pro (recommended)\n  * gemini-3-flash.\n  * Gemini-3-Pro\n";
        assert_eq!(parse_models(text), ["gemini-3-pro", "gemini-3-flash"]);
        assert!(parse_models("Fetching available models...").is_empty());
        assert!(signed_out("Error: Please sign in to view available models."));
        assert!(!signed_out("Error: flags provided but not defined: -json"));
    }

    #[test]
    fn decode_stored_credential_supports_plain_and_keyring_prefixes() {
        let plain = json!({"token": {"refresh_token": "1//rt"}, "principal_email": "u@example.org"});
        assert_eq!(decode_stored_credential(&plain.to_string()).unwrap(), plain);

        let b64_std = base64::engine::general_purpose::STANDARD.encode(plain.to_string());
        assert_eq!(
            decode_stored_credential(&format!("go-keyring-base64:{b64_std}")).unwrap(),
            plain
        );
        let b64_url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(plain.to_string());
        assert_eq!(
            decode_stored_credential(&format!("go-keyring-encoded:{b64_url}")).unwrap(),
            plain
        );
        assert!(decode_stored_credential("go-keyring-base64:!!!invalid!!!").is_none());
    }

    #[test]
    fn normalize_tracks_explicit_vs_inferred_unified_flag() {
        let bare = normalize(&json!({"refresh_token": "1//bare-rt"}), 0).unwrap();
        assert!(!bare.unified);
        assert!(!bare.unified_explicit);

        let explicit_false = normalize(&json!({"refresh_token": "1//bare-rt", "unified": false}), 0).unwrap();
        assert!(!explicit_false.unified);
        assert!(explicit_false.unified_explicit);

        let explicit_true = normalize(&json!({"refresh_token": "1//bare-rt", "unified": true}), 0).unwrap();
        assert!(explicit_true.unified);
        assert!(explicit_true.unified_explicit);
    }

    #[tokio::test]
    async fn bare_rt_probes_unified_layout_when_default_consumer_layout_signs_out() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct UnifiedOnlyGuest {
            root: PathBuf,
            calls: AtomicUsize,
        }
        impl SlotGuest for UnifiedOnlyGuest {
            fn running<'a>(&'a self, _vm: &'a Value) -> BoxFut<'a, bool> {
                Box::pin(async { true })
            }
            fn models<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, ModelProbe> {
                let root = self.root.clone();
                let id = vm["id"].as_str().unwrap_or_default().to_owned();
                self.calls.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    let marker = root.join(format!(
                        "vms/{id}/cli-home/.gemini/antigravity-cli/antigravity-oauth-token-unified-session"
                    ));
                    if marker.exists() {
                        ModelProbe::Models(vec!["gemini-2.5-flash".into()])
                    } else {
                        ModelProbe::SignedOut
                    }
                })
            }
            fn stop_kernel<'a>(&'a self, _vm: &'a Value) -> BoxFut<'a, Result<(), String>> {
                Box::pin(async { Ok(()) })
            }
            fn health<'a>(&'a self, _vm: &'a Value) -> BoxFut<'a, Value> {
                Box::pin(async { json!({}) })
            }
            fn restart_kernel<'a>(&'a self, _vm: &'a Value) -> BoxFut<'a, Value> {
                Box::pin(async { json!({"ok": true}) })
            }
        }

        let root = std::env::temp_dir().join(format!(
            "vm2-docker-gem-unified-{}",
            vm2_slot::util::random_hex(8).unwrap()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let vm = json!({"id": "vm-91", "platform": "google", "dataplane": "open_agy"});
        let env = SlotEnv::empty();
        let guest = UnifiedOnlyGuest {
            root: root.clone(),
            calls: AtomicUsize::new(0),
        };
        let root_str = root.to_str().unwrap();

        // 1. Bare RT without explicit unified flag: flips to unified and succeeds.
        let bare = normalize(&json!({"refresh_token": "1//unified-bare-rt"}), 0).unwrap();
        let probe = write_and_probe_credential(root_str, &env, &guest, &vm, &bare, true)
            .await
            .unwrap();
        assert_eq!(probe, Some(ModelProbe::Models(vec!["gemini-2.5-flash".into()])));
        assert_eq!(guest.calls.load(Ordering::SeqCst), 2);
        let stored = read_credential(root_str, &from_serde(&vm), &env)
            .unwrap()
            .unwrap();
        assert!(stored.unified);

        // 2. Explicit unified=false: never silently flips to unified.
        guest.calls.store(0, Ordering::SeqCst);
        let explicit = normalize(
            &json!({"refresh_token": "1//unified-bare-rt", "unified": false}),
            0,
        )
        .unwrap();
        let probe = write_and_probe_credential(root_str, &env, &guest, &vm, &explicit, true)
            .await
            .unwrap();
        assert_eq!(probe, Some(ModelProbe::SignedOut));
        assert_eq!(guest.calls.load(Ordering::SeqCst), 1);
        let stored = read_credential(root_str, &from_serde(&vm), &env)
            .unwrap()
            .unwrap();
        assert!(!stored.unified);

        let _ = std::fs::remove_dir_all(&root);
    }
}
