//! The Google account of a Docker Open AGY slot: sign-in commit, refresh and clear.
//!
//! [`commit_docker_gemini_oauth`] is the one way a credential gets into a slot. The terminal
//! sign-in ([`super::console::VmConsoleSlot`]) and `POST /vms/:id/gemini/credential` both end
//! here, through [`super::p6r::P6Runtime`]. Every step runs on the slot's queue. A credential
//! that was written is kept even when the model probe or the kernel start fails: both are retried
//! by the refresh route and the kernel watchdog.

use base64::Engine as _;
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use vm2_hostports::BoxFut;
use vm2_panel::handlers::slots::credw::port::CodexCredError as CredError;
use vm2_schedcfg::gemini_docker::auth_state;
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
/// `agy usage --json` (and its `-p /usage` fallback) share this budget.
const USAGE_PROBE_TIMEOUT: Duration = Duration::from_secs(15);
/// One Code Assist / userinfo HTTPS call inside the slot container.
const CODE_ASSIST_TIMEOUT: Duration = Duration::from_secs(8);
const KERNEL_START_TIMEOUT_MS: u64 = 30_000;

const CODE_ASSIST_DAILY: &str = "https://daily-cloudcode-pa.googleapis.com/v1internal:";
const CODE_ASSIST_SANDBOX: &str = "https://daily-cloudcode-pa.sandbox.googleapis.com/v1internal:";
const CODE_ASSIST: &str = "https://cloudcode-pa.googleapis.com/v1internal:";
const GOOGLE_USERINFO: &str = "https://www.googleapis.com/oauth2/v2/userinfo";
const ANTIGRAVITY_VERSION: &str = "2.34.0";
const ANTIGRAVITY_API_CLIENT: &str = "gl-node/22.21.1";
const AGY_CONSUMER_USER_AGENT: &str =
    "antigravity/cli/1.6.0 (aidev_client; os_type=linux; arch=amd64; cl=1046865824; auth_method=consumer)";
const ANTIGRAVITY_USER_AGENT: &str =
    "antigravity/hub/2.34.0 (aidev_client; os_type=linux; arch=amd64; cl=1026637980)";
const NATIVE_OAUTH_USER_AGENT: &str = "Go-http-client/1.1";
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

/// Canonical quota/usage projection of one successful `agy usage` read.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct UsageReading {
    /// `[{ name, windows: [{ id, period, remaining_fraction, reset_at }] }]`
    pub quota_groups: Vec<Value>,
    /// `[{ name, description?, buckets: [{ id, period, remaining_fraction, reset_at }] }]`
    /// Empty-bucket groups are kept so `is_gemini_quota_unprobeable` sees Business/Workspace.
    pub usage_groups: Vec<Value>,
}

/// What `agy usage --json` (or `agy -p /usage --output-format json`) said.
#[derive(Clone, Debug, PartialEq)]
pub enum UsageProbe {
    Usage(UsageReading),
    SignedOut,
    Failed(String),
}

/// One redacted probe failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeAssistError {
    pub code: String,
    pub message: String,
}

/// Account profile + per-model quotas from Code Assist (`loadCodeAssist` /
/// `fetchAvailableModels` / `retrieveUserQuotaSummary`), run inside the slot container.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct CodeAssistProbe {
    pub project_id: Option<String>,
    pub plan: Option<String>,
    pub plan_id: Option<String>,
    pub credits: Vec<Value>,
    pub models: Vec<String>,
    pub quotas: Vec<Value>,
    pub model_catalog: Vec<Value>,
    pub quota_groups: Vec<Value>,
    pub load_ok: bool,
    pub models_ok: bool,
    pub summary_ok: bool,
    pub reauth_required: bool,
    pub error: Option<CodeAssistError>,
}

#[derive(Clone, Debug)]
struct CurlResponse {
    status: u16,
    data: Value,
}

/// The running side of a slot.
pub trait SlotGuest: Send + Sync {
    fn running<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, bool>;
    fn models<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, ModelProbe>;
    fn stop_kernel<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, Result<(), String>>;
    fn health<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, Value>;
    fn restart_kernel<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, Value>;

    fn usage<'a>(&'a self, _vm: &'a Value) -> BoxFut<'a, UsageProbe> {
        Box::pin(async move { UsageProbe::Failed("usage probe unsupported".into()) })
    }

    fn code_assist_probe<'a>(
        &'a self,
        _vm: &'a Value,
        _access_token: &'a str,
        _unified: bool,
        _auth_method: Option<&'a str>,
    ) -> BoxFut<'a, CodeAssistProbe> {
        Box::pin(async move { CodeAssistProbe::default() })
    }

    /// `code_assist_probe`, optionally skipping `retrieveUserQuotaSummary` when `agy usage`
    /// already yielded windows.
    fn code_assist_probe_opts<'a>(
        &'a self,
        vm: &'a Value,
        access_token: &'a str,
        unified: bool,
        auth_method: Option<&'a str>,
        _need_quota_summary: bool,
    ) -> BoxFut<'a, CodeAssistProbe> {
        self.code_assist_probe(vm, access_token, unified, auth_method)
    }

    /// `https://www.googleapis.com/oauth2/v2/userinfo` for a credential without an `id_token`.
    fn userinfo<'a>(&'a self, _vm: &'a Value, _access_token: &'a str) -> BoxFut<'a, Option<String>> {
        Box::pin(async move { None })
    }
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
        // `timeout` ends the process inside the container too. Give `-k 3` and a +5s outer limit
        // so the outer exec timeout never races with `-k`, and pass `--log-file /dev/null` BEFORE
        // the subcommand so periodic `agy usage`/`models` probes do not spam `log/cli-*.log`.
        let secs = timeout.as_secs().max(1).to_string();
        let mut argv: Vec<String> = ["timeout", "-k", "3", &secs]
            .map(str::to_owned)
            .into_iter()
            .collect();
        argv.push(vm2_slot::spec::OPEN_AGY_GUEST_CLI.into());
        argv.push("--log-file".into());
        argv.push("/dev/null".into());
        argv.extend(args.iter().map(|a| (*a).to_owned()));
        let limit = timeout + Duration::from_secs(5);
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

    /// One HTTPS JSON call inside the slot container. The authorization header and JSON body
    /// travel over stdin (`curl -K -`) only, never argv or the environment.
    async fn curl_json(
        &self,
        vm: &Value,
        url: &str,
        headers: &[String],
        body: Option<&Value>,
    ) -> CurlResponse {
        use vm2_slot::slot_exec::{SlotExecOpts, SlotRun};
        let Ok(docker) = self.docker.docker_for(vm).await else {
            return CurlResponse {
                status: 0,
                data: json!({ "_transport_error": "docker unavailable" }),
            };
        };
        let (argv, config) = build_curl_invocation(url, headers, body);
        let run = SlotRun {
            argv,
            opts: SlotExecOpts::default(),
            stdin: Some(config.into_bytes()),
            timeout: CODE_ASSIST_TIMEOUT + Duration::from_secs(1),
            max_output: 2 << 20,
        };
        match docker.run_in_slot(vm, &run).await {
            Ok(captured) => {
                if captured.exit_code != 0 {
                    let message = clean_probe_message(&captured.stderr_text(), 240);
                    let message = if message.is_empty() {
                        format!("curl exit {}", captured.exit_code)
                    } else {
                        message
                    };
                    return CurlResponse {
                        status: 0,
                        data: json!({ "_transport_error": message }),
                    };
                }
                let stdout = captured.stdout_text();
                let Some(idx) = stdout.rfind('\n') else {
                    return CurlResponse {
                        status: 0,
                        data: json!({ "_transport_error": "invalid curl output" }),
                    };
                };
                let body_text = &stdout[..idx];
                let status = stdout[idx + 1..].trim().parse::<u16>().unwrap_or(0);
                if status == 0 {
                    return CurlResponse {
                        status: 0,
                        data: json!({ "_transport_error": "invalid http status" }),
                    };
                }
                let trimmed = body_text.trim();
                let data = serde_json::from_str::<Value>(trimmed)
                    .unwrap_or_else(|_| json!({ "_raw_error": trimmed }));
                CurlResponse { status, data }
            }
            Err(error) => {
                let message = clean_probe_message(&error.message, 240);
                CurlResponse {
                    status: 0,
                    data: json!({ "_transport_error": message }),
                }
            }
        }
    }

    async fn code_assist_call(
        &self,
        vm: &Value,
        base: &str,
        method: &str,
        headers: &[String],
        body: &Value,
    ) -> CurlResponse {
        let url = format!("{base}{method}");
        self.curl_json(vm, &url, headers, Some(body)).await
    }

    async fn load_assist(
        &self,
        vm: &Value,
        headers: &[String],
        metadata: &Value,
    ) -> (u16, Value) {
        let primary = self
            .code_assist_call(vm, CODE_ASSIST_DAILY, "loadCodeAssist", headers, metadata)
            .await;
        let status = primary.status;
        let data = primary.data;
        if status == 200 {
            return (status, data);
        }
        if matches!(status, 0 | 400 | 404 | 429 | 500 | 502 | 503 | 504) {
            let fallback_bases: &[&str] = if matches!(status, 400 | 429) {
                &[CODE_ASSIST_SANDBOX]
            } else {
                &[CODE_ASSIST_SANDBOX, CODE_ASSIST]
            };
            for base in fallback_bases {
                if status == 429 {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                let fb = self
                    .code_assist_call(vm, base, "loadCodeAssist", headers, metadata)
                    .await;
                if fb.status == 200 && fb.data.is_object() {
                    return (fb.status, fb.data);
                }
                if is_proxy_edge_response(fb.status, &fb.data) {
                    continue;
                }
                if matches!(fb.status, 401 | 403 | 429) {
                    return (fb.status, fb.data);
                }
            }
        }
        (status, data)
    }

    async fn fetch_available_models(
        &self,
        vm: &Value,
        headers: &[String],
        project_id: Option<&str>,
    ) -> CurlResponse {
        let bases = [CODE_ASSIST_DAILY, CODE_ASSIST_SANDBOX];
        let bodies: Vec<Value> = match project_id.filter(|p| !p.is_empty()) {
            Some(project) => vec![json!({ "project": project }), json!({})],
            None => vec![json!({})],
        };
        let mut last = CurlResponse {
            status: 0,
            data: json!({}),
        };
        for (base_idx, base) in bases.iter().enumerate() {
            let mut fallback_base = false;
            for (body_idx, body) in bodies.iter().enumerate() {
                let url = format!("{base}fetchAvailableModels");
                let res = self.curl_json(vm, &url, headers, Some(body)).await;
                if base_idx > 0 && is_proxy_edge_response(res.status, &res.data) {
                    fallback_base = true;
                    break;
                }
                let status = res.status;
                let names = if status == 200 {
                    parse_available_models(&res.data).0
                } else {
                    Vec::new()
                };
                let done = status == 200
                    && (!names.is_empty() || body_idx + 1 >= bodies.len());
                last = res;
                if done {
                    return last;
                }
                if status == 200 {
                    continue;
                }
                if status == 400 && body_idx + 1 < bodies.len() {
                    continue;
                }
                if status == 429 && base_idx + 1 < bases.len() {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    fallback_base = true;
                    break;
                }
                if status == 0 || status >= 500 {
                    fallback_base = true;
                    break;
                }
                return last;
            }
            if !fallback_base || base_idx + 1 >= bases.len() {
                break;
            }
        }
        last
    }

    async fn fetch_quota_summary(
        &self,
        vm: &Value,
        headers: &[String],
        project_id: Option<&str>,
    ) -> CurlResponse {
        let bases = [CODE_ASSIST_DAILY, CODE_ASSIST_SANDBOX];
        let body = project_id
            .filter(|p| !p.is_empty())
            .map(|p| json!({ "project": p }))
            .unwrap_or_else(|| json!({}));
        let mut last = CurlResponse {
            status: 0,
            data: json!({}),
        };
        for (base_idx, base) in bases.iter().enumerate() {
            let url = format!("{base}retrieveUserQuotaSummary");
            let res = self.curl_json(vm, &url, headers, Some(&body)).await;
            if base_idx > 0 && is_proxy_edge_response(res.status, &res.data) {
                continue;
            }
            let status = res.status;
            last = res;
            if status == 200 || matches!(status, 401 | 403) {
                return last;
            }
            if status == 429 && base_idx + 1 < bases.len() {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
            if (status == 0 || status >= 500) && base_idx + 1 < bases.len() {
                continue;
            }
            return last;
        }
        last
    }

    async fn run_code_assist_probe(
        &self,
        vm: &Value,
        access_token: &str,
        unified: bool,
        auth_method: Option<&str>,
        need_quota_summary: bool,
    ) -> CodeAssistProbe {
        let mut out = CodeAssistProbe::default();
        if !valid_access_token(access_token) {
            out.error = Some(CodeAssistError {
                code: "gemini_oauth_required".into(),
                message: "invalid access token".into(),
            });
            out.reauth_required = true;
            return out;
        }
        let consumer =
            matches!(auth_method, None | Some("consumer") | Some("personal_consumer"));
        let unified_file = consumer && unified;
        let cli_identity = unified_file;
        let (primary_ua, metadata, consumer_track) = if cli_identity {
            (
                AGY_CONSUMER_USER_AGENT,
                json!({ "metadata": { "ideType": "ANTIGRAVITY" } }),
                true,
            )
        } else {
            (
                ANTIGRAVITY_USER_AGENT,
                json!({
                    "metadata": {
                        "ideName": "antigravity",
                        "ideType": "ANTIGRAVITY",
                        "ideVersion": ANTIGRAVITY_VERSION,
                        "platform": "LINUX_AMD64",
                        "pluginType": "GEMINI",
                    }
                }),
                false,
            )
        };
        let headers = code_assist_headers(access_token, primary_ua, consumer_track);
        let (assist_status, assist_data) = self.load_assist(vm, &headers, &metadata).await;
        if assist_status == 401 {
            out.reauth_required = true;
        }
        if assist_status == 200 && assist_data.is_object() {
            out.load_ok = true;
            let (project_id, plan, plan_id, credits) = parse_load_assist(&assist_data);
            out.project_id = project_id;
            out.plan = plan;
            out.plan_id = plan_id;
            out.credits = credits;
        } else {
            let code = if assist_status == 401 {
                "gemini_oauth_required"
            } else if assist_status == 429 {
                "gemini_usage_probe_failed"
            } else {
                "gemini_account_read_failed"
            };
            out.error = Some(CodeAssistError {
                code: code.into(),
                message: http_error_message("loadCodeAssist", assist_status, &assist_data),
            });
        }
        if assist_status == 200 {
            let models_res = self
                .fetch_available_models(vm, &headers, out.project_id.as_deref())
                .await;
            if models_res.status == 200 && models_res.data.is_object() {
                out.models_ok = true;
                let (models, quotas, catalog) = parse_available_models(&models_res.data);
                out.models = models;
                out.quotas = quotas;
                out.model_catalog = catalog;
            } else if out.error.is_none() {
                let code = if models_res.status == 429 {
                    "gemini_usage_probe_failed"
                } else {
                    "gemini_account_read_failed"
                };
                out.error = Some(CodeAssistError {
                    code: code.into(),
                    message: http_error_message(
                        "fetchAvailableModels",
                        models_res.status,
                        &models_res.data,
                    ),
                });
            }
            if need_quota_summary {
                if let Some(project) = out
                    .project_id
                    .as_deref()
                    .filter(|p| !p.is_empty())
                {
                    let summary = self
                        .fetch_quota_summary(vm, &headers, Some(project))
                        .await;
                    if summary.status == 200 && summary.data.is_object() {
                        out.summary_ok = true;
                        out.quota_groups = parse_quota_summary(&summary.data);
                    } else if out.error.is_none() {
                        out.error = Some(CodeAssistError {
                            code: "gemini_usage_probe_failed".into(),
                            message: http_error_message(
                                "retrieveUserQuotaSummary",
                                summary.status,
                                &summary.data,
                            ),
                        });
                    }
                }
            }
        }
        out
    }

    async fn run_userinfo(&self, vm: &Value, access_token: &str) -> Option<String> {
        if !valid_access_token(access_token) {
            return None;
        }
        let headers = vec![
            format!("Authorization: Bearer {access_token}"),
            format!("User-Agent: {NATIVE_OAUTH_USER_AGENT}"),
        ];
        let res = self
            .curl_json(vm, GOOGLE_USERINFO, &headers, None)
            .await;
        if res.status != 200 {
            return None;
        }
        let email = res.data.get("email").and_then(Value::as_str)?.trim();
        valid_email(email).then(|| email.to_owned())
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

    fn usage<'a>(&'a self, vm: &'a Value) -> BoxFut<'a, UsageProbe> {
        Box::pin(async move {
            let started = std::time::Instant::now();
            let mut last = self
                .run_agy(vm, &["usage", "--json"], USAGE_PROBE_TIMEOUT)
                .await;
            if matches!(&last, Err(e) if !signed_out(e) && unknown_usage_command(e)) {
                let left = USAGE_PROBE_TIMEOUT.saturating_sub(started.elapsed());
                if left >= Duration::from_secs(1) {
                    last = self
                        .run_agy(
                            vm,
                            &["-p", "/usage", "--output-format", "json", "--print-timeout", "12s"],
                            left,
                        )
                        .await;
                }
            }
            match last {
                Ok(text) => match parse_usage_output(&text, "") {
                    Ok(reading) => UsageProbe::Usage(reading),
                    Err(UsageParseError::SignedOut) => UsageProbe::SignedOut,
                    Err(UsageParseError::Failed(message)) => UsageProbe::Failed(message),
                },
                Err(e) if signed_out(&e) => UsageProbe::SignedOut,
                Err(e) => UsageProbe::Failed(clean_probe_message(&e, 240)),
            }
        })
    }

    fn code_assist_probe<'a>(
        &'a self,
        vm: &'a Value,
        access_token: &'a str,
        unified: bool,
        auth_method: Option<&'a str>,
    ) -> BoxFut<'a, CodeAssistProbe> {
        self.code_assist_probe_opts(vm, access_token, unified, auth_method, true)
    }

    fn code_assist_probe_opts<'a>(
        &'a self,
        vm: &'a Value,
        access_token: &'a str,
        unified: bool,
        auth_method: Option<&'a str>,
        need_quota_summary: bool,
    ) -> BoxFut<'a, CodeAssistProbe> {
        Box::pin(async move {
            self.run_code_assist_probe(
                vm,
                access_token,
                unified,
                auth_method,
                need_quota_summary,
            )
            .await
        })
    }

    fn userinfo<'a>(&'a self, vm: &'a Value, access_token: &'a str) -> BoxFut<'a, Option<String>> {
        Box::pin(async move { self.run_userinfo(vm, access_token).await })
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
    [
        "please sign in",
        "not signed in",
        "not logged in",
        "oauth required",
        "authentication required",
        "waiting for authentication",
        "please visit the url to log in",
        "reauthentication required",
        "not authenticated",
        "unauthenticated",
        "login required",
    ]
    .iter()
    .any(|s| e.contains(s))
}

fn unknown_usage_command(text: &str) -> bool {
    let e = text.to_ascii_lowercase();
    [
        "unknown subcommand",
        "unknown command",
        "unrecognized command",
        "unknown flag",
        "flags provided but not defined",
    ]
    .iter()
    .any(|s| e.contains(s))
}

static SECRET_REDACT: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(concat!(
        r"(?i)https?://[^\s/@]+:[^\s/@]+@",
        r"|socks5h?://[^\s/@]+:[^\s/@]+@",
        r"|\b(?:AIza[\w-]{35}|ya29\.[\w.-]+|eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+)\b",
        r"|1//[\w.-]+",
        r"|\bbearer[ \t]+[a-z0-9._~+/=-]+"
    ))
    .expect("static regex")
});

fn redact_secrets(s: &str) -> String {
    SECRET_REDACT.replace_all(s, "[redacted]").into_owned()
}

fn clean_probe_message(s: &str, max_chars: usize) -> String {
    let redacted = redact_secrets(s);
    let cleaned: String = redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let compact = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    compact.chars().take(max_chars).collect()
}

/// `timeout curl -K -` argv and its stdin config. Authorization headers and bodies live only in
/// the returned config string (stdin), never in argv or the environment.
fn build_curl_invocation(
    url: &str,
    headers: &[String],
    body: Option<&Value>,
) -> (Vec<String>, String) {
    let secs = CODE_ASSIST_TIMEOUT.as_secs().max(1).to_string();
    let argv: Vec<String> = [
        "timeout",
        "-k",
        "1",
        secs.as_str(),
        "curl",
        "-sS",
        "--max-time",
        secs.as_str(),
        "-w",
        "\n%{http_code}",
        "-K",
        "-",
        url,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    let mut config = String::new();
    for header in headers {
        config.push_str(&format!("header = \"{}\"\n", curl_config_escape(header)));
    }
    if let Some(body) = body {
        config.push_str("header = \"Content-Type: application/json\"\n");
        config.push_str(&format!(
            "data-raw = \"{}\"\n",
            curl_config_escape(&body.to_string())
        ));
    }
    (argv, config)
}

fn curl_config_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

static ACCESS_TOKEN_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^[A-Za-z0-9._~+/-]{1,4096}={0,2}$").expect("static regex"));
static MODEL_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^[a-z0-9][a-z0-9._-]{0,99}$").expect("static regex"));
static TIER_ID_RE: LazyLock<regex::Regex> =
    LazyLock::new(|| regex::Regex::new(r"^[a-z0-9][a-z0-9._-]{0,63}$").expect("static regex"));

fn valid_access_token(token: &str) -> bool {
    ACCESS_TOKEN_RE.is_match(token)
}

fn model_id_ok(id: &str) -> bool {
    MODEL_RE.is_match(id)
}

fn clamped_fraction(v: &Value) -> Option<f64> {
    if v.is_boolean() {
        return None;
    }
    let f = v.as_f64()?;
    f.is_finite().then(|| f.clamp(0.0, 1.0))
}

fn strict_fraction(v: &Value) -> Option<f64> {
    if v.is_boolean() {
        return None;
    }
    let f = v.as_f64()?;
    (f.is_finite() && (0.0..=1.0).contains(&f)).then_some(f)
}

fn clean_text_value(v: Option<&Value>, max_chars: usize) -> Option<String> {
    let raw = v?.as_str()?;
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let cleaned = redact_secrets(cleaned.trim());
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        return None;
    }
    Some(cleaned.chars().take(max_chars).collect())
}

fn normalize_reset_value(raw: Option<&Value>) -> Value {
    let Some(raw) = raw else {
        return Value::Null;
    };
    let Some(s) = raw.as_str() else {
        return Value::Null;
    };
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(64)
        .collect();
    let cleaned = redact_secrets(cleaned.trim());
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        return Value::Null;
    }
    match vm2_core::jscompat_local::time::date_parse(cleaned) {
        Some(ms) if ms <= 0.0 => Value::Null,
        _ => Value::from(cleaned.to_owned()),
    }
}

fn extract_last_json_object(text: &str) -> Option<Value> {
    if text.trim().is_empty() {
        return None;
    }
    for line in text.lines().rev() {
        let candidate = line.trim();
        if !candidate.starts_with('{') {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(candidate)
            && parsed.is_object()
        {
            return Some(parsed);
        }
    }
    let stripped = text.trim();
    if stripped.starts_with('{') && stripped.ends_with('}')
        && let Ok(parsed) = serde_json::from_str::<Value>(stripped)
        && parsed.is_object()
    {
        return Some(parsed);
    }
    None
}

#[derive(Clone, Debug, PartialEq)]
enum UsageParseError {
    SignedOut,
    Failed(String),
}

fn parse_usage_output(stdout_text: &str, stderr_text: &str) -> Result<UsageReading, UsageParseError> {
    let auth_text = format!("{stdout_text}\n{stderr_text}");
    let Some(payload) = extract_last_json_object(stdout_text) else {
        if signed_out(&auth_text) {
            return Err(UsageParseError::SignedOut);
        }
        return Err(UsageParseError::Failed(
            "The Gemini usage JSON contained no quota buckets.".into(),
        ));
    };
    let status = payload.get("status").and_then(Value::as_str).unwrap_or("");
    if status != "SUCCESS" {
        let err_field = payload.get("error").and_then(Value::as_str).unwrap_or("");
        let detail = format!("{err_field}\n{stderr_text}\n{stdout_text}");
        if signed_out(&detail) {
            return Err(UsageParseError::SignedOut);
        }
        let message = if err_field.trim().is_empty() {
            "Gemini usage probe failed".to_owned()
        } else {
            clean_probe_message(err_field, 256)
        };
        return Err(UsageParseError::Failed(message));
    }
    let command = payload.get("command");
    let data = command
        .and_then(|c| c.get("data"))
        .filter(|d| d.is_object())
        .or_else(|| payload.get("data").filter(|d| d.is_object()));
    let Some(data) = data else {
        return Err(UsageParseError::Failed(
            "The Gemini usage JSON contained no quota buckets.".into(),
        ));
    };
    let Some(groups) = data.get("groups").and_then(Value::as_array) else {
        return Err(UsageParseError::Failed(
            "The Gemini usage JSON contained no quota buckets.".into(),
        ));
    };
    normalize_usage_groups(groups)
}

fn normalize_usage_groups(groups: &[Value]) -> Result<UsageReading, UsageParseError> {
    let mut quota_groups: Vec<Value> = Vec::new();
    let mut usage_groups: Vec<Value> = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut saw_raw_bucket = false;
    for group in groups.iter().take(12) {
        let Some(g) = group.as_object() else {
            continue;
        };
        let name = clean_text_value(g.get("name"), 128)
            .unwrap_or_else(|| "Gemini".to_owned());
        let description = clean_text_value(g.get("description"), 512);
        let mut windows: Vec<Value> = Vec::new();
        let mut buckets_out: Vec<Value> = Vec::new();
        let mut seen_in_group: HashSet<String> = HashSet::new();
        if let Some(buckets) = g.get("buckets").and_then(Value::as_array) {
            for bucket in buckets.iter().take(8) {
                let Some(b) = bucket.as_object() else {
                    continue;
                };
                saw_raw_bucket = true;
                let Some(remaining) = b.get("remaining_fraction").and_then(clamped_fraction)
                else {
                    continue;
                };
                let Some(raw_id) = b.get("id").and_then(Value::as_str) else {
                    continue;
                };
                let id = raw_id.trim();
                if !model_id_ok(id) {
                    continue;
                }
                let raw_win = b
                    .get("window")
                    .or_else(|| b.get("period"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let period = match raw_win.as_str() {
                    "5h" | "hour" | "hourly" => "5h",
                    "weekly" | "week" => "weekly",
                    _ if id.ends_with("-5h") => "5h",
                    _ if id.ends_with("-weekly") => "weekly",
                    _ => continue,
                };
                let reset_at = normalize_reset_value(
                    b.get("reset_time").or_else(|| b.get("reset_at")),
                );
                let entry = json!({
                    "id": id,
                    "period": period,
                    "remaining_fraction": remaining,
                    "reset_at": reset_at,
                });
                if buckets_out.len() < 8 && seen_in_group.insert(id.to_owned()) {
                    buckets_out.push(entry.clone());
                }
                if windows.len() < 4 && !seen_ids.contains(id) {
                    seen_ids.insert(id.to_owned());
                    windows.push(entry);
                }
            }
        }
        let mut usage_group = Map::new();
        usage_group.insert("name".into(), Value::from(name.clone()));
        if let Some(desc) = description {
            usage_group.insert("description".into(), Value::from(desc));
        }
        usage_group.insert("buckets".into(), Value::Array(buckets_out));
        usage_groups.push(Value::Object(usage_group));
        if !windows.is_empty() {
            windows.sort_by(|a, b| {
                let ap = a.get("period").and_then(Value::as_str).unwrap_or("");
                let bp = b.get("period").and_then(Value::as_str).unwrap_or("");
                ap.cmp(bp)
            });
            let mut quota_group = Map::new();
            quota_group.insert("name".into(), Value::from(name));
            quota_group.insert("windows".into(), Value::Array(windows));
            quota_groups.push(Value::Object(quota_group));
        }
    }
    if usage_groups.is_empty() {
        return Err(UsageParseError::Failed(
            "The Gemini usage JSON contained no quota buckets.".into(),
        ));
    }
    if saw_raw_bucket && quota_groups.is_empty() {
        return Err(UsageParseError::Failed(
            "The Gemini usage JSON contained no quota buckets.".into(),
        ));
    }
    Ok(UsageReading {
        quota_groups,
        usage_groups,
    })
}

fn parse_quota_summary(data: &Value) -> Vec<Value> {
    let Some(groups) = data.get("groups").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for group in groups.iter().take(12) {
        let Some(g) = group.as_object() else {
            continue;
        };
        let Some(name) = clean_text_value(g.get("displayName"), 128) else {
            continue;
        };
        let Some(buckets) = g.get("buckets").and_then(Value::as_array) else {
            continue;
        };
        let mut windows = Vec::new();
        for bucket in buckets.iter().take(4) {
            let Some(b) = bucket.as_object() else {
                continue;
            };
            if b.get("disabled") == Some(&Value::Bool(true)) {
                continue;
            }
            let Some(id) = b.get("bucketId").and_then(Value::as_str) else {
                continue;
            };
            if !model_id_ok(id) || seen.contains(id) {
                continue;
            }
            let period = match b.get("window").and_then(Value::as_str) {
                Some("5h") => "5h",
                Some("weekly") => "weekly",
                _ => continue,
            };
            let remaining = match b.get("remainingFraction") {
                None | Some(Value::Null) => Value::Null,
                Some(v) => match strict_fraction(v) {
                    Some(f) => json!(f),
                    None => continue,
                },
            };
            seen.insert(id.to_owned());
            let mut w = Map::new();
            w.insert("id".into(), Value::from(id));
            w.insert("period".into(), Value::from(period));
            w.insert("remaining_fraction".into(), remaining);
            w.insert("reset_at".into(), normalize_reset_value(b.get("resetTime")));
            windows.push(Value::Object(w));
        }
        if !windows.is_empty() {
            windows.sort_by(|a, b| {
                let ap = a.get("period").and_then(Value::as_str).unwrap_or("");
                let bp = b.get("period").and_then(Value::as_str).unwrap_or("");
                ap.cmp(bp)
            });
            let mut group_obj = Map::new();
            group_obj.insert("name".into(), Value::from(name));
            group_obj.insert("windows".into(), Value::Array(windows));
            out.push(Value::Object(group_obj));
        }
    }
    out
}

fn classify_provider(model: &str, raw_provider: Option<&str>) -> &'static str {
    if let Some(raw) = raw_provider {
        match raw.trim().to_ascii_uppercase().as_str() {
            "MODEL_PROVIDER_GOOGLE" => return "google",
            "MODEL_PROVIDER_ANTHROPIC" => return "anthropic",
            "MODEL_PROVIDER_OPENAI" => return "openai",
            _ => {}
        }
    }
    let lower = model.to_ascii_lowercase();
    if lower.starts_with("claude-") {
        "anthropic"
    } else if lower.starts_with("gpt-")
        || lower.starts_with("o1")
        || lower.starts_with("o3")
        || lower.starts_with("o4")
        || lower.starts_with("chatgpt")
        || lower.starts_with("codex-")
    {
        "openai"
    } else {
        "google"
    }
}

fn classify_quota_group(model: &str, provider: &str) -> &'static str {
    if provider != "google" {
        return "3p";
    }
    if model.to_ascii_lowercase().contains("argon") {
        "gemini-argon-wtu"
    } else {
        "gemini"
    }
}

fn parse_available_models(data: &Value) -> (Vec<String>, Vec<Value>, Vec<Value>) {
    let Some(entries) = data.get("models").and_then(Value::as_object) else {
        return (Vec::new(), Vec::new(), Vec::new());
    };
    let mut names = Vec::new();
    let mut quotas = Vec::new();
    let mut catalog = Vec::new();
    for (model, info) in entries.iter().take(128) {
        if !model_id_ok(model) {
            continue;
        }
        let Some(info) = info.as_object() else {
            continue;
        };
        names.push(model.clone());
        if let Some(quota) = info.get("quotaInfo").and_then(Value::as_object)
            && let Some(remaining) = quota.get("remainingFraction").and_then(strict_fraction)
        {
            let mut row = Map::new();
            row.insert("model".into(), Value::from(model.as_str()));
            row.insert("remaining_fraction".into(), json!(remaining));
            row.insert(
                "reset_at".into(),
                normalize_reset_value(quota.get("resetTime")),
            );
            quotas.push(Value::Object(row));
        }
        let provider = classify_provider(
            model,
            info.get("modelProvider").and_then(Value::as_str),
        );
        catalog.push(json!({
            "id": model,
            "provider": provider,
            "quota_group": classify_quota_group(model, provider),
        }));
    }
    names.sort();
    quotas.sort_by(|a, b| {
        let am = a.get("model").and_then(Value::as_str).unwrap_or("");
        let bm = b.get("model").and_then(Value::as_str).unwrap_or("");
        am.cmp(bm)
    });
    catalog.sort_by(|a, b| {
        let ai = a.get("id").and_then(Value::as_str).unwrap_or("");
        let bi = b.get("id").and_then(Value::as_str).unwrap_or("");
        ai.cmp(bi)
    });
    (names, quotas, catalog)
}

fn merge_models(agy_models: &[String], fetched: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in agy_models.iter().chain(fetched.iter()) {
        let raw = raw.trim();
        let id = raw.strip_prefix("models/").unwrap_or(raw);
        let id = id.trim_end_matches(['.', '-']).to_ascii_lowercase();
        if model_id_ok(&id) && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

fn project_id_of(value: Option<&Value>) -> Option<String> {
    let raw = match value? {
        Value::Object(obj) => obj
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| obj.get("projectId").and_then(Value::as_str))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(""),
        Value::String(s) => s.as_str(),
        _ => return None,
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.eq_ignore_ascii_case("default-cli-project")
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn tier_name(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::Object(obj) => clean_text_value(obj.get("name"), 128)
            .or_else(|| clean_text_value(obj.get("id"), 128)),
        Value::String(s) => clean_text_value(Some(&Value::String(s.clone())), 128),
        _ => None,
    }
}

fn tier_id(value: Option<&Value>) -> Option<String> {
    let id = value?.as_object()?.get("id")?.as_str()?;
    TIER_ID_RE.is_match(id).then(|| id.to_owned())
}

fn parse_credits(list: &Value) -> Vec<Value> {
    let Some(entries) = list.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.iter().take(16) {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let Some(ty) = clean_text_value(obj.get("creditType"), 128) else {
            continue;
        };
        let Some(amount) = clean_text_value(obj.get("creditAmount"), 128) else {
            continue;
        };
        out.push(json!({ "type": ty, "amount": amount }));
    }
    out
}

/// Project a `loadCodeAssist` response into `(project_id, plan, plan_id, credits)`.
fn parse_load_assist(
    data: &Value,
) -> (Option<String>, Option<String>, Option<String>, Vec<Value>) {
    let project_id = project_id_of(data.get("cloudaicompanionProject"));
    let paid = data.get("paidTier");
    let current = data.get("currentTier");
    let plan = tier_name(paid).or_else(|| tier_name(current));
    let plan_id = tier_id(paid).or_else(|| tier_id(current));
    let credits = paid
        .and_then(|p| p.get("availableCredits"))
        .filter(|v| v.is_array())
        .or_else(|| {
            current
                .and_then(|c| c.get("availableCredits"))
                .filter(|v| v.is_array())
        });
    let credits = credits.map(parse_credits).unwrap_or_default();
    (project_id, plan, plan_id, credits)
}

fn code_assist_headers(access_token: &str, user_agent: &str, consumer_track: bool) -> Vec<String> {
    let mut headers = vec![
        format!("Authorization: Bearer {access_token}"),
        format!("User-Agent: {user_agent}"),
    ];
    if consumer_track {
        headers.push("X-Aicode-Account-Track: consumer".into());
    }
    if user_agent.contains("google-api-nodejs-client/") {
        headers.push(format!("X-Goog-Api-Client: {ANTIGRAVITY_API_CLIENT}"));
    }
    headers
}

fn is_proxy_edge_response(status: u16, data: &Value) -> bool {
    if !matches!(status, 401 | 403) {
        return false;
    }
    let Some(obj) = data.as_object() else {
        return false;
    };
    if obj.get("error").is_some_and(Value::is_object) {
        return false;
    }
    let Some(raw) = obj.get("_raw_error").and_then(Value::as_str) else {
        return false;
    };
    let lower = raw.to_ascii_lowercase();
    [
        "<html",
        "<!doctype",
        "uberproxy",
        "überproxy",
        "cloudflare",
        "cf-ray",
        "just a moment",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn http_error_message(step: &str, status: u16, data: &Value) -> String {
    let detail = data
        .pointer("/error/message")
        .and_then(Value::as_str)
        .or_else(|| data.get("_transport_error").and_then(Value::as_str))
        .map(|s| clean_probe_message(s, 160))
        .filter(|s| !s.is_empty());
    match detail {
        Some(detail) => clean_probe_message(&format!("{step} HTTP {status}: {detail}"), 240),
        None => format!("{step} HTTP {status}"),
    }
}

fn credential_access_token(doc: &Value) -> Option<&str> {
    let token = doc.get("token").filter(|t| t.is_object()).unwrap_or(doc);
    text(token, "access_token").or_else(|| text(doc, "access_token"))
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
    pub routing: Arc<dyn Fn() -> Value + Send + Sync>,
    pub health: Option<Arc<crate::cp_wire::telemetry::WorkerHealthCache>>,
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

/// What one full account probe (`agy models` + `agy usage` + Code Assist) found.
struct AccountProbe {
    models: Vec<String>,
    usage: UsageProbe,
    code_assist: Option<CodeAssistProbe>,
    email: Option<String>,
    signed_out: bool,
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

    /// Rewrite kernel.json and report changes that require a restart. The warm-session
    /// budget is derived from concurrency and can wait for the next natural start.
    fn write_config(&self, vm: &Value) -> Result<bool, String> {
        let js = from_serde(vm);
        let id = vm["id"].as_str().unwrap_or_default();
        let path = vm2_slot::naming::slot_paths(&self.root(), id, &js, &self.env).kernel_config;
        let before = restart_settings(&path);
        let routing_js = from_serde(&(self.routing)());
        vm2_slot::kernel_config::write_open_agy_kernel_config(
            &self.root(),
            &js,
            Some(&routing_js),
            &self.env,
        )?;
        Ok(before.is_none() || before != restart_settings(&path))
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

    /// Run `agy usage` + Code Assist after `agy models` has already freshened the credential.
    async fn probe_after_models(
        &self,
        vm: &Value,
        models_probe: Option<&ModelProbe>,
        email_hint: Option<String>,
    ) -> AccountProbe {
        let running = models_probe.is_some();
        let models_signed_out = matches!(models_probe, Some(ModelProbe::SignedOut));
        let usage = if !running || models_signed_out {
            if models_signed_out {
                UsageProbe::SignedOut
            } else {
                UsageProbe::Failed("slot not running".into())
            }
        } else {
            self.guest.usage(vm).await
        };
        let usage_signed_out = matches!(usage, UsageProbe::SignedOut);
        let signed_out = models_signed_out || usage_signed_out;
        let stored = self.stored(vm);
        let doc = stored.as_ref().map(|(_, doc)| doc);
        let access_token = if signed_out {
            None
        } else {
            doc.and_then(credential_access_token)
        };
        let unified = stored.as_ref().is_some_and(|(s, _)| s.unified);
        let auth_method = doc.and_then(|d| text(d, "auth_method"));
        let mut email = doc
            .and_then(credential_email)
            .or_else(|| email_hint.filter(|e| valid_email(e)));
        let mut code_assist = None;
        if running && !signed_out {
            if let Some(token) = access_token.filter(|t| valid_access_token(t)) {
                let need_summary = !matches!(
                    &usage,
                    UsageProbe::Usage(reading) if !reading.quota_groups.is_empty()
                );
                let probe = self
                    .guest
                    .code_assist_probe_opts(vm, token, unified, auth_method, need_summary)
                    .await;
                if email.is_none()
                    && let Some(found) = self.guest.userinfo(vm, token).await
                    && valid_email(&found)
                {
                    email = Some(found);
                }
                code_assist = Some(probe);
            }
        }
        let agy_models: Vec<String> = match models_probe {
            Some(ModelProbe::Models(models)) => models.clone(),
            _ => Vec::new(),
        };
        let fetched_models: Vec<String> = code_assist
            .as_ref()
            .map(|probe| probe.models.clone())
            .unwrap_or_default();
        let models = if signed_out {
            Vec::new()
        } else {
            merge_models(&agy_models, &fetched_models)
        };
        AccountProbe {
            models,
            usage,
            code_assist,
            email,
            signed_out,
        }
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
        let account_probe = if running {
            Some(
                self.probe_after_models(
                    &vm,
                    probe.as_ref(),
                    incoming.email.clone(),
                )
                .await,
            )
        } else {
            None
        };
        let models = account_probe
            .as_ref()
            .map(|p| p.models.clone())
            .unwrap_or_default();
        if matches!(&probe, Some(ModelProbe::SignedOut)) {
            last_error = Some("agy 未接受该凭据，请重新授权".to_owned());
        } else if let Some(ModelProbe::Failed(error)) = &probe {
            tracing::warn!(vm = %id, %error, "Open AGY model probe failed after a sign-in");
        }
        let signed_out = account_probe.as_ref().is_some_and(|p| p.signed_out);
        if signed_out && last_error.is_none() {
            last_error = Some("Google 授权已失效，请重新授权".to_owned());
        }
        // `agy` may just have refreshed the token and written the account next to it.
        let stored = self.stored(&vm).map(|(_, doc)| doc);
        let project_id = account_probe
            .as_ref()
            .and_then(|p| p.code_assist.as_ref())
            .and_then(|ca| ca.project_id.clone())
            .or_else(|| self.cached_project_id(&vm))
            .or_else(|| {
                stored
                    .as_ref()
                    .and_then(|d| text(d, "project_id"))
                    .or_else(|| text(&incoming.doc, "project_id"))
                    .map(str::to_owned)
            });
        let email = account_probe
            .as_ref()
            .and_then(|p| p.email.clone())
            .or_else(|| stored.as_ref().and_then(credential_email))
            .or(incoming.email);
        let usable = stored.is_some_and(|doc| {
            has_token(&doc, "access_token") || has_token(&doc, "refresh_token")
        });
        if !usable && last_error.is_none() {
            last_error = Some("凭据缺少可用的 OAuth token，请重新授权".to_owned());
        }
        let now = (self.now_ms)();
        let routing_doc = (self.routing)();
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
                let authorized_at = vm2_slot::util::iso_from_ms(now);
                agy.set("authorized_at", authorized_at.as_str());
                set_account(record, agy, email.as_deref());
                if let Some(probe) = &account_probe {
                    apply_probe(
                        agy,
                        now,
                        swapped || probe.signed_out,
                        &probe.models,
                        swapped,
                        &probe.usage,
                        probe.code_assist.as_ref(),
                    );
                } else if swapped {
                    clear_quota_profile(agy);
                    set_models(agy, &models, true);
                } else {
                    set_models(agy, &models, false);
                }
                if !account_probe.as_ref().is_some_and(|p| p.signed_out)
                    && let Some(pid) = project_id.as_deref()
                {
                    let current = agy
                        .get("project_id")
                        .and_then(JsValue::as_str)
                        .unwrap_or("")
                        .trim();
                    if current.is_empty() {
                        agy.set("project_id", pid);
                    }
                }
                sync_inherited_policy(&routing_doc, record, agy);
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
                clear_quota_profile(agy);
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
        let account_probe = if running {
            Some(self.probe_after_models(&vm, probe.as_ref(), None).await)
        } else {
            None
        };
        let signed_out = probe == Some(ModelProbe::SignedOut)
            || account_probe.as_ref().is_some_and(|p| p.signed_out);
        let (models, last_error) = if signed_out {
            (
                Vec::new(),
                Some("Google 授权已失效，请重新授权".to_string()),
            )
        } else {
            let models = account_probe
                .as_ref()
                .map(|p| p.models.clone())
                .unwrap_or_default();
            let last_error = match &probe {
                Some(ModelProbe::Failed(error)) => Some(error.clone()),
                _ => None,
            };
            (models, last_error)
        };
        let email = account_probe
            .as_ref()
            .and_then(|p| p.email.clone())
            .or_else(|| self.stored(&vm).and_then(|(_, doc)| credential_email(&doc)));
        let project_id = account_probe
            .as_ref()
            .and_then(|p| p.code_assist.as_ref())
            .and_then(|ca| ca.project_id.clone())
            .or_else(|| self.cached_project_id(&vm));
        let routing_doc = (self.routing)();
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
                if let Some(account_probe) = &account_probe {
                    apply_probe(
                        agy,
                        now,
                        signed_out,
                        &models,
                        false,
                        &account_probe.usage,
                        account_probe.code_assist.as_ref(),
                    );
                }
                if !signed_out
                    && let Some(pid) = project_id.as_deref()
                {
                    let current = agy
                        .get("project_id")
                        .and_then(JsValue::as_str)
                        .unwrap_or("")
                        .trim();
                    if current.is_empty() {
                        agy.set("project_id", pid);
                    }
                }
                if account_probe.is_none() {
                    set_models(agy, &models, false);
                }
                sync_inherited_policy(&routing_doc, record, agy);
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
        let restart_required = self
            .write_config(&vm)
            .map_err(|e| CredError::new(500, "open_agy_config_failed", e))?;
        if !running || signed_out {
            return Ok(account(vm, false));
        }
        let health = self.guest.health(&vm).await;
        let up = vm2_hostports::kernel::runtime_ready(&health, false);
        // New settings can wait for the next start; neither active turns nor parked tool
        // continuations can survive a kernel restart.
        let busy = kernel_pool_busy(&health);
        let vm = if !up || (restart_required && !busy) {
            self.start_kernel(id, vm).await?
        } else {
            if let Err(error) = reconcile_kernel_concurrency(
                &self.project_root,
                &vm,
                Some(&health),
                self.health.as_deref(),
            )
            .await
            {
                tracing::warn!(vm = %id, %error, "could not reconcile Open AGY concurrency after refresh");
            }
            self.patch(id, |_, agy| agy.set("runtime_ready", true))
                .await?
        };
        Ok(account(vm, false))
    }

    /// Quota probes also repair old kernel limits and retry unsuccessful live scales.
    pub async fn probe_quota(&self, vm_id: &str) -> Result<Account, CredError> {
        let (cx, id) = (self.clone(), vm_id.to_owned());
        self.on_queue(vm_id, async move { cx.probe_quota_locked(&id).await })
            .await
    }

    async fn probe_quota_locked(&self, id: &str) -> Result<Account, CredError> {
        let vm = self.read(id)?;
        if self.stored(&vm).is_none() || !self.guest.running(&vm).await {
            return Ok(account(vm, false));
        }
        let now = (self.now_ms)();
        let models_probe = self.guest.models(&vm).await;
        let probe = self
            .probe_after_models(&vm, Some(&models_probe), None)
            .await;
        let email = probe.email.clone();
        let routing_doc = (self.routing)();
        let vm = self
            .patch(id, |record, agy| {
                if let Some(found) = email.as_deref() {
                    let current = agy
                        .get("email")
                        .and_then(JsValue::as_str)
                        .unwrap_or("")
                        .trim();
                    if current.is_empty() && valid_email(found) {
                        set_account(record, agy, Some(found));
                    }
                }
                apply_probe(
                    agy,
                    now,
                    false,
                    &probe.models,
                    false,
                    &probe.usage,
                    probe.code_assist.as_ref(),
                );
                sync_inherited_policy(&routing_doc, record, agy);
            })
            .await?;
        // Avoid projecting unrelated account/proxy changes on a routine poll. A mismatched
        // file can also come from a pre-upgrade slot whose plan was already known.
        let paths = vm2_kernelops::health::kernel_paths(&vm2_kernelops::health::KernelExec::new(
            &self.project_root,
            &vm,
        ));
        let target = vm2_core::routing::capacity::Capacity::resolve_gemini(&routing_doc, &vm)
            .gemini_kernel_max_concurrency();
        if configured_limit(&paths) != Some(target.into())
            && let Err(error) = self.write_config(&vm)
        {
            tracing::warn!(vm = %id, %error, "could not write Open AGY kernel.json after quota probe");
        } else if let Err(error) =
            reconcile_kernel_concurrency(&self.project_root, &vm, None, self.health.as_deref())
                .await
        {
            tracing::warn!(vm = %id, %error, "could not reconcile Open AGY concurrency after quota probe");
        }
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

fn restart_settings(path: &str) -> Option<Value> {
    let mut value: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    value
        .as_object_mut()?
        .remove("max_live_acp_sessions_per_account");
    value
        .pointer_mut("/accounts/0")?
        .as_object_mut()?
        .remove("max_concurrency");
    Some(value)
}

fn configured_limit(paths: &vm2_kernelops::health::KernelPaths) -> Option<u64> {
    let bytes = std::fs::read(paths.config_path.as_ref()?).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    value
        .pointer("/accounts/0/max_concurrency")?
        .as_u64()
        .filter(|n| (1..=64).contains(n))
}

fn confirmed_limit(
    paths: &vm2_kernelops::health::KernelPaths,
    vm: &Value,
    live: Option<&Value>,
    cache: Option<&super::telemetry::WorkerHealthCache>,
) -> Option<u64> {
    if !paths.socket_path.as_ref()?.exists() {
        return None;
    }
    let cached;
    let health = match live {
        Some(health) => health,
        None => {
            cached = cache?.get(vm["id"].as_str()?)?;
            if vm2_jscompat::time::now_millis() - cached.at_ms
                > crate::wiring::DOCKER_GEMINI_HEALTH_MAX_AGE_MS
                || cached.value["ok"] != true
                || cached.value["ready"] == false
            {
                return None;
            }
            &cached.value
        }
    };
    health.pointer("/pool/max_concurrency")?.as_u64()
}

/// Preview includes outdated files and unconfirmed live limits. Before sign-in,
/// a running container only needs a live update if a kernel is listening.
pub(super) async fn kernel_needs_sync(
    root: &Path,
    vm: &Value,
    target: u64,
    cache: &super::telemetry::WorkerHealthCache,
) -> bool {
    let paths =
        vm2_kernelops::health::kernel_paths(&vm2_kernelops::health::KernelExec::new(root, vm));
    if configured_limit(&paths) != Some(target) {
        return true;
    }
    if vm["status"] != "running" || confirmed_limit(&paths, vm, None, Some(cache)) == Some(target) {
        return false;
    }
    if auth_state(vm) == "authorized" {
        return true;
    }
    // A running container can be waiting for sign-in. A leftover socket file alone
    // does not mean a kernel is listening and needs a live update.
    let Some(socket) = paths.socket_path.filter(|p| p.exists()) else {
        return false;
    };
    matches!(
        tokio::time::timeout(
            Duration::from_millis(100),
            tokio::net::UnixStream::connect(socket)
        )
        .await,
        Ok(Ok(_))
    )
}

/// A fresh live answer takes precedence over the cached probe, including when a
/// kernel has just started and the persisted slot status still says stopped.
pub(super) async fn reconcile_kernel_concurrency(
    root: &Path,
    vm: &Value,
    live: Option<&Value>,
    cache: Option<&super::telemetry::WorkerHealthCache>,
) -> Result<(), String> {
    if live.is_none() && vm["status"] != "running" {
        return Ok(());
    }
    let paths =
        vm2_kernelops::health::kernel_paths(&vm2_kernelops::health::KernelExec::new(root, vm));
    let target = configured_limit(&paths).ok_or("missing valid max_concurrency in kernel.json")?;
    let confirmed = confirmed_limit(&paths, vm, live, cache);
    if live.is_some()
        && let (Some(cache), Some(id)) = (cache, vm["id"].as_str())
    {
        // A stale cache claiming the target must not suppress retries after a failed /scale.
        if let Some(limit) = confirmed {
            cache.update_open_agy_max_concurrency(id, limit);
        } else {
            cache.forget(id);
        }
    }
    if confirmed == Some(target) {
        return Ok(());
    }
    let mut running;
    let vm = if vm["status"] == "running" {
        vm
    } else {
        running = vm.clone();
        running["status"] = json!("running");
        &running
    };
    match scale_kernel_and_refresh_health(root, vm, cache).await? {
        Some(actual) if actual == target => Ok(()),
        Some(actual) => Err(format!("kernel applied {actual}, expected {target}")),
        // Until sign-in starts the kernel, the validated file is the effective configuration.
        None if auth_state(vm) != "authorized" => Ok(()),
        None => Err("Open AGY kernel socket is not ready".into()),
    }
}

/// Tell a running kernel its new concurrency, so a limit change does not cut the turns in
/// progress. A kernel that is down reads kernel.json when it starts.
///
/// Returns `Ok(None)` when the slot is stopped or has no running kernel socket; `Ok(Some(applied))`
/// when the kernel confirmed the new concurrency; `Err` when a running kernel could not be scaled.
pub async fn scale_kernel(project_root: &Path, vm: &Value) -> Result<Option<u64>, String> {
    if vm.get("status").and_then(Value::as_str) != Some("running") {
        return Ok(None);
    }
    let exec = vm2_kernelops::health::KernelExec::new(project_root, vm);
    let paths = vm2_kernelops::health::kernel_paths(&exec);
    let Some(socket) = paths.socket_path.as_ref().filter(|s| s.exists()) else {
        return Ok(None);
    };
    let Some(limit) = configured_limit(&paths) else {
        return Err("missing valid max_concurrency in kernel.json".to_owned());
    };
    let token = paths
        .token_path
        .and_then(|p| std::fs::read_to_string(p).ok())
        .unwrap_or_default();
    let id = vm["id"].as_str().unwrap_or_default();
    let step = Some(Duration::from_secs(2));
    let mut resp = match vm2_sched_helpers::dataplane::uds::KernelClient::default()
        .request(
            socket,
            http::Method::POST,
            &format!("/internal/v1/accounts/{id}/scale"),
            &[("x-kin-internal-token", token.trim().to_owned())],
            json!({ "max_concurrency": limit }).to_string().into(),
            step,
            step,
        )
        .await
    {
        Ok(resp) => resp,
        Err(error) => {
            if auth_state(vm) != "authorized"
                && error.kind == vm2_sched_helpers::dataplane::uds::TransportKind::Connect
            {
                return Ok(None);
            }
            return Err(format!("scale request failed: {error}"));
        }
    };
    let body_bytes = resp
        .body
        .collect(64 * 1024)
        .await
        .map_err(|error| format!("scale response read failed: {error}"))?;
    if !resp.status.is_success() {
        return Err(format!(
            "scale HTTP {}: {}",
            resp.status.as_u16(),
            String::from_utf8_lossy(&body_bytes)
        ));
    }
    let body: Value = serde_json::from_slice(&body_bytes)
        .map_err(|error| format!("scale response invalid json: {error}"))?;
    if body.get("ok") != Some(&Value::Bool(true)) {
        return Err(format!("scale rejected: {body}"));
    }
    let applied = body
        .get("max_concurrency")
        .and_then(Value::as_u64)
        .ok_or("scale did not confirm max_concurrency")?;
    Ok(Some(applied))
}

/// Live-scale a running Docker Open AGY kernel and immediately mirror the applied limit into the
/// control-plane [`WorkerHealthCache`] so the next telemetry tick updates `effective_max_concurrency`.
pub async fn scale_kernel_and_refresh_health(
    project_root: &Path,
    vm: &Value,
    health: Option<&crate::cp_wire::telemetry::WorkerHealthCache>,
) -> Result<Option<u64>, String> {
    let applied = scale_kernel(project_root, vm).await?;
    if let (Some(limit), Some(cache), Some(id)) =
        (applied, health, vm.get("id").and_then(Value::as_str))
    {
        cache.update_open_agy_max_concurrency(id, limit);
    }
    Ok(applied)
}

/// Keep inherited `policy.maxConcurrency` / `maxSessions` aligned with the slot's detected plan.
pub(super) fn sync_inherited_policy(
    routing: &Value,
    record: &mut JsObject,
    agy: &JsObject,
) -> bool {
    let mut probe = to_serde(&JsValue::Object(record.clone()));
    probe["open_agy"] = to_serde(&JsValue::Object(agy.clone()));
    let limits = vm2_core::routing::capacity::Capacity::resolve_gemini(routing, &probe);
    let mut policy = record
        .get("policy")
        .and_then(JsValue::as_object)
        .cloned()
        .unwrap_or_default();
    let mut changed = false;
    if limits.concurrency.is_none() {
        let next = from_serde(&limits.defaults["max_concurrency"]);
        if policy.get("maxConcurrency") != Some(&next)
            || policy.get("concurrencyOverride") != Some(&JsValue::Bool(false))
        {
            policy.set("maxConcurrency", next);
            policy.set("concurrencyOverride", false);
            changed = true;
        }
    }
    if limits.sessions.is_none() {
        let next = from_serde(&limits.defaults["max_sessions"]);
        if policy.get("maxSessions") != Some(&next)
            || policy.get("sessionsOverride") != Some(&JsValue::Bool(false))
        {
            policy.set("maxSessions", next);
            policy.set("sessionsOverride", false);
            changed = true;
        }
    }
    if changed {
        record.set("policy", policy);
    }
    changed
}

fn set_account(record: &mut JsObject, agy: &mut JsObject, email: Option<&str>) {
    let email = email.map_or(JsValue::Null, JsValue::from);
    agy.set("email", email.clone());
    agy.set("principal_email", email.clone());
    record.set("email", email);
    record.set("has_token", true);
}

/// Every quota/profile field a credential swap, sign-out or clear must drop.
fn clear_quota_profile(agy: &mut JsObject) {
    for key in [
        "plan",
        "plan_id",
        "project_id",
        "credits",
        "model_catalog",
        "quotas",
        "quota_groups",
        "usage_groups",
        "usage_source",
        "usage_probed_at",
        "usage_probe_error",
        "data_at",
    ] {
        agy.set(key, JsValue::Null);
    }
}

fn set_array(agy: &mut JsObject, key: &str, items: &[Value]) {
    agy.set(
        key,
        JsValue::Array(items.iter().map(from_serde).collect()),
    );
}

/// Merge a successful `agy usage` read and Code Assist results into `open_agy`.
///
/// Transient failures keep the existing `quotas` / `quota_groups` / `plan` / `credits` and only
/// record `usage_probe_error`; `reset_quota` (swap or sign-out) clears them first.
fn apply_probe(
    agy: &mut JsObject,
    now: i64,
    reset_quota: bool,
    models: &[String],
    models_reset: bool,
    usage: &UsageProbe,
    code_assist: Option<&CodeAssistProbe>,
) {
    if reset_quota {
        clear_quota_profile(agy);
    }
    set_models(agy, models, models_reset);
    let mut data_updated = false;
    let mut agy_groups_present = false;
    let mut probe_error: Option<CodeAssistError> = None;
    match usage {
        UsageProbe::Usage(reading) => {
            agy_groups_present = !reading.quota_groups.is_empty();
            if !reading.usage_groups.is_empty() {
                set_array(agy, "usage_groups", &reading.usage_groups);
            }
            if agy_groups_present {
                set_array(agy, "quota_groups", &reading.quota_groups);
            } else if !reading.usage_groups.is_empty() {
                // An unprobeable account (Business/Workspace) still has usage groups; drop any
                // previous windows so the shared group summary is not stale.
                set_array(agy, "quota_groups", &[]);
            }
            if agy_groups_present || !reading.usage_groups.is_empty() {
                agy.set("usage_source", "agy_usage");
                let iso = vm2_slot::util::iso_from_ms(now);
                agy.set("usage_probed_at", iso.as_str());
                data_updated = true;
            }
            agy.set("usage_probe_error", JsValue::Null);
        }
        UsageProbe::SignedOut => {
            probe_error = Some(CodeAssistError {
                code: "gemini_oauth_required".into(),
                message: "Google 授权已失效，请重新授权".into(),
            });
        }
        UsageProbe::Failed(message) => {
            probe_error = Some(CodeAssistError {
                code: "gemini_usage_probe_failed".into(),
                message: message.clone(),
            });
        }
    }
    if let Some(ca) = code_assist {
        if ca.load_ok {
            data_updated = true;
            if let Some(pid) = ca.project_id.as_deref() {
                agy.set("project_id", pid);
            }
            if let Some(plan) = ca.plan.as_deref() {
                agy.set("plan", plan);
            }
            if let Some(plan_id) = ca.plan_id.as_deref() {
                agy.set("plan_id", plan_id);
            }
            if !ca.credits.is_empty() {
                set_array(agy, "credits", &ca.credits);
            }
        }
        if ca.models_ok {
            data_updated = true;
            set_array(agy, "quotas", &ca.quotas);
            if !ca.model_catalog.is_empty() {
                set_array(agy, "model_catalog", &ca.model_catalog);
            }
        }
        if ca.summary_ok && !ca.quota_groups.is_empty() && !agy_groups_present {
            set_array(agy, "quota_groups", &ca.quota_groups);
            data_updated = true;
        }
        if ca.reauth_required && probe_error.is_none() {
            probe_error = Some(CodeAssistError {
                code: "gemini_oauth_required".into(),
                message: "Google 授权已失效，请重新授权".into(),
            });
        }
        if let Some(err) = &ca.error
            && probe_error.is_none()
        {
            probe_error = Some(err.clone());
        }
    }
    if data_updated {
        let iso = vm2_slot::util::iso_from_ms(now);
        agy.set("data_at", iso.as_str());
    }
    if let Some(err) = probe_error {
        let iso = vm2_slot::util::iso_from_ms(now);
        let mut obj = JsObject::new();
        obj.set("code", err.code.as_str());
        let message = clean_probe_message(&err.message, 240);
        obj.set("message", message.as_str());
        obj.set("at", iso.as_str());
        agy.set("usage_probe_error", JsValue::Object(obj));
    }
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
    let error = error
        .map(|e| clean_probe_message(e, 600))
        .filter(|e| !e.is_empty());
    agy.set("last_error", error.map_or(JsValue::Null, JsValue::from));
}

fn kernel_pool_busy(health: &Value) -> bool {
    ["/pool/active_slots", "/pool/parked_continuations"]
        .into_iter()
        .any(|ptr| {
            health
                .pointer(ptr)
                .and_then(Value::as_u64)
                .is_some_and(|n| n > 0)
        })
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
pub(super) mod scale_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    pub fn health(limit: u64) -> Value {
        json!({"ok":true,"ready":true,"engine":"open_agy","pool":{"max_concurrency":limit,"active_slots":0}})
    }
    struct Guest(Arc<AtomicUsize>);
    impl SlotGuest for Guest {
        fn running<'a>(&'a self, _: &'a Value) -> BoxFut<'a, bool> {
            Box::pin(async { true })
        }
        fn models<'a>(&'a self, _: &'a Value) -> BoxFut<'a, ModelProbe> {
            Box::pin(async { ModelProbe::Models(vec!["gemini-3-pro".into()]) })
        }
        fn stop_kernel<'a>(&'a self, _: &'a Value) -> BoxFut<'a, Result<(), String>> {
            unreachable!()
        }
        fn health<'a>(&'a self, _: &'a Value) -> BoxFut<'a, Value> {
            Box::pin(async { health(2) })
        }
        fn restart_kernel<'a>(&'a self, _: &'a Value) -> BoxFut<'a, Value> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { json!({"ok":true}) })
        }
        fn code_assist_probe<'a>(
            &'a self,
            _: &'a Value,
            _: &'a str,
            _: bool,
            _: Option<&'a str>,
        ) -> BoxFut<'a, CodeAssistProbe> {
            Box::pin(async {
                CodeAssistProbe {
                    plan_id: Some("g1-pro-tier".into()),
                    load_ok: true,
                    ..Default::default()
                }
            })
        }
    }
    pub struct Fixture {
        pub cx: DockerGemini,
        pub vm: Value,
        pub config: PathBuf,
        restarts: Arc<AtomicUsize>,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.cx.project_root);
        }
    }
    impl Fixture {
        pub fn new(custom: bool) -> Self {
            Self::with_auth(custom, "authorized")
        }
        pub fn with_auth(custom: bool, auth: &str) -> Self {
            // macOS limits a UDS path to 104 bytes.
            let root =
                Path::new("/tmp").join(format!("agy-{}", vm2_slot::util::random_hex(8).unwrap()));
            std::fs::create_dir_all(root.join("vms/vm-7/run")).unwrap();
            let vm = json!({"id":"vm-7","platform":"google","runtime":{"type":"docker"},"status":"running",
                "open_agy":{"auth_state":auth,"plan_id":"g1-pro-tier"},
                "policy":{"maxConcurrency":9,"maxSessions":11,"concurrencyOverride":custom,"sessionsOverride":custom}});
            std::fs::write(root.join("vms/vm-7.json"), vm.to_string()).unwrap();
            let mut table = vm2_core::routing::capacity::STANDARD.clone();
            table["gemini_pro"]["max_concurrency"] = json!(9);
            table["gemini_pro"]["max_sessions"] = json!(11);
            table["gemini_pro"]["sticky_overflow"] = json!(3);
            let routing = json!({"capacity_defaults":table});
            let restarts = Arc::new(AtomicUsize::new(0));
            let cx = DockerGemini {
                lifecycle: crate::codex_supervisor::test_slot_lifecycle(&root),
                guest: Arc::new(Guest(restarts.clone())),
                project_root: root.clone(),
                env: SlotEnv::empty(),
                routing: Arc::new(move || routing.clone()),
                health: Some(Arc::default()),
                on_resync: Arc::new(|_| {}),
                now_ms: Arc::new(|| vm2_jscompat::time::now_millis() as i64),
            };
            if auth == "authorized" {
                write_credential(
                    &cx.root(),
                    &from_serde(&vm),
                    &cx.env,
                    false,
                    &json!({"token":{"access_token":"test-only"}}).to_string(),
                )
                .unwrap();
            }
            cx.write_config(&vm).unwrap();
            let now = vm2_jscompat::time::now_millis();
            cx.health.as_ref().unwrap().record(
                "vm-7",
                vm2_schedcfg::gate::DataPath::Local,
                health(2),
                now,
                now,
                3000,
                15000.0,
            );
            Self {
                cx,
                vm,
                config: root.join("vms/vm-7/run/kernel.json"),
                restarts,
            }
        }
        pub fn config_json(&self) -> Value {
            serde_json::from_slice(&std::fs::read(&self.config).unwrap()).unwrap()
        }
        pub fn serve(&self, limit: u64, fail_first: bool) -> tokio::task::JoinHandle<()> {
            let listener = UnixListener::bind(self.config.with_file_name("kernel.sock")).unwrap();
            tokio::spawn(async move {
                for attempt in 0..=usize::from(fail_first) {
                    let (mut socket, _) =
                        tokio::time::timeout(Duration::from_secs(5), listener.accept())
                            .await
                            .expect("expected /scale")
                            .unwrap();
                    let mut req = String::new();
                    let mut buf = [0; 4096];
                    while !req.ends_with('}') {
                        let n = socket.read(&mut buf).await.unwrap();
                        assert!(n > 0);
                        req.push_str(&String::from_utf8_lossy(&buf[..n]));
                    }
                    assert!(req.contains("POST /internal/v1/accounts/vm-7/scale "));
                    assert!(
                        req.ends_with(&json!({"max_concurrency":limit}).to_string()),
                        "{req}"
                    );
                    let status = if attempt == 0 && fail_first {
                        "500 Failed"
                    } else {
                        "200 OK"
                    };
                    let body = json!({"ok":true,"max_concurrency":limit}).to_string();
                    let response = format!(
                        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    socket.write_all(response.as_bytes()).await.unwrap();
                }
            })
        }
    }

    #[tokio::test]
    async fn missing_or_stale_socket_is_optional_only_before_sign_in() {
        for auth in ["unverified", "authorized"] {
            let f = Fixture::with_auth(false, auth);
            let root = &f.cx.project_root;
            let cache = f.cx.health.as_deref().unwrap();
            for stale in [false, true] {
                if stale {
                    let listener =
                        UnixListener::bind(f.config.with_file_name("kernel.sock")).unwrap();
                    assert!(kernel_needs_sync(root, &f.vm, 12, cache).await);
                    drop(listener);
                }
                assert_eq!(
                    kernel_needs_sync(root, &f.vm, 12, cache).await,
                    auth == "authorized",
                );
                assert!(kernel_needs_sync(root, &f.vm, 14, cache).await);
                let result = reconcile_kernel_concurrency(root, &f.vm, None, Some(cache)).await;
                assert_eq!(
                    result.is_ok(),
                    auth == "unverified",
                    "{auth} {stale} {result:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn unverified_slot_with_a_live_kernel_still_checks_scale_responses() {
        let f = Fixture::with_auth(false, "unverified");
        let root = &f.cx.project_root;
        let cache = f.cx.health.as_deref().unwrap();
        let server = f.serve(12, true);
        let error = reconcile_kernel_concurrency(root, &f.vm, None, Some(cache))
            .await
            .unwrap_err();
        assert!(error.contains("scale HTTP 500"), "{error}");
        reconcile_kernel_concurrency(root, &f.vm, None, Some(cache))
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(
            cache.get("vm-7").unwrap().value["pool"]["max_concurrency"],
            12
        );
    }

    #[tokio::test]
    async fn quota_probe_detects_plan_change_and_projects_new_limit() {
        let f = Fixture::new(false);
        let starter =
            f.cx.patch("vm-7", |_, agy| {
                agy.remove("plan_id");
            })
            .await
            .unwrap();
        f.cx.write_config(&starter).unwrap();
        assert_ne!(f.config_json()["accounts"][0]["max_concurrency"], 12);
        let server = f.serve(12, false);
        let account = f.cx.probe_quota("vm-7").await.unwrap();
        assert_eq!(account.vm["open_agy"]["plan_id"], "g1-pro-tier");
        assert_eq!(account.vm["policy"]["maxConcurrency"], 9);
        assert_eq!(account.vm["policy"]["maxSessions"], 11);
        assert_eq!(f.config_json()["accounts"][0]["max_concurrency"], 12);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn quota_probe_retries_scale_without_plan_or_file_changes() {
        let f = Fixture::new(false);
        let before = f.config_json();
        let server = f.serve(12, true);
        let cache = f.cx.health.as_deref().unwrap();
        for expected in [2, 12] {
            f.cx.probe_quota("vm-7").await.unwrap();
            assert_eq!(
                cache.get("vm-7").unwrap().value["pool"]["max_concurrency"],
                expected
            );
            assert_eq!(f.config_json(), before);
        }
        server.await.unwrap();
        // A third /scale would fail now that the listener is gone.
        reconcile_kernel_concurrency(&f.cx.project_root, &f.vm, None, Some(cache))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn idle_refresh_live_scales_only_concurrency_and_restarts_for_sensitive_changes() {
        let f = Fixture::new(false);
        let mut old = f.config_json();
        old["accounts"][0]["max_concurrency"] = json!(2);
        old["max_live_acp_sessions_per_account"] = json!(2);
        std::fs::write(&f.config, old.to_string()).unwrap();
        let server = f.serve(12, false);
        f.cx.refresh("vm-7").await.unwrap();
        assert_eq!(f.restarts.load(Ordering::SeqCst), 0);
        server.await.unwrap();
        old["accounts"][0]["account_id"] = json!("stale");
        std::fs::write(&f.config, old.to_string()).unwrap();
        f.cx.refresh("vm-7").await.unwrap();
        assert_eq!(f.restarts.load(Ordering::SeqCst), 1);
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

    #[test]
    fn agy_usage_json_normalizes_windows_and_caps_groups() {
        let payload = json!({
            "status": "SUCCESS",
            "command": {
                "name": "usage",
                "data": {
                    "groups": [{
                        "name": "Gemini",
                        "description": "shared",
                        "buckets": [
                            {"id": "gemini-5h", "window": "hourly", "remaining_fraction": 1.4,
                             "reset_time": "2030-01-01T00:00:00Z"},
                            {"id": "gemini-weekly", "window": "week", "remaining_fraction": -0.2,
                             "reset_time": "1970-01-01T00:00:00Z"},
                            {"id": "claude-5h", "window": "5h", "remaining_fraction": 0.5,
                             "reset_time": "2031-01-01T00:00:00Z"},
                            {"id": "gemini-5h", "window": "5h", "remaining_fraction": 0.1,
                             "reset_time": null},
                            {"id": "bad id", "window": "5h", "remaining_fraction": 0.2},
                            {"id": "unknown-extra", "window": "daily", "remaining_fraction": 0.2}
                        ]
                    }],
                }
            }
        });
        let reading = parse_usage_output(&payload.to_string(), "").expect("usage parses");
        assert_eq!(reading.usage_groups.len(), 1);
        assert_eq!(reading.usage_groups[0]["name"], "Gemini");
        assert_eq!(reading.usage_groups[0]["description"], "shared");
        assert_eq!(reading.usage_groups[0]["buckets"].as_array().unwrap().len(), 3);
        let group = &reading.quota_groups[0];
        let windows = group["windows"].as_array().unwrap();
        assert_eq!(windows.len(), 3);
        assert_eq!(windows[0]["id"], "gemini-5h");
        assert_eq!(windows[0]["period"], "5h");
        assert_eq!(windows[0]["remaining_fraction"], 1.0);
        assert_eq!(windows[1]["id"], "claude-5h");
        assert_eq!(windows[1]["period"], "5h");
        assert_eq!(windows[2]["id"], "gemini-weekly");
        assert_eq!(windows[2]["period"], "weekly");
        assert_eq!(windows[2]["remaining_fraction"], 0.0);
        // Protobuf zero timestamps mean "no reset", not a 1970 expiry.
        assert_eq!(windows[2]["reset_at"], Value::Null);
        assert_eq!(windows[1]["reset_at"], "2031-01-01T00:00:00Z");
        // Duplicate ids keep the first reading.
        assert_eq!(windows[0]["remaining_fraction"], 1.0);
    }

    #[test]
    fn agy_usage_empty_bucket_groups_are_kept_for_unprobeable_detection() {
        let payload = json!({
            "status": "SUCCESS",
            "command": {"data": {"groups": [
                {"name": "Workspace", "buckets": []},
                {"name": "Other"}
            ]}}
        });
        let reading = parse_usage_output(&payload.to_string(), "").expect("empty groups parse");
        assert!(reading.quota_groups.is_empty());
        assert_eq!(reading.usage_groups.len(), 2);
        assert_eq!(reading.usage_groups[0]["name"], "Workspace");
        assert_eq!(reading.usage_groups[0]["buckets"], json!([]));
        assert_eq!(reading.usage_groups[1]["buckets"], json!([]));
    }

    #[test]
    fn usage_probe_detects_signed_out_and_unknown_usage_flags() {
        assert_eq!(
            parse_usage_output("Please sign in to view usage.", ""),
            Err(UsageParseError::SignedOut)
        );
        assert_eq!(
            parse_usage_output(r#"{"status":"ERROR","error":"authentication required"}"#, ""),
            Err(UsageParseError::SignedOut)
        );
        assert!(signed_out("Error: OAuth required for this command"));
        assert!(unknown_usage_command("Error: unknown flag: --json"));
        assert!(unknown_usage_command("flags provided but not defined: -json"));
        assert!(!unknown_usage_command("Please sign in to view usage."));
        // Raw buckets that never carry a valid fraction are an invalid probe, not an empty one.
        let invalid = json!({
            "status": "SUCCESS",
            "command": {"data": {"groups": [{"name": "Gemini", "buckets": [
                {"id": "gemini-5h", "window": "5h", "remaining_fraction": "nope"}
            ]}]}}
        });
        assert!(matches!(
            parse_usage_output(&invalid.to_string(), ""),
            Err(UsageParseError::Failed(_))
        ));
    }

    #[test]
    fn available_models_include_banana_and_classify_catalog_and_quotas() {
        let data = json!({
            "models": {
                "gemini-3.1-flash-image": {
                    "modelProvider": "MODEL_PROVIDER_GOOGLE",
                    "quotaInfo": {"remainingFraction": 0.75, "resetTime": "2030-01-01T00:00:00Z"}
                },
                "gemini-3-pro": {
                    "quotaInfo": {"remainingFraction": 2.0, "resetTime": "2030-01-01T00:00:00Z"}
                },
                "claude-sonnet-4-6": {
                    "modelProvider": "MODEL_PROVIDER_ANTHROPIC",
                    "quotaInfo": {"remainingFraction": 0.4}
                },
                "gemini-4-argon-low": {
                    "quotaInfo": {"remainingFraction": 0.5}
                },
                "gpt-5": {"modelProvider": "MODEL_PROVIDER_OPENAI"}
            }
        });
        let (models, quotas, catalog) = parse_available_models(&data);
        assert_eq!(
            models,
            [
                "claude-sonnet-4-6",
                "gemini-3-pro",
                "gemini-3.1-flash-image",
                "gemini-4-argon-low",
                "gpt-5"
            ]
        );
        let quota_models: Vec<&str> = quotas
            .iter()
            .filter_map(|q| q["model"].as_str())
            .collect();
        assert_eq!(
            quota_models,
            [
                "claude-sonnet-4-6",
                "gemini-3.1-flash-image",
                "gemini-4-argon-low"
            ]
        );
        assert_eq!(
            quotas
                .iter()
                .find(|q| q["model"] == "gemini-3.1-flash-image")
                .unwrap()["reset_at"],
            "2030-01-01T00:00:00Z"
        );
        let entry = |id: &str| {
            catalog
                .iter()
                .find(|e| e["id"] == id)
                .unwrap_or_else(|| panic!("catalog missing {id}"))
        };
        assert_eq!(entry("gemini-3.1-flash-image")["provider"], "google");
        assert_eq!(entry("gemini-3.1-flash-image")["quota_group"], "gemini");
        assert_eq!(entry("claude-sonnet-4-6")["provider"], "anthropic");
        assert_eq!(entry("claude-sonnet-4-6")["quota_group"], "3p");
        assert_eq!(entry("gemini-4-argon-low")["quota_group"], "gemini-argon-wtu");
        assert_eq!(entry("gpt-5")["provider"], "openai");
        assert_eq!(entry("gpt-5")["quota_group"], "3p");
    }

    #[test]
    fn quota_summary_groups_follow_host_shape_and_limits() {
        let data = json!({
            "groups": [
                {
                    "displayName": "Gemini",
                    "buckets": [
                        {"bucketId": "gemini-5h", "window": "5h", "remainingFraction": 0.85,
                         "resetTime": "2030-01-01T00:00:00Z"},
                        {"bucketId": "gemini-weekly", "window": "weekly", "remainingFraction": null,
                         "resetTime": "1970-01-01T00:00:00Z"},
                        {"bucketId": "gemini-disabled", "window": "5h", "remainingFraction": 1,
                         "disabled": true},
                        {"bucketId": "gemini-bad-period", "window": "daily", "remainingFraction": 1}
                    ]
                },
                {
                    "displayName": "Dup",
                    "buckets": [
                        {"bucketId": "gemini-5h", "window": "5h", "remainingFraction": 0.1},
                        {"bucketId": "claude-5h", "window": "5h", "remainingFraction": 0.5}
                    ]
                }
            ]
        });
        let groups = parse_quota_summary(&data);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0]["name"], "Gemini");
        assert_eq!(groups[0]["windows"].as_array().unwrap().len(), 2);
        assert_eq!(groups[0]["windows"][0]["id"], "gemini-5h");
        assert_eq!(groups[0]["windows"][0]["remaining_fraction"], 0.85);
        assert_eq!(groups[0]["windows"][1]["remaining_fraction"], Value::Null);
        assert_eq!(groups[0]["windows"][1]["reset_at"], Value::Null);
        // The duplicate bucket id only appears once, in the first group.
        assert_eq!(groups[1]["windows"].as_array().unwrap().len(), 1);
        assert_eq!(groups[1]["windows"][0]["id"], "claude-5h");
    }

    #[test]
    fn code_assist_helpers_extract_identity_and_redact_errors() {
        assert_eq!(
            project_id_of(Some(&json!({"id": "proj-1"}))).as_deref(),
            Some("proj-1")
        );
        assert_eq!(
            project_id_of(Some(&json!({"projectId": "proj-2"}))).as_deref(),
            Some("proj-2")
        );
        assert_eq!(project_id_of(Some(&json!("default-cli-project"))), None);
        assert_eq!(project_id_of(Some(&json!("  "))), None);
        assert_eq!(
            tier_name(Some(&json!({"name": "Google AI Ultra", "id": "g1-ultra-tier"}))).as_deref(),
            Some("Google AI Ultra")
        );
        assert_eq!(
            tier_id(Some(&json!({"name": "Google AI Ultra", "id": "g1-ultra-tier"}))).as_deref(),
            Some("g1-ultra-tier")
        );
        assert_eq!(tier_id(Some(&json!({"id": "Bad Id"}))), None);
        let credits = parse_credits(&json!([
            {"creditType": "GOOGLE_ONE", "creditAmount": "2500"},
            {"creditType": "", "creditAmount": "1"},
            {"creditType": "X"}
        ]));
        assert_eq!(
            credits,
            vec![json!({"type": "GOOGLE_ONE", "amount": "2500"})]
        );
        let message = http_error_message(
            "loadCodeAssist",
            401,
            &json!({"error": {"message": "Bearer ya29.secret-token 1//refresh-token"}}),
        );
        assert!(!message.contains("ya29"), "{message}");
        assert!(!message.contains("1//"), "{message}");
        assert!(message.contains("[redacted]"), "{message}");
        assert!(is_proxy_edge_response(
            403,
            &json!({"_raw_error": "<html><title>UberProxy</title>"})
        ));
        assert!(!is_proxy_edge_response(
            403,
            &json!({"error": {"message": "forbidden"}})
        ));

        // loadCodeAssist shape (paid tier, project id, credits).
        let load = json!({
            "cloudaicompanionProject": {"id": "proj-1"},
            "paidTier": {
                "id": "g1-ultra-tier",
                "name": "Google AI Ultra",
                "availableCredits": [{"creditType": "GOOGLE_ONE", "creditAmount": "2500"}]
            },
            "currentTier": {"id": "free-tier", "name": "Free"}
        });
        let (project, plan, plan_id, credits) = parse_load_assist(&load);
        assert_eq!(project.as_deref(), Some("proj-1"));
        assert_eq!(plan.as_deref(), Some("Google AI Ultra"));
        assert_eq!(plan_id.as_deref(), Some("g1-ultra-tier"));
        assert_eq!(credits, vec![json!({"type": "GOOGLE_ONE", "amount": "2500"})]);
        // currentTier is the fallback when paidTier is missing.
        let free = json!({"cloudaicompanionProject": "proj-2", "currentTier": {"id": "free-tier", "name": "Free"}});
        let (project, plan, plan_id, credits) = parse_load_assist(&free);
        assert_eq!(project.as_deref(), Some("proj-2"));
        assert_eq!(plan.as_deref(), Some("Free"));
        assert_eq!(plan_id.as_deref(), Some("free-tier"));
        assert!(credits.is_empty());
    }

    #[test]
    fn curl_invocation_keeps_tokens_and_body_on_stdin_only() {
        let token = "ya29.secret-access-token";
        let headers = code_assist_headers(token, AGY_CONSUMER_USER_AGENT, true);
        let body = json!({"metadata": {"ideType": "ANTIGRAVITY"}});
        let (argv, config) = build_curl_invocation(
            "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist",
            &headers,
            Some(&body),
        );
        assert!(argv.contains(&"-K".to_owned()));
        assert!(argv.contains(&"-".to_owned()));
        for arg in &argv {
            assert!(!arg.contains(token), "token leaked into argv: {arg}");
            assert!(!arg.to_ascii_lowercase().contains("bearer"));
            assert!(!arg.contains("metadata"), "body leaked into argv: {arg}");
        }
        assert!(config.contains(&format!("header = \"Authorization: Bearer {token}\"")));
        assert!(config.contains("header = \"X-Aicode-Account-Track: consumer\""));
        assert!(config.contains("data-raw = \"{\\\"metadata\\\":{\\\"ideType\\\":\\\"ANTIGRAVITY\\\"}}\""));
        // Escaping keeps a hostile value inside one quoted config line.
        let escaped = curl_config_escape("a\"b\\c\nd");
        assert_eq!(escaped, "a\\\"b\\\\c\\nd");
        assert!(valid_access_token("ya29.a-b_c.d~+/="));
        assert!(!valid_access_token("bad token"));
        assert!(!valid_access_token("line\nbreak"));
        assert!(!valid_access_token(&"a".repeat(4097)));
    }

    #[test]
    fn merge_models_keeps_banana_and_deduplicates() {
        let merged = merge_models(
            &[
                "gemini-3-pro".into(),
                "gemini-3.1-flash-image".into(),
            ],
            &[
                "gemini-3-pro".into(),
                "claude-sonnet-4-6".into(),
                "models/gemini-3.1-flash-image".into(),
            ],
        );
        assert_eq!(
            merged,
            [
                "gemini-3-pro",
                "gemini-3.1-flash-image",
                "claude-sonnet-4-6"
            ]
        );
    }

    #[test]
    fn apply_probe_persists_fields_and_keeps_them_on_transient_failures() {
        let mut agy = JsObject::new();
        agy.set("plan", "old-plan");
        agy.set("quotas", JsValue::Array(vec![from_serde(&json!({
            "model": "gemini-3-pro", "remaining_fraction": 0.5, "reset_at": null
        }))]));
        let usage = UsageProbe::Usage(UsageReading {
            quota_groups: vec![json!({
                "name": "Gemini",
                "windows": [{"id": "gemini-5h", "period": "5h", "remaining_fraction": 0.9, "reset_at": null}]
            })],
            usage_groups: vec![json!({"name": "Gemini", "buckets": []})],
        });
        let code_assist = CodeAssistProbe {
            project_id: Some("proj-1".into()),
            plan: Some("Google AI Ultra".into()),
            plan_id: Some("g1-ultra-tier".into()),
            credits: vec![json!({"type": "PRO", "amount": "2500"})],
            models: vec!["gemini-3.1-flash-image".into()],
            quotas: vec![json!({
                "model": "gemini-3.1-flash-image",
                "remaining_fraction": 0.85,
                "reset_at": "2030-01-01T00:00:00Z"
            })],
            model_catalog: vec![json!({
                "id": "gemini-3.1-flash-image",
                "provider": "google",
                "quota_group": "gemini"
            })],
            quota_groups: vec![json!({"name": "Summary", "windows": []})],
            load_ok: true,
            models_ok: true,
            summary_ok: true,
            reauth_required: false,
            error: None,
        };
        apply_probe(
            &mut agy,
            1_800_000_000_000,
            false,
            &["gemini-3.1-flash-image".into()],
            false,
            &usage,
            Some(&code_assist),
        );
        let doc = to_serde(&JsValue::Object(agy.clone()));
        assert_eq!(doc["plan"], "Google AI Ultra");
        assert_eq!(doc["plan_id"], "g1-ultra-tier");
        assert_eq!(doc["project_id"], "proj-1");
        assert_eq!(doc["credits"][0]["type"], "PRO");
        assert_eq!(doc["model_catalog"][0]["id"], "gemini-3.1-flash-image");
        assert_eq!(doc["quotas"][0]["model"], "gemini-3.1-flash-image");
        assert_eq!(doc["quota_groups"][0]["windows"][0]["id"], "gemini-5h");
        assert_eq!(doc["usage_groups"][0]["name"], "Gemini");
        assert_eq!(doc["usage_source"], "agy_usage");
        assert!(doc["usage_probed_at"].as_str().is_some());
        assert!(doc["data_at"].as_str().is_some());
        assert_eq!(doc["usage_probe_error"], Value::Null);

        // Transient failure keeps existing data, records a redacted error.
        apply_probe(
            &mut agy,
            1_800_000_001_000,
            false,
            &[],
            false,
            &UsageProbe::Failed("proxy failed with Bearer secret-token".into()),
            None,
        );
        let doc = to_serde(&JsValue::Object(agy.clone()));
        assert_eq!(doc["plan"], "Google AI Ultra");
        assert_eq!(doc["quotas"][0]["model"], "gemini-3.1-flash-image");
        assert_eq!(doc["quota_groups"][0]["windows"][0]["id"], "gemini-5h");
        assert_eq!(doc["usage_probe_error"]["code"], "gemini_usage_probe_failed");
        let message = doc["usage_probe_error"]["message"].as_str().unwrap();
        assert!(!message.contains("secret-token"), "{message}");
        assert!(doc["usage_probe_error"]["at"].as_str().is_some());

        // Swap / sign-out clears every quota/profile field first.
        apply_probe(
            &mut agy,
            1_800_000_002_000,
            true,
            &[],
            true,
            &UsageProbe::Failed("transient".into()),
            None,
        );
        let doc = to_serde(&JsValue::Object(agy.clone()));
        for key in [
            "plan",
            "plan_id",
            "project_id",
            "credits",
            "model_catalog",
            "quotas",
            "quota_groups",
            "usage_groups",
            "usage_source",
            "usage_probed_at",
            "data_at",
        ] {
            assert_eq!(doc[key], Value::Null, "{key} must be cleared on swap");
        }
        assert_eq!(doc["usage_probe_error"]["code"], "gemini_usage_probe_failed");
        assert_eq!(clear_quota_profile_keys_include_all(), 12);
    }

    #[test]
    fn kernel_pool_busy_checks_both_active_slots_and_parked_continuations() {
        assert!(!kernel_pool_busy(&json!({"pool": {"active_slots": 0, "parked_continuations": 0}})));
        assert!(kernel_pool_busy(&json!({"pool": {"active_slots": 1, "parked_continuations": 0}})));
        assert!(kernel_pool_busy(&json!({"pool": {"active_slots": 0, "parked_continuations": 2}})));
        assert!(!kernel_pool_busy(&json!({})));
    }

    fn clear_quota_profile_keys_include_all() -> usize {
        let mut agy = JsObject::new();
        agy.set("plan", "x");
        agy.set("plan_id", "x");
        agy.set("project_id", "x");
        agy.set("credits", JsValue::Array(Vec::new()));
        agy.set("model_catalog", JsValue::Array(Vec::new()));
        agy.set("quotas", JsValue::Array(Vec::new()));
        agy.set("quota_groups", JsValue::Array(Vec::new()));
        agy.set("usage_groups", JsValue::Array(Vec::new()));
        agy.set("usage_source", "agy_usage");
        agy.set("usage_probed_at", "2030-01-01T00:00:00Z");
        agy.set("usage_probe_error", JsObject::new());
        agy.set("data_at", "2030-01-01T00:00:00Z");
        clear_quota_profile(&mut agy);
        let doc = to_serde(&JsValue::Object(agy));
        doc.as_object()
            .unwrap()
            .values()
            .filter(|v| v.is_null())
            .count()
    }

    #[test]
    fn sync_inherited_policy_follows_plan_defaults_without_overwriting_custom_limits() {
        let mut table = vm2_core::routing::capacity::STANDARD.clone();
        table["gemini_pro"]["max_concurrency"] = json!(6);
        table["gemini_pro"]["max_sessions"] = json!(8);
        let routing = json!({"capacity_defaults": table});

        // Inherited fields follow the newly detected Google AI Pro plan.
        let mut record = match from_serde(&json!({
            "id": "vm-1",
            "platform": "google",
            "policy": {
                "maxConcurrency": 2,
                "concurrencyOverride": false,
                "maxSessions": 2,
                "sessionsOverride": false
            }
        })) {
            JsValue::Object(o) => o,
            _ => unreachable!(),
        };
        let agy = match from_serde(&json!({
            "plan": "Google AI Pro",
            "plan_id": "g1-pro-tier"
        })) {
            JsValue::Object(o) => o,
            _ => unreachable!(),
        };
        sync_inherited_policy(&routing, &mut record, &agy);
        let after = to_serde(&JsValue::Object(record));
        assert_eq!(after["policy"]["maxConcurrency"], 6);
        assert_eq!(after["policy"]["concurrencyOverride"], false);
        assert_eq!(after["policy"]["maxSessions"], 8);
        assert_eq!(after["policy"]["sessionsOverride"], false);

        // Partial override: custom maxSessions=0 stays pinned while inherited maxConcurrency updates.
        let mut partial = match from_serde(&json!({
            "id": "vm-2",
            "platform": "google",
            "policy": {
                "maxConcurrency": 2,
                "concurrencyOverride": false,
                "maxSessions": 0,
                "sessionsOverride": true
            }
        })) {
            JsValue::Object(o) => o,
            _ => unreachable!(),
        };
        sync_inherited_policy(&routing, &mut partial, &agy);
        let after = to_serde(&JsValue::Object(partial));
        assert_eq!(after["policy"]["maxConcurrency"], 6);
        assert_eq!(after["policy"]["concurrencyOverride"], false);
        assert_eq!(after["policy"]["maxSessions"], 0);
        assert_eq!(after["policy"]["sessionsOverride"], true);
    }

    #[tokio::test]
    async fn scale_kernel_and_refresh_health_updates_running_uds_kernel_and_cache() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let root = std::env::temp_dir().join(format!(
            "vm2-scale-{}",
            vm2_slot::util::random_hex(6).unwrap()
        ));
        let run_dir = root.join("vms/vm-7/run");
        std::fs::create_dir_all(&run_dir).unwrap();
        let sock_path = run_dir.join("kernel.sock");
        std::fs::write(run_dir.join("internal.token"), "tok-scale-test\n").unwrap();
        std::fs::write(
            run_dir.join("kernel.json"),
            json!({"accounts": [{"account_id": "vm-7", "max_concurrency": 14}]}).to_string(),
        )
        .unwrap();

        // Stopped VM returns Ok(None) without dialing a socket.
        let stopped_vm = json!({
            "id": "vm-7",
            "status": "stopped",
            "platform": "google",
            "open_agy": {"auth_state": "authorized"}
        });
        assert_eq!(scale_kernel(&root, &stopped_vm).await, Ok(None));

        // Running VM posts to /internal/v1/accounts/vm-7/scale and refreshes WorkerHealthCache.
        let listener = UnixListener::bind(&sock_path).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = r#"{"ok":true,"max_concurrency":14}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            req
        });

        let cache = crate::cp_wire::telemetry::WorkerHealthCache::default();
        cache.record(
            "vm-7",
            vm2_schedcfg::gate::DataPath::Local,
            json!({
                "ok": true,
                "ready": true,
                "engine": "open_agy",
                "pool": {"active_slots": 0, "queued_requests": 0, "max_concurrency": 2},
                "accounts": [{"account_id": "vm-7", "max_concurrency": 2, "circuit_open": false}]
            }),
            0.0,
            100.0,
            3_000,
            15_000.0,
        );

        let running_vm = json!({
            "id": "vm-7",
            "status": "running",
            "platform": "google",
            "open_agy": {"auth_state": "authorized"}
        });
        let applied = scale_kernel_and_refresh_health(&root, &running_vm, Some(&cache))
            .await
            .unwrap();
        assert_eq!(applied, Some(14));
        let req = server.await.unwrap();
        assert!(req.contains("POST /internal/v1/accounts/vm-7/scale "), "{req}");
        assert!(req.contains("x-kin-internal-token: tok-scale-test"), "{req}");
        assert!(req.contains("\"max_concurrency\":14"), "{req}");
        let cached = cache.get("vm-7").unwrap().value;
        assert_eq!(cached["pool"]["max_concurrency"], 14);
        assert_eq!(cached["accounts"][0]["max_concurrency"], 14);

        let _ = std::fs::remove_dir_all(&root);
    }
}
