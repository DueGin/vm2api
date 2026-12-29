use crate::config::AccountConfig;
use crate::error::KernelError;
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant, SystemTime};
use zeroize::Zeroizing;

pub fn validate_private_dir(path: &Path) -> Result<(), KernelError> {
    let metadata = fs::symlink_metadata(path).map_err(|e| {
        KernelError::bad_request(format!(
            "cannot inspect private directory {}: {e}",
            path.display()
        ))
    })?;
    let euid = unsafe { libc::geteuid() };
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.mode() & 0o022 != 0
        || (metadata.uid() != euid && metadata.uid() != 0)
    {
        return Err(KernelError::bad_request(format!(
            "unsafe private directory {}",
            path.display()
        )));
    }
    Ok(())
}

pub fn open_regular_nofollow(
    path: &Path,
    max_bytes: u64,
    require_owner_only: bool,
) -> Result<File, KernelError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| KernelError::bad_request(format!("cannot safely open file: {e}")))?;
    let metadata = file
        .metadata()
        .map_err(|e| KernelError::bad_request(format!("cannot inspect file: {e}")))?;
    let euid = unsafe { libc::geteuid() };
    let unsafe_mode = if require_owner_only {
        metadata.mode() & 0o077 != 0
    } else {
        metadata.mode() & 0o022 != 0
    };
    if !metadata.is_file()
        || metadata.len() > max_bytes
        || unsafe_mode
        || (metadata.uid() != euid && metadata.uid() != 0)
    {
        return Err(KernelError::bad_request("file is not a safe regular file"));
    }
    Ok(file)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialStatus {
    pub present: bool,
    pub email: Option<String>,
}

pub fn inspect_account_credential(
    account: &AccountConfig,
) -> Result<CredentialStatus, KernelError> {
    let app = account.gemini_dir().join(&account.app_data_dir);
    if !app.exists() {
        return Ok(CredentialStatus {
            present: false,
            email: None,
        });
    }
    validate_private_dir(&app)?;
    let unified_marker = app.join("antigravity-oauth-token-unified-session");
    let unified = app.join("antigravity-oauth-token-unified");
    let legacy = app.join("antigravity-oauth-token");
    // Match official agy & gemini-host.py `_runtime_token_layout`: select unified token when the
    // unified session marker is present (or when only unified exists and legacy does not).
    let path = if fs::symlink_metadata(&unified_marker).is_ok() {
        unified
    } else if fs::symlink_metadata(&legacy).is_ok() {
        legacy
    } else if fs::symlink_metadata(&unified).is_ok() {
        unified
    } else {
        legacy
    };
    let file = match open_regular_nofollow(&path, 65_536, true) {
        Ok(file) => file,
        Err(error) if error.to_string().contains("No such file") => {
            return Ok(CredentialStatus {
                present: false,
                email: None,
            });
        }
        Err(error) => return Err(error),
    };
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(65_537)
        .read_to_end(&mut bytes)
        .map_err(|e| KernelError::bad_request(format!("cannot read credential metadata: {e}")))?;
    if bytes.len() > 65_536 {
        return Err(KernelError::bad_request(
            "credential file exceeds 65536 bytes",
        ));
    }
    let json = decode_credential(&bytes)?;
    let token = find_string(
        &json,
        &[
            "access_token",
            "accessToken",
            "refresh_token",
            "refreshToken",
            "token",
        ],
    );
    let emails = collect_profile_emails(&json);
    let email = emails.first().cloned();
    let present = token.is_some_and(|value| !value.trim().is_empty());
    if let Some(expected) = account
        .expected_email
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        // Same rule as gemini-host.py `_profile_emails`: conflicting identities are rejected,
        // absent ones are not. The official CLI rewrites this file with the bare credential
        // when it refreshes, so "no email" is a normal state for a correctly bound profile.
        // An id_token claim is issued with the credential and outranks host-written hints.
        let matches = |actual: &str| actual.eq_ignore_ascii_case(expected);
        let identity_ok = match id_token_email(&json) {
            Some(claim) => matches(&claim),
            None => emails.is_empty() || emails.iter().any(|actual| matches(actual)),
        };
        if !identity_ok {
            return Err(KernelError::new(
                http::StatusCode::UNAUTHORIZED,
                "gemini_oauth_required",
                "account credential belongs to a different identity than expected_email",
            ));
        }
    }
    if !present {
        return Ok(CredentialStatus {
            present: false,
            email,
        });
    }
    Ok(CredentialStatus {
        present: true,
        email,
    })
}

fn collect_profile_emails(json: &Value) -> Vec<String> {
    let mut found = Vec::new();
    let mut push = |candidate: Option<&str>| {
        if let Some(raw) = candidate.map(str::trim).filter(|s| !s.is_empty()) {
            if !found.iter().any(|existing: &String| existing.eq_ignore_ascii_case(raw)) {
                found.push(raw.to_owned());
            }
        }
    };
    let cred = json.get("token").filter(|v| v.is_object()).unwrap_or(json);
    for source in [json, cred] {
        for key in [
            "principal_email",
            "principalEmail",
            "email",
            "email_address",
            "emailAddress",
            "id_token_email",
            "idTokenEmail",
        ] {
            push(source.get(key).and_then(Value::as_str));
        }
        if let Some(id_token) = source
            .get("id_token")
            .or_else(|| source.get("idToken"))
            .and_then(Value::as_str)
        {
            if let Some(jwt_email) = email_from_id_token(id_token) {
                push(Some(&jwt_email));
            }
        }
    }
    found
}

fn id_token_email(json: &Value) -> Option<String> {
    let nested = json.get("token").filter(|v| v.is_object());
    [Some(json), nested].into_iter().flatten().find_map(|source| {
        source
            .get("id_token")
            .or_else(|| source.get("idToken"))
            .and_then(Value::as_str)
            .and_then(email_from_id_token)
    })
}

fn email_from_id_token(jwt: &str) -> Option<String> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload_b64))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(payload_b64))
        .ok()?;
    let payload: Value = serde_json::from_slice(&decoded).ok()?;
    payload
        .get("email")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn decode_credential(bytes: &[u8]) -> Result<Value, KernelError> {
    let raw = std::str::from_utf8(bytes)
        .map_err(|_| KernelError::oauth_required())?
        .trim();
    let decoded = if let Some(value) = raw
        .strip_prefix("go-keyring-base64:")
        .or_else(|| raw.strip_prefix("go-keyring-encoded:"))
    {
        base64::engine::general_purpose::STANDARD
            .decode(value)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(value))
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value))
            .map_err(|_| KernelError::oauth_required())?
    } else {
        raw.as_bytes().to_vec()
    };
    serde_json::from_slice(&decoded).map_err(|_| KernelError::oauth_required())
}

fn find_string(value: &Value, keys: &[&str]) -> Option<String> {
    match value {
        Value::Object(map) => {
            for key in keys {
                if let Some(string) = map.get(*key).and_then(Value::as_str) {
                    return Some(string.to_owned());
                }
            }
            map.values().find_map(|child| find_string(child, keys))
        }
        Value::Array(items) => items.iter().find_map(|child| find_string(child, keys)),
        _ => None,
    }
}

pub fn build_child_env(account: &AccountConfig) -> HashMap<String, String> {
    let home = account.agy_home.to_string_lossy().into_owned();
    let mut env = HashMap::from([
        ("HOME".into(), home.clone()),
        ("XDG_CONFIG_HOME".into(), format!("{home}/.config")),
        ("XDG_DATA_HOME".into(), format!("{home}/.local/share")),
        ("XDG_CACHE_HOME".into(), format!("{home}/.cache")),
        ("XDG_STATE_HOME".into(), format!("{home}/.local/state")),
        ("USER".into(), "user".into()),
        ("LOGNAME".into(), "user".into()),
        ("SHELL".into(), "/bin/sh".into()),
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("TERM".into(), "dumb".into()),
        ("SSH_CONNECTION".into(), "127.0.0.1 1 127.0.0.1 22".into()),
        ("AGY_CLI_DISABLE_AUTO_UPDATE".into(), "1".into()),
    ]);
    let locale = account.locale.as_deref().unwrap_or("C.UTF-8");
    env.insert("LANG".into(), locale.into());
    env.insert("LC_ALL".into(), locale.into());
    if let Some(timezone) = &account.timezone {
        env.insert("TZ".into(), timezone.clone());
    }
    if !account.netns_transparent_egress {
        if let Some(proxy) = account
            .proxy_url
            .as_deref()
            .filter(|value| !value.is_empty())
        {
            env.insert("HTTP_PROXY".into(), proxy.into());
            env.insert("HTTPS_PROXY".into(), proxy.into());
            env.insert("NO_PROXY".into(), "127.0.0.1,localhost".into());
        }
    }
    env
}

pub fn command_for_account(program: &Path, account: &AccountConfig) -> Command {
    let mut command = Command::new(program);
    command.env_clear();
    command.envs(build_child_env(account));
    command.current_dir(&account.work_dir);
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    command
}

const WORKSPACE_PREFIX: &str = ".agy-ws-";

/// Private working directory of one conversation lineage.
///
/// The name depends only on the lineage: agy appends every new `cwd` it sees on
/// `session/resume` and `session/fork` to the workspace list in the system prompt, so a random
/// directory per turn would keep changing (and growing) that prompt.
pub fn workspace_path(work_dir: &Path, lineage_key: &str) -> PathBuf {
    let digest = Sha256::digest(lineage_key.as_bytes());
    work_dir.join(format!("{WORKSPACE_PREFIX}{}", hex::encode(&digest[..16])))
}

pub fn prepare_workspace(work_dir: &Path, lineage_key: &str) -> Result<PathBuf, KernelError> {
    validate_private_dir(work_dir)?;
    let path = workspace_path(work_dir, lineage_key);
    match fs::DirBuilder::new().mode(0o700).create(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            validate_private_dir(&path)?;
            // Marks the directory as in use for `sweep_workspaces`.
            let _ = File::open(&path).and_then(|dir| dir.set_modified(SystemTime::now()));
        }
        Err(error) => {
            return Err(KernelError::worker_unavailable(format!(
                "cannot create workspace: {error}"
            )));
        }
    }
    // Also corrects a restrictive or permissive umask and a loosened existing directory.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
        .map_err(|e| KernelError::worker_unavailable(format!("cannot secure workspace: {e}")))?;
    Ok(path)
}

pub fn remove_workspace(work_dir: &Path, lineage_key: &str) {
    let path = workspace_path(work_dir, lineage_key);
    if validate_private_dir(&path).is_ok() {
        let _ = fs::remove_dir_all(&path);
    }
}

/// Removes workspaces left behind by an earlier kernel process.
pub fn sweep_workspaces(work_dir: &Path, in_use: &HashSet<PathBuf>, min_age: Duration) {
    if validate_private_dir(work_dir).is_err() {
        return;
    }
    let Ok(entries) = fs::read_dir(work_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let is_workspace = name
            .to_str()
            .and_then(|name| name.strip_prefix(WORKSPACE_PREFIX))
            .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        let path = entry.path();
        if !is_workspace || in_use.contains(&path) || validate_private_dir(&path).is_err() {
            continue;
        }
        let age = fs::symlink_metadata(&path)
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok());
        if age.is_some_and(|age| age >= min_age) {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

pub fn terminate_process_group(pgid: i32, grace: Duration) -> Result<(), KernelError> {
    if pgid <= 0 {
        return Err(KernelError::bad_request("invalid process group id"));
    }
    let result = unsafe { libc::kill(-pgid, libc::SIGTERM) };
    if result == -1 && std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH) {
        return Err(KernelError::worker_unavailable(
            "could not signal ACP process group",
        ));
    }
    let deadline = Instant::now() + grace;
    while Instant::now() < deadline {
        if unsafe { libc::kill(-pgid, 0) } == -1
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let result = unsafe { libc::kill(-pgid, libc::SIGKILL) };
    if result == -1 && std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH) {
        return Err(KernelError::worker_unavailable(
            "could not kill ACP process group",
        ));
    }
    Ok(())
}

pub fn terminate_child_group(child: &mut Child, grace: Duration) -> Result<(), KernelError> {
    terminate_process_group(child.id() as i32, grace)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AccountConfig;
    #[test]
    fn child_env_is_whitelisted() {
        let account = AccountConfig {
            agy_home: PathBuf::from("/tmp/agy-home"),
            netns_transparent_egress: true,
            ..Default::default()
        };
        let env = build_child_env(&account);
        assert_eq!(
            env.get("SSH_CONNECTION").unwrap(),
            "127.0.0.1 1 127.0.0.1 22"
        );
        assert!(!env.contains_key("HTTP_PROXY"));
        assert!(!env.contains_key("GOOGLE_API_KEY"));
        assert!(env.keys().all(|key| !key.starts_with("ANTHROPIC_")
            && !key.starts_with("OPENAI_")
            && !key.starts_with("CLAUDE_")));
    }

    #[test]
    fn workspaces_are_stable_private_and_never_follow_symlinks() {
        let work = std::env::temp_dir().join(format!("agy-ws-test-{}", uuid::Uuid::new_v4().simple()));
        fs::DirBuilder::new().mode(0o700).create(&work).unwrap();
        let first = prepare_workspace(&work, "lineage-a").unwrap();
        assert_eq!(first, prepare_workspace(&work, "lineage-a").unwrap());
        assert_ne!(first, prepare_workspace(&work, "lineage-b").unwrap());
        assert!(!first.to_string_lossy().contains("lineage-a"));
        assert_eq!(fs::metadata(&first).unwrap().mode() & 0o777, 0o700);
        fs::write(first.join("left-over"), b"x").unwrap();
        remove_workspace(&work, "lineage-a");
        assert!(!first.exists());

        // A planted symlink is neither used nor followed on removal.
        let outside = work.join("outside");
        fs::DirBuilder::new().mode(0o700).create(&outside).unwrap();
        fs::write(outside.join("keep"), b"x").unwrap();
        std::os::unix::fs::symlink(&outside, &first).unwrap();
        assert!(prepare_workspace(&work, "lineage-a").is_err());
        remove_workspace(&work, "lineage-a");
        sweep_workspaces(&work, &HashSet::new(), Duration::ZERO);
        assert!(outside.join("keep").exists());

        // The sweep only removes unused directories carrying our own name pattern.
        fs::remove_file(&first).unwrap();
        let kept = prepare_workspace(&work, "lineage-a").unwrap();
        let stale = prepare_workspace(&work, "lineage-c").unwrap();
        sweep_workspaces(&work, &HashSet::from([kept.clone()]), Duration::from_secs(60));
        assert!(stale.exists(), "too young");
        sweep_workspaces(&work, &HashSet::from([kept.clone()]), Duration::ZERO);
        assert!(kept.exists() && !stale.exists() && outside.exists());
        fs::remove_dir_all(&work).unwrap();
    }

    #[test]
    fn refresh_token_only_and_keyring_credentials_are_present() {
        let dir = std::env::temp_dir().join(format!(
            "agy-isolation-rt-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let app = dir.join(".gemini/antigravity-cli");
        fs::create_dir_all(&app).unwrap();
        fs::set_permissions(&app, fs::Permissions::from_mode(0o700)).unwrap();
        let account = AccountConfig {
            agy_home: dir.clone(),
            netns_transparent_egress: true,
            ..Default::default()
        };
        let token_path = app.join("antigravity-oauth-token");
        // Nested RT-only credential (as written by Docker Gemini RT import).
        fs::write(
            &token_path,
            r#"{"token":{"refresh_token":"1//test-rt-only","token_type":"Bearer"},"auth_method":"consumer"}"#,
        )
        .unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
        let status = inspect_account_credential(&account).unwrap();
        assert!(status.present, "RT-only nested credential must be accepted");

        // go-keyring-base64 wrapped RT-only credential.
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(r#"{"token":{"refresh_token":"1//keyring-rt"}}"#);
        fs::write(&token_path, format!("go-keyring-base64:{encoded}")).unwrap();
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).unwrap();
        let status = inspect_account_credential(&account).unwrap();
        assert!(status.present, "keyring-wrapped RT credential must be accepted");
        let _ = fs::remove_dir_all(&dir);
    }
}
