use crate::error::KernelError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use url::Url;
use zeroize::Zeroizing;

const MAX_CONFIG_BYTES: u64 = 2 * 1024 * 1024;

pub struct SecretString(Zeroizing<String>);
impl SecretString {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}
impl Clone for SecretString {
    fn clone(&self) -> Self {
        Self::new(self.expose().to_owned())
    }
}
impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}
impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// What to do when a request's history no longer matches the live ACP session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HistoryGuardMode {
    /// Never compare; always continue the live session.
    Off,
    /// Compare and count mismatches, but still continue the live session.
    Shadow,
    /// Fork or replay instead of continuing a session whose history differs.
    #[default]
    Enforce,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct KernelConfig {
    pub kernel_backend: String,
    pub run_dir: PathBuf,
    pub socket_path: Option<PathBuf>,
    pub internal_token: SecretString,
    pub session_id: String,
    pub vm_id: String,
    pub model: String,
    pub agy_bin: PathBuf,
    pub agy_sha256: Option<String>,
    pub verify_agy_sha256: bool,
    pub timeout_ms: u64,
    pub first_byte_timeout_ms: u64,
    pub idle_timeout_ms: u64,
    pub queue_timeout_ms: u64,
    pub mcp_tool_timeout_ms: u64,
    pub max_queue: usize,
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
    pub max_event_bytes: usize,
    pub sticky_enabled: bool,
    pub sticky_ttl_secs: u64,
    pub max_live_acp_sessions_per_account: usize,
    pub circuit_failure_threshold: usize,
    pub circuit_open_ms: u64,
    pub allow_mock_acp: bool,
    pub history_guard: HistoryGuardMode,
    /// Rewind through ACP `session/fork`. Needs `history_guard = enforce`, and an `agy` that
    /// advertises the capability; otherwise a rewind replays the full history.
    pub session_fork: bool,
    /// Sliding lifetime of fork checkpoints and of sessions remembered for `session/resume`.
    pub checkpoint_ttl_secs: u64,
    pub fork_timeout_ms: u64,
    /// Age after which unused session files are deleted; `0` disables the age limit.
    pub disk_retention_secs: u64,
    /// Budget for session files; the oldest unused ones go first. `0` disables the budget.
    pub max_disk_bytes_per_account: u64,
    pub disk_cleanup: bool,
    pub accounts: Vec<AccountConfig>,
}
impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            kernel_backend: "open_agy".into(),
            run_dir: PathBuf::new(),
            socket_path: None,
            internal_token: SecretString::new(String::new()),
            session_id: String::new(),
            vm_id: String::new(),
            model: String::new(),
            agy_bin: PathBuf::new(),
            agy_sha256: None,
            verify_agy_sha256: false,
            timeout_ms: 300_000,
            first_byte_timeout_ms: 120_000,
            idle_timeout_ms: 180_000,
            queue_timeout_ms: 30_000,
            mcp_tool_timeout_ms: 600_000,
            max_queue: 16,
            max_request_bytes: 64 * 1024 * 1024,
            max_response_bytes: 64 * 1024 * 1024,
            max_event_bytes: 4 * 1024 * 1024,
            sticky_enabled: true,
            sticky_ttl_secs: 1800,
            max_live_acp_sessions_per_account: 10,
            circuit_failure_threshold: 0,
            circuit_open_ms: 30_000,
            allow_mock_acp: false,
            history_guard: HistoryGuardMode::Enforce,
            session_fork: true,
            checkpoint_ttl_secs: 7_200,
            fork_timeout_ms: 10_000,
            disk_retention_secs: 86_400,
            max_disk_bytes_per_account: 512 * 1024 * 1024,
            disk_cleanup: true,
            accounts: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AccountConfig {
    pub account_id: String,
    pub env_id: String,
    pub agy_home: PathBuf,
    pub gemini_dir: Option<PathBuf>,
    pub app_data_dir: String,
    pub work_dir: PathBuf,
    pub run_dir: PathBuf,
    pub proxy_id: String,
    pub proxy_sha256: String,
    pub proxy_url: Option<String>,
    pub netns_transparent_egress: bool,
    pub oauth_proxy_required: bool,
    pub max_concurrency: usize,
    pub min_warm_slots: usize,
    pub session_idle_ttl_secs: u64,
    pub model: String,
    pub expected_email: Option<String>,
    pub slot_seed: Option<SecretString>,
    pub session_salt: Option<SecretString>,
    pub installation_id: Option<String>,
    pub machine_id: Option<String>,
    pub hostname: Option<String>,
    pub timezone: Option<String>,
    pub locale: Option<String>,
    pub enable_telemetry: bool,
    pub include_default_customizations: bool,
    pub agy_args: Vec<String>,
    pub enabled: bool,
}
impl Default for AccountConfig {
    fn default() -> Self {
        Self {
            account_id: String::new(),
            env_id: String::new(),
            agy_home: PathBuf::new(),
            gemini_dir: None,
            app_data_dir: "antigravity-cli".into(),
            work_dir: PathBuf::new(),
            run_dir: PathBuf::new(),
            proxy_id: String::new(),
            proxy_sha256: String::new(),
            proxy_url: None,
            netns_transparent_egress: false,
            oauth_proxy_required: false,
            max_concurrency: 1,
            min_warm_slots: 0,
            session_idle_ttl_secs: 300,
            model: String::new(),
            expected_email: None,
            slot_seed: None,
            session_salt: None,
            installation_id: None,
            machine_id: None,
            hostname: None,
            timezone: None,
            locale: None,
            enable_telemetry: false,
            include_default_customizations: false,
            agy_args: Vec::new(),
            enabled: true,
        }
    }
}
impl AccountConfig {
    pub fn gemini_dir(&self) -> PathBuf {
        self.gemini_dir
            .clone()
            .unwrap_or_else(|| self.agy_home.join(".gemini"))
    }
}

pub fn load(path: &Path) -> Result<KernelConfig, KernelError> {
    let file = open_regular_config(path, MAX_CONFIG_BYTES)?;
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| KernelError::bad_request(format!("cannot read kernel config: {e}")))?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(KernelError::bad_request("kernel config exceeds size limit"));
    }
    load_from_bytes(&bytes)
}

pub fn load_from_bytes(bytes: &[u8]) -> Result<KernelConfig, KernelError> {
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(KernelError::bad_request("kernel config exceeds size limit"));
    }
    let mut config: KernelConfig = serde_json::from_slice(bytes)
        .map_err(|e| KernelError::bad_request(format!("invalid kernel config: {e}")))?;
    config.validate()?;
    Ok(config)
}

impl KernelConfig {
    pub fn validate(&mut self) -> Result<(), KernelError> {
        require_absolute("run_dir", &self.run_dir)?;
        require_absolute("agy_bin", &self.agy_bin)?;
        if self.socket_path.is_none() {
            self.socket_path = Some(self.run_dir.join("kernel.sock"));
        }
        require_absolute("socket_path", self.socket_path.as_ref().expect("set above"))?;
        let token = self.internal_token.expose();
        if token.len() < 16 || token.trim() != token || token.chars().any(char::is_whitespace) {
            return Err(KernelError::bad_request(
                "internal_token must contain at least 16 non-whitespace bytes",
            ));
        }
        validate_range(
            "max_request_bytes",
            self.max_request_bytes,
            1,
            64 * 1024 * 1024,
        )?;
        validate_range(
            "max_response_bytes",
            self.max_response_bytes,
            1,
            64 * 1024 * 1024,
        )?;
        validate_range("max_event_bytes", self.max_event_bytes, 1, 4 * 1024 * 1024)?;
        // `timeout_ms == 0` means unlimited turn wall-clock duration (matching gemini-host.py default).
        validate_range("timeout_ms", self.timeout_ms, 0, 3_600_000)?;
        validate_range(
            "first_byte_timeout_ms",
            self.first_byte_timeout_ms,
            1,
            3_600_000,
        )?;
        validate_range("idle_timeout_ms", self.idle_timeout_ms, 1, 3_600_000)?;
        validate_range("queue_timeout_ms", self.queue_timeout_ms, 0, 3_600_000)?;
        validate_range("max_queue", self.max_queue, 0, 256)?;
        validate_range(
            "circuit_failure_threshold",
            self.circuit_failure_threshold,
            0,
            100,
        )?;
        validate_range("circuit_open_ms", self.circuit_open_ms, 0, 3_600_000)?;
        validate_range("checkpoint_ttl_secs", self.checkpoint_ttl_secs, 1, 604_800)?;
        validate_range("fork_timeout_ms", self.fork_timeout_ms, 1, 120_000)?;
        // A checkpoint must never outlive the session files it points at.
        if self.disk_cleanup
            && self.disk_retention_secs != 0
            && self.disk_retention_secs <= self.checkpoint_ttl_secs
        {
            return Err(KernelError::bad_request(
                "disk_retention_secs must exceed checkpoint_ttl_secs",
            ));
        }
        for account in &mut self.accounts {
            account.validate()?;
        }
        if self.verify_agy_sha256 {
            let expected = self.agy_sha256.as_deref().ok_or_else(|| {
                KernelError::bad_request("agy_sha256 is required when verification is enabled")
            })?;
            if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(KernelError::bad_request(
                    "agy_sha256 must be 64 hexadecimal characters",
                ));
            }
            let file = open_regular(&self.agy_bin, 512 * 1024 * 1024)?;
            let metadata = file.metadata().map_err(|e| {
                KernelError::bad_request(format!("cannot inspect agy executable: {e}"))
            })?;
            if metadata.mode() & 0o022 != 0 || metadata.mode() & 0o111 == 0 {
                return Err(KernelError::bad_request(
                    "agy executable permissions are unsafe or not executable",
                ));
            }
            let digest = hash_file(file, 512 * 1024 * 1024)?;
            if !digest.eq_ignore_ascii_case(expected) {
                return Err(KernelError::bad_request("agy executable SHA-256 mismatch"));
            }
        }
        Ok(())
    }
}
impl AccountConfig {
    pub fn validate(&mut self) -> Result<(), KernelError> {
        let gemini_dir = self.gemini_dir();
        for (name, path) in [
            ("agy_home", &self.agy_home),
            ("gemini_dir", &gemini_dir),
            ("work_dir", &self.work_dir),
            ("run_dir", &self.run_dir),
        ] {
            require_absolute(name, path)?;
        }
        validate_range("account.max_concurrency", self.max_concurrency, 1, 64)?;
        if self.app_data_dir.is_empty()
            || self.app_data_dir.contains('/')
            || self.app_data_dir == "."
            || self.app_data_dir == ".."
        {
            return Err(KernelError::bad_request(
                "app_data_dir must be a single directory name",
            ));
        }
        if self.oauth_proxy_required && !self.netns_transparent_egress {
            let raw = self
                .proxy_url
                .as_deref()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    KernelError::bad_request(
                        "oauth_proxy_required needs transparent egress or proxy_url",
                    )
                })?;
            validate_proxy_url(raw)?;
        } else if let Some(raw) = self.proxy_url.as_deref().filter(|v| !v.is_empty()) {
            validate_proxy_url(raw)?;
        }
        if let Some(seed) = &self.slot_seed {
            crate::fingerprint::SlotSeed::from_hex_or_raw(seed.expose())?;
        }
        if let Some(salt) = &self.session_salt {
            crate::fingerprint::SlotSeed::from_hex_or_raw(salt.expose())?;
        }
        if let Some(timezone) = &self.timezone {
            if !crate::fingerprint::validate_timezone(timezone) {
                return Err(KernelError::bad_request("invalid IANA timezone"));
            }
        }
        if let Some(locale) = &self.locale {
            if !crate::fingerprint::validate_locale(locale) {
                return Err(KernelError::bad_request("invalid locale"));
            }
        }
        Ok(())
    }
}

pub fn validate_proxy_url(raw: &str) -> Result<(), KernelError> {
    let url = Url::parse(raw).map_err(|_| KernelError::bad_request("invalid proxy_url"))?;
    if !matches!(url.scheme(), "http" | "https" | "socks5" | "socks5h")
        || url.host_str().is_none()
        || url.port().is_none()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(KernelError::bad_request(
            "proxy_url must have an allowed scheme, explicit host and port, and no path/query/fragment",
        ));
    }
    Ok(())
}
pub fn valid_proxy_url(raw: &str) -> bool {
    validate_proxy_url(raw).is_ok()
}
fn require_absolute(name: &str, path: &Path) -> Result<(), KernelError> {
    if !path.is_absolute() {
        return Err(KernelError::bad_request(format!(
            "{name} must be an absolute path"
        )));
    }
    Ok(())
}
fn validate_range<T: PartialOrd>(name: &str, value: T, min: T, max: T) -> Result<(), KernelError> {
    if value < min || value > max {
        return Err(KernelError::bad_request(format!(
            "{name} is outside supported bounds"
        )));
    }
    Ok(())
}
fn open_regular_config(path: &Path, max_bytes: u64) -> Result<File, KernelError> {
    let file = open_regular(path, max_bytes)?;
    let metadata = file
        .metadata()
        .map_err(|e| KernelError::bad_request(format!("cannot stat {}: {e}", path.display())))?;
    let euid = unsafe { libc::geteuid() };
    if metadata.mode() & 0o027 != 0 || (metadata.uid() != euid && metadata.uid() != 0) {
        return Err(KernelError::bad_request(format!(
            "{} has unsafe permissions or ownership",
            path.display()
        )));
    }
    Ok(file)
}

fn open_regular(path: &Path, max_bytes: u64) -> Result<File, KernelError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            KernelError::bad_request(format!("cannot safely open {}: {e}", path.display()))
        })?;
    let metadata = file
        .metadata()
        .map_err(|e| KernelError::bad_request(format!("cannot stat {}: {e}", path.display())))?;
    if !metadata.is_file() || metadata.len() > max_bytes {
        return Err(KernelError::bad_request(format!(
            "{} is not an allowed regular file",
            path.display()
        )));
    }
    Ok(file)
}
fn hash_file(mut file: File, limit: u64) -> Result<String, KernelError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| KernelError::bad_request(format!("cannot hash agy executable: {e}")))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > limit {
            return Err(KernelError::bad_request(
                "agy executable exceeds size limit",
            ));
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

impl FromStr for KernelConfig {
    type Err = KernelError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut config: Self =
            serde_json::from_str(s).map_err(|e| KernelError::bad_request(e.to_string()))?;
        config.validate()?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn secret_debug_is_redacted() {
        let secret = SecretString::new("token-value-123456".into());
        assert!(!format!("{secret:?}").contains("token-value"));
    }
    #[test]
    fn rewind_settings_default_safely_and_reject_checkpoints_outliving_their_files() {
        let load = |extra: serde_json::Value| {
            let mut raw = serde_json::json!({
                "run_dir": "/tmp/r", "agy_bin": "/tmp/agy", "internal_token": "0123456789abcdef"
            });
            raw.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            load_from_bytes(raw.to_string().as_bytes())
        };
        let config = load(serde_json::json!({})).unwrap();
        assert_eq!(config.history_guard, HistoryGuardMode::Enforce);
        assert!(config.session_fork && config.disk_cleanup);
        assert_eq!((config.checkpoint_ttl_secs, config.fork_timeout_ms), (7_200, 10_000));
        assert_eq!(config.disk_retention_secs, 86_400);
        assert_eq!(config.max_disk_bytes_per_account, 512 * 1024 * 1024);

        for (raw, mode) in [
            ("off", HistoryGuardMode::Off),
            ("shadow", HistoryGuardMode::Shadow),
            ("enforce", HistoryGuardMode::Enforce),
        ] {
            let config = load(serde_json::json!({"history_guard": raw})).unwrap();
            assert_eq!(config.history_guard, mode);
            assert_eq!(serde_json::to_value(mode).unwrap(), raw);
        }
        assert!(load(serde_json::json!({"history_guard": "maybe"})).is_err());
        assert!(load(serde_json::json!({"disk_retention_secs": 7_200})).is_err());
        assert!(load(serde_json::json!({"disk_retention_secs": 0})).is_ok());
        assert!(load(serde_json::json!({"disk_retention_secs": 60, "disk_cleanup": false})).is_ok());
    }
    #[test]
    fn proxy_url_is_strict() {
        assert!(validate_proxy_url("socks5h://127.0.0.1:1080").is_ok());
        assert!(validate_proxy_url("http://localhost:8080/path").is_err());
        assert!(validate_proxy_url("http://localhost").is_err());
    }
}
