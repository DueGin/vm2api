use crate::error::KernelError;
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use url::Url;

const MAX_BATCH: usize = 64 * 1024;
const MAX_LINE: usize = 4 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibilityDiagnostic {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validation_url: Option<String>,
}

pub struct FifoDiagnostics {
    path: PathBuf,
    stop: Arc<AtomicBool>,
    snapshot: Arc<Mutex<Vec<EligibilityDiagnostic>>>,
    last_retry: Arc<Mutex<Option<String>>>,
    thread: Option<JoinHandle<()>>,
}
impl FifoDiagnostics {
    pub fn create(run_dir: &Path, name: &str) -> Result<Self, KernelError> {
        if name.is_empty() || name.contains('/') {
            return Err(KernelError::bad_request("invalid FIFO name"));
        }
        if !run_dir.exists() {
            fs::create_dir_all(run_dir).map_err(|e| {
                KernelError::worker_unavailable(format!("cannot create FIFO run_dir: {e}"))
            })?;
            let _ = fs::set_permissions(run_dir, fs::Permissions::from_mode(0o700));
        }
        crate::isolation::validate_private_dir(run_dir)?;
        let path = run_dir.join(format!("{name}.fifo"));
        let result = unsafe {
            libc::mkfifo(
                std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
                    .map_err(|_| KernelError::bad_request("invalid FIFO path"))?
                    .as_ptr(),
                0o600,
            )
        };
        if result != 0 {
            return Err(KernelError::worker_unavailable(format!(
                "cannot create diagnostic FIFO: {}",
                std::io::Error::last_os_error()
            )));
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            KernelError::worker_unavailable(format!("cannot secure diagnostic FIFO: {e}"))
        })?;
        let fd = unsafe {
            libc::open(
                std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
                    .expect("validated path")
                    .as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            let _ = fs::remove_file(&path);
            return Err(KernelError::worker_unavailable(format!(
                "cannot open diagnostic FIFO: {}",
                std::io::Error::last_os_error()
            )));
        }
        let stop = Arc::new(AtomicBool::new(false));
        let snapshot = Arc::new(Mutex::new(Vec::new()));
        let thread_stop = Arc::clone(&stop);
        let thread_snapshot = Arc::clone(&snapshot);
        let last_retry = Arc::new(Mutex::new(None));
        let thread_retry = Arc::clone(&last_retry);
        let thread = thread::Builder::new()
            .name("agy-fifo-diagnostics".into())
            .spawn(move || {
                let mut file = unsafe { fs::File::from_raw_fd(fd) };
                let mut pending = Vec::new();
                let mut chunk = [0u8; MAX_BATCH];
                while !thread_stop.load(Ordering::Acquire) {
                    use std::io::Read;
                    match file.read(&mut chunk) {
                        Ok(0) => thread::sleep(Duration::from_millis(10)),
                        Ok(n) => {
                            pending.extend_from_slice(&chunk[..n]);
                            while let Some(end) = pending.iter().position(|b| *b == b'\n') {
                                let mut line = pending.drain(..=end).collect::<Vec<_>>();
                                line.truncate(line.len().saturating_sub(1));
                                if line.len() <= MAX_LINE {
                                    if let Some(reason) = parse_retry_reason(&line) {
                                        *thread_retry
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                            Some(reason);
                                    }
                                    if let Some(item) = parse_diagnostic(&line) {
                                        let mut guard = thread_snapshot
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                                        guard.push(item);
                                        if guard.len() > 8 {
                                            guard.remove(0);
                                        }
                                    }
                                }
                            }
                            if pending.len() > MAX_LINE {
                                pending.clear();
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10))
                        }
                        Err(_) => thread::sleep(Duration::from_millis(25)),
                    }
                }
            })
            .map_err(|e| {
                let _ = fs::remove_file(&path);
                KernelError::worker_unavailable(format!("cannot start diagnostic reader: {e}"))
            })?;
        Ok(Self {
            path,
            stop,
            snapshot,
            last_retry,
            thread: Some(thread),
        })
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn snapshot(&self) -> Vec<EligibilityDiagnostic> {
        self.snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    /// Forgets retry evidence from an earlier turn of a warm session.
    pub fn begin_turn(&self) {
        self.last_retry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }
    /// The upstream error agy is currently retrying silently, if any.
    pub fn last_retry_reason(&self) -> Option<String> {
        self.last_retry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    pub fn snapshot_after_failure(&self) -> Vec<EligibilityDiagnostic> {
        thread::sleep(Duration::from_millis(250));
        self.snapshot()
    }
}
impl Drop for FifoDiagnostics {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

/// Extracts the error from agy's
/// `... Run: attempt 2 failed (Error 429, Message: ..., Status: ...), retrying in 5.4s` lines.
fn parse_retry_reason(line: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(line);
    let (_, rest) = text.split_once(": attempt ")?;
    let (attempt, rest) = rest.split_once(" failed (")?;
    let (reason, _) = rest.rsplit_once("), retrying in ")?;
    (!attempt.is_empty() && attempt.bytes().all(|b| b.is_ascii_digit()))
        .then(|| reason.chars().filter(|ch| !ch.is_control()).take(512).collect())
}

pub(crate) fn parse_diagnostic(line: &[u8]) -> Option<EligibilityDiagnostic> {
    let text = String::from_utf8_lossy(line).to_ascii_lowercase();
    let code = if [
        "not currently available in your location",
        "not available in your country",
        "location unsupported",
        "unsupported region",
        "unsupported location",
        "location is not supported",
    ]
    .iter()
    .any(|needle| text.contains(needle))
    {
        "gemini_location_unsupported"
    } else if [
        "verify your account",
        "verification required",
        "account verification",
        "verify identity",
    ]
    .iter()
    .any(|needle| text.contains(needle))
    {
        "gemini_account_verification_required"
    } else if [
        "account ineligible",
        "not eligible for antigravity",
        "account disabled",
        "account suspended",
        "tos violation",
    ]
    .iter()
    .any(|needle| text.contains(needle))
    {
        "gemini_account_ineligible"
    } else {
        return None;
    };
    let message = String::from_utf8_lossy(line)
        .chars()
        .filter(|ch| !ch.is_control())
        .take(512)
        .collect::<String>();
    let validation_url = if code == "gemini_account_verification_required" {
        find_google_url(&message)
    } else {
        None
    };
    Some(EligibilityDiagnostic {
        code: code.into(),
        message,
        validation_url,
    })
}

const FORBIDDEN_ACTION_QUERY_KEYS: &[&str] = &[
    "code",
    "access_token",
    "refresh_token",
    "id_token",
    "client_secret",
    "password",
    "token",
    "oauth_token",
    "redirect_uri",
    "redirect",
    "redirect_url",
    "return_to",
    "next",
    "dest",
    "destination",
    "url",
    "target",
    "callback",
    "post_logout_redirect_uri",
];

fn find_google_url(message: &str) -> Option<String> {
    for candidate in message.split_whitespace().map(|word| {
        word.trim_matches(|c: char| {
            !c.is_ascii_alphanumeric() && !":/?#[]@!$&'()*+,;=%.-_~".contains(c)
        })
    }) {
        if candidate.len() > 2048 || candidate.contains('#') {
            continue;
        }
        let Ok(url) = Url::parse(candidate) else {
            continue;
        };
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port().is_some()
            || url.fragment().is_some()
            || url.path().starts_with("/o/oauth2/")
        {
            continue;
        }
        let host = url.host_str()?.to_ascii_lowercase();
        let host_allowed = matches!(
            host.as_str(),
            "accounts.google.com" | "support.google.com" | "forms.gle"
        );
        if !host_allowed {
            continue;
        }
        let has_forbidden_query = url.query_pairs().any(|(k, v)| {
            let lk = k.to_ascii_lowercase();
            if FORBIDDEN_ACTION_QUERY_KEYS.contains(&lk.as_str()) {
                return true;
            }
            if lk == "continue" || lk == "followup" {
                let Ok(sub) = Url::parse(&v) else {
                    return true;
                };
                if sub.scheme() != "https"
                    || !sub.username().is_empty()
                    || sub.password().is_some()
                    || sub.port().is_some()
                {
                    return true;
                }
                let sub_host = sub.host_str().unwrap_or("").to_ascii_lowercase();
                if !(sub_host == "google.com" || sub_host.ends_with(".google.com")) {
                    return true;
                }
            }
            false
        });
        if has_forbidden_query {
            continue;
        }
        return Some(url.to_string());
    }
    None
}

/// Removes orphaned `turn-<32hex>.fifo` FIFOs and `.acp-probe-*` temp directories left behind
/// by a previously killed kernel instance inside a validated private `run_dir`.
///
/// MUST only be called at kernel startup before any turns or capability probes run — never
/// during dynamic account registration while active turns may hold live FIFOs.
pub fn sweep_stale_run_artifacts(run_dir: &Path) -> usize {
    if crate::isolation::validate_private_dir(run_dir).is_err() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(run_dir) else {
        return 0;
    };
    let euid = unsafe { libc::geteuid() };
    let mut removed = 0;
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || meta.uid() != euid {
            continue;
        }
        if is_turn_fifo_name(&name) && meta.file_type().is_fifo() {
            if fs::remove_file(&path).is_ok() {
                removed += 1;
            }
        } else if name.starts_with(".acp-probe-") && meta.is_dir() {
            if fs::remove_dir_all(&path).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

fn is_turn_fifo_name(name: &str) -> bool {
    let Some(hex) = name
        .strip_prefix("turn-")
        .and_then(|rest| rest.strip_suffix(".fifo"))
    else {
        return false;
    };
    hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweeps_only_owned_turn_fifos_and_probe_dirs() {
        let dir = std::env::temp_dir().join(format!("agy-sweep-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        let fifo_name = format!("turn-{}", uuid::Uuid::new_v4().simple());
        let fifo_path = dir.join(format!("{fifo_name}.fifo"));
        let cpath = std::ffi::CString::new(fifo_path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);

        // Regular file with turn-*.fifo name must not be touched (not a FIFO).
        let fake_fifo = dir.join(format!("turn-{}.fifo", uuid::Uuid::new_v4().simple()));
        fs::write(&fake_fifo, b"not a fifo").unwrap();
        // Unrelated FIFO must not be touched.
        let other_fifo = dir.join("other.fifo");
        let cother = std::ffi::CString::new(other_fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cother.as_ptr(), 0o600) }, 0);
        // Orphaned .acp-probe-* dir should be removed, while regular files and symlinks stay.
        let probe_dir = dir.join(".acp-probe-1234-abcd");
        fs::create_dir_all(probe_dir.join("run")).unwrap();
        fs::write(probe_dir.join("run/probe.fifo"), b"x").unwrap();
        let outside = std::env::temp_dir().join(format!("agy-sweep-out-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&outside).unwrap();
        let linked_probe = dir.join(".acp-probe-symlink");
        std::os::unix::fs::symlink(&outside, &linked_probe).unwrap();
        let keep_sock = dir.join("kernel.json");
        fs::write(&keep_sock, b"{}").unwrap();

        assert_eq!(sweep_stale_run_artifacts(&dir), 2);
        assert!(!fifo_path.exists());
        assert!(!probe_dir.exists());
        assert!(fake_fifo.exists());
        assert!(other_fifo.exists());
        assert!(outside.exists());
        assert!(keep_sock.exists());

        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }
    #[test]
    fn extracts_the_error_agy_is_silently_retrying() {
        // Captured from agy 1.6.4.
        let line = b"I1228 15:43:34.825039     460 machine_generate.go:599] Run: attempt 2 failed (Error 429, Message: simulated msg, Status: RESOURCE_EXHAUSTED, Details: []), retrying in 5.439325334s";
        assert_eq!(
            parse_retry_reason(line).as_deref(),
            Some("Error 429, Message: simulated msg, Status: RESOURCE_EXHAUSTED, Details: []")
        );
        assert!(parse_retry_reason(b"I1228 server.go:1] attempt failed").is_none());
    }

    #[test]
    fn parses_and_filters_verification_urls() {
        let google = parse_diagnostic(
            b"verification required https://accounts.google.com/signin/v2/continue",
        )
        .unwrap();
        assert_eq!(google.code, "gemini_account_verification_required");
        assert!(google.validation_url.is_some());
        let fake = parse_diagnostic(b"verify your account https://accounts.google.com.evil.test/x")
            .unwrap();
        assert_eq!(fake.code, "gemini_account_verification_required");
        assert!(fake.validation_url.is_none());
        assert_eq!(
            parse_diagnostic(b"location unsupported").unwrap().code,
            "gemini_location_unsupported"
        );
        assert_eq!(
            parse_diagnostic(b"account ineligible").unwrap().code,
            "gemini_account_ineligible"
        );
        // Normal log lines containing generic words must NOT falsely trigger eligibility errors.
        assert!(parse_diagnostic(b"INFO connecting to region us-east-1").is_none());
        assert!(parse_diagnostic(b"DEBUG country code parsed: US").is_none());
        // Forbidden OAuth query params or /o/oauth2/ paths must be stripped.
        let leaky = parse_diagnostic(
            b"verify your account https://accounts.google.com/signin?redirect_uri=https://evil.test",
        )
        .unwrap();
        assert!(leaky.validation_url.is_none());
        let oauth_path = parse_diagnostic(
            b"verify your account https://accounts.google.com/o/oauth2/auth",
        )
        .unwrap();
        assert!(oauth_path.validation_url.is_none());
    }
}
