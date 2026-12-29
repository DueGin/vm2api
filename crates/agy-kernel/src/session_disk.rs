//! agy session files under `<gemini_dir>/<app_data_dir>`.
//!
//! Layout written by agy 1.6.4, verified against the real binary (`tests/agy_fork_conformance.rs`):
//! - `conversations/<uuid>.db` plus SQLite `-wal` / `-shm`: the transcript. A fork copies all of it.
//! - `brain/<uuid>/`: logs, scratch space, and `.user_uploaded/` media. A fork does *not* copy
//!   the media but keeps absolute paths into its source's directory, so a source may only be
//!   deleted together with everything forked from it.
//! - `annotations/<uuid>.pbtxt`: per-conversation UI state.
//!
//! agy has no `session/delete`. Only names that are exactly a canonical UUID are ever touched;
//! shared files (`conversation_summaries.db`, credentials, settings) never match.

use crate::isolation::validate_private_dir;
use std::collections::HashMap;
use std::fs::{self, Metadata};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const CONVERSATIONS: &str = "conversations";
const BRAIN: &str = "brain";
const ANNOTATIONS: &str = "annotations";
const LOG_DIR: &str = "log";
const CLI_LOG_MAX_FILES: usize = 20;
const CLI_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;
const CLI_LOG_MAX_AGE: Duration = Duration::from_secs(6 * 3600);
/// `.pb` is the pre-SQLite transcript format.
const TRANSCRIPT_SUFFIXES: &[&str] = &[".db-wal", ".db-shm", ".db-journal", ".db", ".pb"];

#[derive(Debug, Clone)]
pub struct SessionFiles {
    pub bytes: u64,
    /// Newest modification of any file, i.e. when the session was last written.
    pub modified: SystemTime,
}

pub fn is_session_id(raw: &str) -> bool {
    uuid::Uuid::try_parse(raw).is_ok_and(|id| id.hyphenated().to_string() == raw)
}

/// Returns nothing unless every directory on the way is a private, non-symlink directory.
pub fn scan(app_dir: &Path) -> HashMap<String, SessionFiles> {
    let mut found = HashMap::new();
    if validate_private_dir(app_dir).is_err() {
        return found;
    }
    for (name, meta, _) in entries(app_dir, CONVERSATIONS) {
        if let Some(id) = transcript_id(&name).filter(|_| meta.is_file()) {
            add(&mut found, id, meta.len(), modified(&meta));
        }
    }
    for (name, meta, _) in entries(app_dir, ANNOTATIONS) {
        if let Some(id) = annotation_id(&name).filter(|_| meta.is_file()) {
            add(&mut found, id, meta.len(), modified(&meta));
        }
    }
    for (name, meta, path) in entries(app_dir, BRAIN) {
        if is_session_id(&name) && meta.is_dir() {
            let (bytes, newest) = tree_usage(&path, modified(&meta));
            add(&mut found, &name, bytes, newest);
        }
    }
    found
}

/// Deletes every file of one session. The transcript goes first: whatever an interruption
/// leaves behind no longer loads as a session and is picked up by the next scan.
pub fn remove(app_dir: &Path, session_id: &str) -> bool {
    if !is_session_id(session_id) || validate_private_dir(app_dir).is_err() {
        return false;
    }
    let mut ok = true;
    // The main database first, then its companions.
    let transcripts = TRANSCRIPT_SUFFIXES
        .iter()
        .rev()
        .map(|suffix| (CONVERSATIONS, format!("{session_id}{suffix}")));
    let annotation = (ANNOTATIONS, format!("{session_id}.pbtxt"));
    for (subdir, name) in transcripts.chain([annotation]) {
        if let Some((meta, path)) = owned_entry(&app_dir.join(subdir), &name) {
            ok &= meta.is_file() && fs::remove_file(path).is_ok();
        }
    }
    if let Some((meta, path)) = owned_entry(&app_dir.join(BRAIN), session_id) {
        // `remove_dir_all` unlinks symlinks inside the tree instead of following them.
        ok &= meta.is_dir() && fs::remove_dir_all(path).is_ok();
    }
    ok
}

/// Prunes rotated `log/cli-*.log` files left by `agy` CLI invocations.
///
/// Only touches regular, non-symlink, euid-owned files matching `cli-*.log` inside a validated
/// private `<app_dir>/log` directory. Never touches `cli.log` or other files, and is accounted
/// separately from session disk budgets.
pub fn prune_cli_logs(app_dir: &Path) -> usize {
    prune_cli_logs_with_limits(
        app_dir,
        CLI_LOG_MAX_FILES,
        CLI_LOG_MAX_BYTES,
        CLI_LOG_MAX_AGE,
    )
}

fn prune_cli_logs_with_limits(
    app_dir: &Path,
    max_files: usize,
    max_bytes: u64,
    max_age: Duration,
) -> usize {
    if validate_private_dir(app_dir).is_err() {
        return 0;
    }
    let now = SystemTime::now();
    let mut logs: Vec<(SystemTime, u64, PathBuf)> = entries(app_dir, LOG_DIR)
        .into_iter()
        .filter(|(name, meta, _)| meta.is_file() && is_cli_log_file(name))
        .map(|(_, meta, path)| (modified(&meta), meta.len(), path))
        .collect();
    if logs.is_empty() {
        return 0;
    }
    // Newest first so the newest files within age/count/byte budgets survive.
    logs.sort_by(|a, b| b.0.cmp(&a.0));
    let mut kept_files = 0usize;
    let mut kept_bytes = 0u64;
    let mut deleted = 0usize;
    for (mtime, len, path) in logs {
        let too_old = now.duration_since(mtime).is_ok_and(|age| age > max_age);
        let over_count = kept_files >= max_files;
        let over_bytes = kept_bytes.saturating_add(len) > max_bytes;
        if too_old || over_count || over_bytes {
            if fs::remove_file(&path).is_ok() {
                deleted += 1;
            }
        } else {
            kept_files += 1;
            kept_bytes = kept_bytes.saturating_add(len);
        }
    }
    deleted
}

fn is_cli_log_file(name: &str) -> bool {
    name.strip_prefix("cli-")
        .and_then(|rest| rest.strip_suffix(".log"))
        .is_some_and(|stem| !stem.is_empty())
}

/// `dir/name` if both are ours and neither is a symlink.
fn owned_entry(dir: &Path, name: &str) -> Option<(Metadata, PathBuf)> {
    validate_private_dir(dir).ok()?;
    let path = dir.join(name);
    let meta = fs::symlink_metadata(&path).ok()?;
    let euid = unsafe { libc::geteuid() };
    (!meta.file_type().is_symlink() && meta.uid() == euid).then_some((meta, path))
}

fn entries(app_dir: &Path, subdir: &str) -> Vec<(String, Metadata, PathBuf)> {
    let dir = app_dir.join(subdir);
    if validate_private_dir(&dir).is_err() {
        return Vec::new();
    }
    let Ok(listing) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    listing
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let (meta, path) = owned_entry(&dir, &name)?;
            Some((name, meta, path))
        })
        .collect()
}

fn transcript_id(name: &str) -> Option<&str> {
    TRANSCRIPT_SUFFIXES
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .filter(|id| is_session_id(id))
}

fn annotation_id(name: &str) -> Option<&str> {
    name.strip_suffix(".pbtxt").filter(|id| is_session_id(id))
}

fn modified(meta: &Metadata) -> SystemTime {
    meta.modified().unwrap_or(SystemTime::UNIX_EPOCH)
}

fn add(found: &mut HashMap<String, SessionFiles>, id: &str, bytes: u64, modified: SystemTime) {
    let entry = found.entry(id.to_owned()).or_insert(SessionFiles {
        bytes: 0,
        modified,
    });
    entry.bytes += bytes;
    entry.modified = entry.modified.max(modified);
}

fn tree_usage(root: &Path, root_modified: SystemTime) -> (u64, SystemTime) {
    let mut bytes = 0;
    let mut newest = root_modified;
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(listing) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in listing.flatten() {
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            newest = newest.max(modified(&meta));
            if meta.is_dir() {
                pending.push(entry.path());
            } else if meta.is_file() {
                bytes += meta.len();
            }
        }
    }
    (bytes, newest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, symlink};

    #[test]
    fn only_exact_uuid_names_inside_private_directories_are_touched() {
        let app = std::env::temp_dir().join(format!("agy-disk-{}", uuid::Uuid::new_v4().simple()));
        let mkdir = |path: &Path| {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .unwrap();
        };
        let id = "4caca8ad-4700-4285-ac35-8dd6118f43da";
        let conversations = app.join(CONVERSATIONS);
        let brain = app.join(BRAIN).join(id);
        mkdir(&conversations);
        mkdir(&brain.join(".user_uploaded"));
        mkdir(&app.join(ANNOTATIONS));
        let outside = app.join("outside");
        mkdir(&outside);
        for path in [
            conversations.join(format!("{id}.db")),
            conversations.join(format!("{id}.db-wal")),
            brain.join(".user_uploaded/media.png"),
            app.join(ANNOTATIONS).join(format!("{id}.pbtxt")),
            // Never ours to delete.
            app.join("conversation_summaries.db"),
            conversations.join("notes.db"),
            conversations.join(format!("{}.db", id.replace('-', ""))),
            conversations.join(format!("x{id}.db")),
            outside.join("keep"),
        ] {
            fs::write(path, b"12345").unwrap();
        }
        symlink(&outside, brain.join("link")).unwrap();
        let linked = "b12f723b-c845-4b62-8d24-60d205747bce";
        symlink(&outside, app.join(BRAIN).join(linked)).unwrap();
        symlink(outside.join("keep"), conversations.join(format!("{linked}.db"))).unwrap();

        assert!(is_session_id(id) && !is_session_id(&id.to_uppercase()));
        let found = scan(&app);
        assert_eq!(found.keys().collect::<Vec<_>>(), [id]);
        assert_eq!(found[id].bytes, 20);

        assert!(!remove(&app, "../outside") && !remove(&app, ""));
        remove(&app, linked);
        assert!(remove(&app, id));
        assert!(scan(&app).is_empty());
        assert!(!brain.exists());
        assert!(outside.join("keep").exists());
        assert_eq!(fs::read_dir(&conversations).unwrap().count(), 4);
        assert!(app.join("conversation_summaries.db").exists());

        // A symlinked subdirectory is ignored as a whole.
        fs::rename(&conversations, app.join("moved")).unwrap();
        symlink(app.join("moved"), &conversations).unwrap();
        fs::write(app.join("moved").join(format!("{id}.db")), b"1").unwrap();
        assert!(scan(&app).is_empty());
        remove(&app, id);
        assert!(app.join("moved").join(format!("{id}.db")).exists());
        fs::remove_dir_all(&app).unwrap();
    }

    #[test]
    fn prunes_only_rotated_cli_logs_respecting_count_bytes_and_symlinks() {
        let app = std::env::temp_dir().join(format!("agy-logs-{}", uuid::Uuid::new_v4().simple()));
        let log_dir = app.join(LOG_DIR);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&log_dir)
            .unwrap();
        let outside = app.join("outside.log");
        fs::write(&outside, b"keep").unwrap();
        fs::write(log_dir.join("cli.log"), b"active-log").unwrap();
        symlink(&outside, log_dir.join("cli-symlink.log")).unwrap();

        let base = SystemTime::now() - Duration::from_secs(120);
        for i in 0..5u64 {
            let path = log_dir.join(format!("cli-20261230_00000{i}.log"));
            fs::write(&path, vec![b'x'; 10]).unwrap();
            let ts = base + Duration::from_secs(i * 10);
            let file = fs::File::options().write(true).open(&path).unwrap();
            let _ = file.set_modified(ts);
        }

        // Keep at most 2 newest files (<= 25 bytes) and never touch cli.log or symlink target.
        let deleted = prune_cli_logs_with_limits(&app, 2, 25, Duration::from_secs(3600));
        assert_eq!(deleted, 3);
        assert!(log_dir.join("cli.log").exists());
        assert!(outside.exists());
        assert!(log_dir.join("cli-20261230_000004.log").exists());
        assert!(log_dir.join("cli-20261230_000003.log").exists());
        assert!(!log_dir.join("cli-20261230_000002.log").exists());
        fs::remove_dir_all(&app).unwrap();
    }
}
