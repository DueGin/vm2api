//! Conversation lineages: which ACP sessions belong together, and where they can be forked.
//!
//! A lineage is a conversation plus everything branched off it. It owns
//! - checkpoints: `(session, step)` pairs indexed by the canonical history hash they contain,
//! - the set of agy sessions created for it, which share media files and are deleted together,
//! - one stable private working directory.
//!
//! Live processes hold a [`LineageLease`]; a leased lineage is never evicted or deleted.
//! Every lock here is synchronous and released before the caller can `.await`.

use crate::{
    acp::ForkMessageId,
    config::{HistoryGuardMode, KernelConfig},
    error::KernelError,
    history::{HistoryHash, NormalizedAssistant},
    isolation::{prepare_workspace, remove_workspace, sweep_workspaces, workspace_path},
    protocol::ParsedTurn,
    session_disk,
};
use dashmap::DashMap;
use parking_lot::Mutex as SyncMutex;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant, SystemTime};

pub const MAX_CHECKPOINTS_PER_LINEAGE: usize = 64;
pub const MAX_LINEAGES_PER_ACCOUNT: usize = 512;
pub const MAX_CHECKPOINTS_PER_ACCOUNT: usize = 4096;
/// Predicted key, echoed key, and room for one more client serialization.
const MAX_KEYS_PER_CHECKPOINT: usize = 4;
/// Session groups remembered for joint deletion after their lineage is gone.
const MAX_RETIRED_GROUPS: usize = 4096;
/// The byte budget never touches files this fresh: they may belong to a session that agy has
/// just created and the kernel has not registered yet.
const BUDGET_MIN_AGE: Duration = Duration::from_secs(300);

#[derive(Debug, Clone)]
pub struct LineagePolicy {
    pub guard: HistoryGuardMode,
    pub session_fork: bool,
    pub checkpoint_ttl: Duration,
    pub fork_timeout: Duration,
    pub disk_cleanup: bool,
    pub disk_retention: Option<Duration>,
    pub max_disk_bytes: Option<u64>,
}

impl LineagePolicy {
    /// Checkpoints are only trustworthy while every continued session is known to match its
    /// request history, so forking depends on the guard being enforced.
    pub fn forks_enabled(&self) -> bool {
        self.session_fork && self.guard == HistoryGuardMode::Enforce
    }
}

impl From<&KernelConfig> for LineagePolicy {
    fn from(config: &KernelConfig) -> Self {
        Self {
            guard: config.history_guard,
            session_fork: config.session_fork,
            checkpoint_ttl: Duration::from_secs(config.checkpoint_ttl_secs),
            fork_timeout: Duration::from_millis(config.fork_timeout_ms),
            disk_cleanup: config.disk_cleanup,
            disk_retention: (config.disk_retention_secs != 0)
                .then(|| Duration::from_secs(config.disk_retention_secs)),
            max_disk_bytes: (config.max_disk_bytes_per_account != 0)
                .then_some(config.max_disk_bytes_per_account),
        }
    }
}

impl Default for LineagePolicy {
    fn default() -> Self {
        Self::from(&KernelConfig::default())
    }
}

/// `x-craggemini-lineage-state`: what the gateway knows about this request's history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineageState {
    /// The gateway matched the history against this conversation's recorded head.
    Verified,
    Branched,
    Unverified,
}

impl LineageState {
    pub fn parse(raw: Option<&str>) -> Self {
        match raw {
            Some("verified") => Self::Verified,
            Some("branched") => Self::Branched,
            _ => Self::Unverified,
        }
    }
}

/// What a live ACP session contains: the last request it was sent and the answer to it.
#[derive(Debug, Clone)]
pub struct Head {
    pub input_hash: HistoryHash,
    pub input_segments: usize,
    pub emitted: NormalizedAssistant,
    /// Checkpoint of the answer, waiting for the client's own rendering as a second key.
    pub checkpoint_key: Option<HistoryHash>,
    /// A tool-result request carried a history that differs from what the session holds. Only
    /// the gateway's word can continue such a session, and it never yields checkpoints.
    pub diverged: bool,
}

impl Head {
    /// The request adds exactly one answer and one user turn to what the session holds.
    pub fn is_continued_by(&self, turn: &ParsedTurn, state: LineageState) -> bool {
        if turn.segment_count != self.input_segments + 2 {
            return false;
        }
        state == LineageState::Verified || (!self.diverged && self.matches_history_of(turn))
    }

    fn matches_history_of(&self, turn: &ParsedTurn) -> bool {
        turn.segment_hashes.get(self.input_segments) == Some(&self.input_hash)
            && turn
                .last_assistant_segment
                .as_ref()
                .is_some_and(|echoed| echoed.relaxed_eq(&self.emitted))
    }
}

/// A completed turn that `session/fork` can branch from. Step ids only mean something inside
/// their own session, so the pair is never taken apart.
#[derive(Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub acp_session_id: String,
    pub message_id: ForkMessageId,
    pub session_identity: [u8; 32],
}

struct CheckpointEntry {
    keys: Vec<HistoryHash>,
    checkpoint: Arc<Checkpoint>,
    last_used: Instant,
}

struct Lineage {
    checkpoints: Vec<CheckpointEntry>,
    sessions: HashSet<String>,
    last_used: Instant,
    pins: usize,
    /// Remove as soon as nothing is running on it.
    closing: bool,
}

impl Lineage {
    fn new() -> Self {
        Self {
            checkpoints: Vec::new(),
            sessions: HashSet::new(),
            last_used: Instant::now(),
            pins: 0,
            closing: false,
        }
    }

    fn expired(&self, ttl: Duration) -> bool {
        self.pins == 0 && self.last_used.elapsed() >= ttl
    }
}

/// Sessions of a removed lineage. A fork references its source's media, so they stay together.
struct RetiredGroup {
    sessions: HashSet<String>,
    last_used: Instant,
}

#[derive(Default)]
pub struct LineageStats {
    pub continued: AtomicU64,
    pub resets: AtomicU64,
    pub shadow_mismatch: AtomicU64,
    pub tool_history_mismatch: AtomicU64,
    pub fork_ok: AtomicU64,
    pub fork_fallback: AtomicU64,
    pub resume_ok: AtomicU64,
    pub resume_fallback: AtomicU64,
    pub disk_bytes: AtomicU64,
    pub disk_sessions_deleted: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskReport {
    pub deleted_sessions: usize,
    pub remaining_bytes: u64,
}

pub struct LineageStore {
    work_dir: PathBuf,
    ttl: Duration,
    lineages: DashMap<String, SyncMutex<Lineage>>,
    retired: SyncMutex<Vec<RetiredGroup>>,
    pub stats: LineageStats,
}

impl LineageStore {
    pub fn new(work_dir: PathBuf, ttl: Duration) -> Arc<Self> {
        Arc::new(Self {
            work_dir,
            ttl,
            lineages: DashMap::new(),
            retired: SyncMutex::new(Vec::new()),
            stats: LineageStats::default(),
        })
    }

    /// Pins the lineage, creating it and its working directory if needed.
    pub fn lease(self: &Arc<Self>, key: &str) -> Result<LineageLease, KernelError> {
        self.make_room(key);
        // Creating the directory under the entry lock keeps a concurrent eviction of the same
        // lineage from deleting it again.
        let entry = self
            .lineages
            .entry(key.to_owned())
            .or_insert_with(|| SyncMutex::new(Lineage::new()));
        let mut lineage = entry.lock();
        let cwd = prepare_workspace(&self.work_dir, key)?;
        if lineage.expired(self.ttl) {
            lineage.checkpoints.clear();
        }
        lineage.closing = false;
        Ok(self.pin(key, cwd, &mut lineage))
    }

    /// A private lineage that disappears together with the returned lease.
    pub fn lease_ephemeral(self: &Arc<Self>) -> Result<LineageLease, KernelError> {
        let lease = self.lease(&format!("ephemeral:{}", uuid::Uuid::new_v4()))?;
        self.with_lineage(&lease.key, |lineage| lineage.closing = true);
        Ok(lease)
    }

    /// Finds the checkpoint holding exactly the history `prefix` and pins its lineage in the
    /// same step, so its session files cannot be deleted before the fork reads them.
    pub fn lease_checkpoint(
        self: &Arc<Self>,
        key: &str,
        prefix: &HistoryHash,
        session_identity: &[u8; 32],
    ) -> Option<(LineageLease, Arc<Checkpoint>)> {
        let entry = self.lineages.get(key)?;
        let mut lineage = entry.lock();
        if lineage.expired(self.ttl) || lineage.closing {
            return None;
        }
        let found = lineage.checkpoints.iter_mut().find(|entry| {
            entry.keys.contains(prefix) && entry.checkpoint.session_identity == *session_identity
        })?;
        found.last_used = Instant::now();
        let checkpoint = Arc::clone(&found.checkpoint);
        let cwd = prepare_workspace(&self.work_dir, key).ok()?;
        Some((self.pin(key, cwd, &mut lineage), checkpoint))
    }

    fn pin(self: &Arc<Self>, key: &str, cwd: PathBuf, lineage: &mut Lineage) -> LineageLease {
        lineage.pins += 1;
        lineage.last_used = Instant::now();
        LineageLease {
            store: Arc::clone(self),
            key: key.to_owned(),
            cwd,
        }
    }

    /// True while `session_id` is still tracked, i.e. its files have not been deleted.
    pub fn owns_session(&self, key: &str, session_id: &str) -> bool {
        self.with_lineage(key, |lineage| lineage.sessions.contains(session_id))
            .unwrap_or(false)
    }

    fn with_lineage<T>(&self, key: &str, action: impl FnOnce(&mut Lineage) -> T) -> Option<T> {
        let entry = self.lineages.get(key)?;
        let mut lineage = entry.lock();
        Some(action(&mut lineage))
    }

    pub fn commit_checkpoint(&self, key: &str, prefix: HistoryHash, checkpoint: Checkpoint) {
        self.with_lineage(key, |lineage| {
            if lineage.closing {
                return;
            }
            // Regenerating the same answer yields the same key; the newest session wins.
            detach_key(&mut lineage.checkpoints, &prefix);
            if lineage.checkpoints.len() >= MAX_CHECKPOINTS_PER_LINEAGE {
                evict_oldest(&mut lineage.checkpoints);
            }
            lineage.checkpoints.push(CheckpointEntry {
                keys: vec![prefix],
                checkpoint: Arc::new(checkpoint),
                last_used: Instant::now(),
            });
        });
        self.enforce_checkpoint_limit();
    }

    /// Registers the client's own rendering of an answer as a second key. A later rewind sends
    /// exactly those bytes again, whatever the gateway or client changed about the original.
    pub fn alias_checkpoint(&self, key: &str, known: &HistoryHash, echoed: HistoryHash) {
        if *known == echoed {
            return;
        }
        self.with_lineage(key, |lineage| {
            if !lineage.checkpoints.iter().any(|e| e.keys.contains(known)) {
                return;
            }
            detach_key(&mut lineage.checkpoints, &echoed);
            if let Some(entry) = lineage
                .checkpoints
                .iter_mut()
                .find(|entry| entry.keys.contains(known))
            {
                if entry.keys.len() >= MAX_KEYS_PER_CHECKPOINT {
                    entry.keys.remove(1);
                }
                entry.keys.push(echoed);
                entry.last_used = Instant::now();
            }
        });
    }

    /// Forgets a checkpoint agy refused, or all of its session's when the session is gone.
    pub fn evict_checkpoint(&self, key: &str, stale: &Checkpoint, whole_session: bool) {
        self.with_lineage(key, |lineage| {
            lineage.checkpoints.retain(|entry| {
                if whole_session {
                    entry.checkpoint.acp_session_id != stale.acp_session_id
                } else {
                    *entry.checkpoint != *stale
                }
            });
        });
    }

    pub fn clear_checkpoints(&self, key: &str) {
        self.with_lineage(key, |lineage| lineage.checkpoints.clear());
    }

    /// Ends a lineage: no checkpoint survives, and it goes away once nothing runs on it.
    pub fn retire(&self, key: &str) {
        self.with_lineage(key, |lineage| {
            lineage.checkpoints.clear();
            lineage.closing = true;
        });
        self.remove_if(key, |lineage| lineage.pins == 0);
    }

    pub fn retire_all(&self) {
        for key in self.keys() {
            self.retire(&key);
        }
    }

    pub fn reap_expired(&self) {
        for key in self.keys() {
            self.remove_if(&key, |lineage| lineage.expired(self.ttl));
        }
    }

    fn keys(&self) -> Vec<String> {
        self.lineages.iter().map(|e| e.key().clone()).collect()
    }

    pub fn lineage_count(&self) -> usize {
        self.lineages.len()
    }

    pub fn checkpoint_count(&self) -> usize {
        self.lineages
            .iter()
            .map(|entry| entry.value().lock().checkpoints.len())
            .sum()
    }

    fn release(&self, key: &str) {
        self.with_lineage(key, |lineage| {
            lineage.pins = lineage.pins.saturating_sub(1);
            lineage.last_used = Instant::now();
        });
        self.remove_if(key, |lineage| lineage.pins == 0 && lineage.closing);
    }

    fn remove_if(&self, key: &str, condition: impl Fn(&Lineage) -> bool) {
        if let Some(lineage) = self.take_if(key, condition) {
            self.remember_group(lineage.sessions, lineage.last_used);
        }
    }

    fn take_if(&self, key: &str, condition: impl Fn(&Lineage) -> bool) -> Option<Lineage> {
        let (_, lineage) = self.lineages.remove_if(key, |_, lineage| {
            let remove = condition(&lineage.lock());
            if remove {
                remove_workspace(&self.work_dir, key);
            }
            remove
        })?;
        Some(lineage.into_inner())
    }

    /// A single session needs no group: the file scan finds it on its own.
    fn remember_group(&self, sessions: HashSet<String>, last_used: Instant) {
        if sessions.len() < 2 {
            return;
        }
        let mut retired = self.retired.lock();
        if retired.len() >= MAX_RETIRED_GROUPS {
            if let Some(oldest) = (0..retired.len()).min_by_key(|&i| retired[i].last_used) {
                retired.swap_remove(oldest);
            }
        }
        retired.push(RetiredGroup {
            sessions,
            last_used,
        });
    }

    fn make_room(&self, incoming: &str) {
        while self.lineages.len() >= MAX_LINEAGES_PER_ACCOUNT
            && !self.lineages.contains_key(incoming)
        {
            let oldest = self
                .lineages
                .iter()
                .filter_map(|entry| {
                    let lineage = entry.value().lock();
                    (lineage.pins == 0).then(|| (lineage.last_used, entry.key().clone()))
                })
                .min();
            // Everything pinned: bounded by the live-process limits, not by this one.
            let Some((_, key)) = oldest else { return };
            self.remove_if(&key, |lineage| lineage.pins == 0);
        }
    }

    fn enforce_checkpoint_limit(&self) {
        while self.checkpoint_count() > MAX_CHECKPOINTS_PER_ACCOUNT {
            let oldest = self
                .lineages
                .iter()
                .filter_map(|entry| {
                    let lineage = entry.value().lock();
                    let used = lineage.checkpoints.iter().map(|c| c.last_used).min()?;
                    Some((used, entry.key().clone()))
                })
                .min();
            let Some((_, key)) = oldest else { return };
            self.with_lineage(&key, |lineage| evict_oldest(&mut lineage.checkpoints));
        }
    }

    /// Deletes session files that are too old or exceed the byte budget. Blocking.
    ///
    /// Sessions are only ever deleted as whole groups, because a fork silently loses its images
    /// once its source is gone. Deleting an idle lineage early is safe: its next turn finds no
    /// session to continue and replays the full history.
    pub fn collect_garbage(&self, app_dir: &Path, policy: &LineagePolicy) -> DiskReport {
        let mut report = DiskReport::default();
        if !policy.disk_cleanup {
            return report;
        }
        let mut files = session_disk::scan(app_dir);
        report.remaining_bytes = files.values().map(|session| session.bytes).sum();
        let mut groups = self.group_sessions(&mut files);
        groups.sort_by_key(|group| group.modified);
        let now = SystemTime::now();
        for group in groups {
            let age = now.duration_since(group.modified).unwrap_or(Duration::ZERO);
            let too_old = policy.disk_retention.is_some_and(|limit| age > limit);
            let over_budget = policy
                .max_disk_bytes
                .is_some_and(|limit| report.remaining_bytes > limit)
                && age >= BUDGET_MIN_AGE;
            if !(too_old || over_budget) || !self.release_group(&group) {
                continue;
            }
            for session in &group.sessions {
                if session_disk::remove(app_dir, session) {
                    report.deleted_sessions += 1;
                }
            }
            report.remaining_bytes = report.remaining_bytes.saturating_sub(group.bytes);
        }
        if let Some(retention) = policy.disk_retention {
            let in_use = self
                .lineages
                .iter()
                .map(|entry| workspace_path(&self.work_dir, entry.key()))
                .collect();
            sweep_workspaces(&self.work_dir, &in_use, retention);
        }
        self.stats
            .disk_bytes
            .store(report.remaining_bytes, Ordering::Relaxed);
        self.stats
            .disk_sessions_deleted
            .fetch_add(report.deleted_sessions as u64, Ordering::Relaxed);
        report
    }

    fn group_sessions(
        &self,
        files: &mut HashMap<String, session_disk::SessionFiles>,
    ) -> Vec<DiskGroup> {
        let now = SystemTime::now();
        let mut groups = Vec::new();
        let mut claim = |owner, sessions: Vec<String>, last_used: Option<Instant>| {
            let mut group = DiskGroup {
                owner,
                bytes: 0,
                // A read-only use leaves no trace on disk, so the lineage's own clock counts too.
                modified: last_used
                    .and_then(|at| now.checked_sub(at.elapsed()))
                    .unwrap_or(SystemTime::UNIX_EPOCH),
                sessions: Vec::new(),
            };
            for id in sessions {
                if let Some(found) = files.remove(&id) {
                    group.bytes += found.bytes;
                    group.modified = group.modified.max(found.modified);
                    group.sessions.push(id);
                }
            }
            if !group.sessions.is_empty() {
                groups.push(group);
            }
        };
        for entry in &self.lineages {
            let (sessions, last_used) = {
                let lineage = entry.value().lock();
                (lineage.sessions.iter().cloned().collect(), lineage.last_used)
            };
            claim(Owner::Lineage(entry.key().clone()), sessions, Some(last_used));
        }
        let mut retired = self.retired.lock();
        for group in retired.iter() {
            let sessions = group.sessions.iter().cloned().collect();
            claim(Owner::Nobody, sessions, Some(group.last_used));
        }
        let orphans: Vec<String> = files.keys().cloned().collect();
        for id in orphans {
            claim_orphan(files, id, &mut groups);
        }
        // Groups whose files are all gone have served their purpose.
        let present: HashSet<&String> = groups.iter().flat_map(|group| &group.sessions).collect();
        retired.retain(|group| group.sessions.iter().any(|id| present.contains(id)));
        groups
    }

    /// Makes sure nothing can start using the group anymore; `false` if something already does.
    fn release_group(&self, group: &DiskGroup) -> bool {
        match &group.owner {
            Owner::Lineage(key) => self.take_if(key, |lineage| lineage.pins == 0).is_some(),
            Owner::Nobody => true,
        }
    }
}

enum Owner {
    Lineage(String),
    Nobody,
}

struct DiskGroup {
    owner: Owner,
    sessions: Vec<String>,
    bytes: u64,
    modified: SystemTime,
}

fn claim_orphan(
    files: &mut HashMap<String, session_disk::SessionFiles>,
    id: String,
    groups: &mut Vec<DiskGroup>,
) {
    if let Some(found) = files.remove(&id) {
        groups.push(DiskGroup {
            owner: Owner::Nobody,
            sessions: vec![id],
            bytes: found.bytes,
            modified: found.modified,
        });
    }
}

fn detach_key(checkpoints: &mut Vec<CheckpointEntry>, key: &HistoryHash) {
    for entry in checkpoints.iter_mut() {
        entry.keys.retain(|known| known != key);
    }
    checkpoints.retain(|entry| !entry.keys.is_empty());
}

fn evict_oldest(checkpoints: &mut Vec<CheckpointEntry>) {
    if let Some(oldest) = (0..checkpoints.len()).min_by_key(|&i| checkpoints[i].last_used) {
        checkpoints.remove(oldest);
    }
}

/// Keeps a lineage, its session files and its working directory alive while in use.
pub struct LineageLease {
    store: Arc<LineageStore>,
    key: String,
    cwd: PathBuf,
}

impl LineageLease {
    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    pub fn track_session(&self, session_id: &str) {
        self.store.with_lineage(&self.key, |lineage| {
            lineage.sessions.insert(session_id.to_owned());
        });
    }
}

impl Drop for LineageLease {
    fn drop(&mut self) {
        self.store.release(&self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::SegmentBuilder;
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;

    struct Dirs(PathBuf);

    impl Dirs {
        fn new() -> Self {
            let root = std::env::temp_dir()
                .join(format!("agy-lineage-{}", uuid::Uuid::new_v4().simple()));
            for dir in ["work", "app/conversations", "app/brain"] {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(root.join(dir))
                    .unwrap();
            }
            Self(root)
        }

        fn store(&self, ttl: Duration) -> Arc<LineageStore> {
            LineageStore::new(self.0.join("work"), ttl)
        }

        fn app(&self) -> PathBuf {
            self.0.join("app")
        }

        /// A session of `bytes` bytes, last written `age` ago.
        fn session(&self, bytes: usize, age: Duration) -> String {
            let id = uuid::Uuid::new_v4().to_string();
            let path = self.app().join(format!("conversations/{id}.db"));
            fs::write(&path, vec![0; bytes]).unwrap();
            fs::File::open(&path)
                .unwrap()
                .set_modified(SystemTime::now() - age)
                .unwrap();
            id
        }

        fn has(&self, id: &str) -> bool {
            session_disk::scan(&self.app()).contains_key(id)
        }
    }

    impl Drop for Dirs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const HOUR: Duration = Duration::from_secs(3600);
    const IDENTITY: [u8; 32] = [7; 32];

    fn key(n: usize) -> HistoryHash {
        let mut hash = [0; 32];
        hash[..8].copy_from_slice(&(n as u64).to_be_bytes());
        hash
    }

    fn checkpoint(session: &str, step: usize) -> Checkpoint {
        Checkpoint {
            acp_session_id: session.into(),
            message_id: ForkMessageId::parse(&format!("step-{step}")).unwrap(),
            session_identity: IDENTITY,
        }
    }

    fn step(store: &Arc<LineageStore>, lineage: &str, hash: HistoryHash) -> Option<String> {
        store
            .lease_checkpoint(lineage, &hash, &IDENTITY)
            .map(|(_, found)| found.message_id.as_str().to_owned())
    }

    fn policy(retention: Option<Duration>, max_bytes: Option<u64>) -> LineagePolicy {
        LineagePolicy {
            disk_retention: retention,
            max_disk_bytes: max_bytes,
            ..LineagePolicy::default()
        }
    }

    #[test]
    fn predicted_and_echoed_keys_find_the_same_checkpoint() {
        let dirs = Dirs::new();
        let store = dirs.store(HOUR);
        let lease = store.lease("a").unwrap();
        store.commit_checkpoint("a", key(1), checkpoint("s", 1));
        store.alias_checkpoint("a", &key(1), key(2));
        store.alias_checkpoint("a", &key(99), key(3));
        assert_eq!(step(&store, "a", key(1)).unwrap(), "step-1");
        assert_eq!(step(&store, "a", key(2)).unwrap(), "step-1");
        assert!(step(&store, "a", key(3)).is_none());
        assert!(step(&store, "b", key(1)).is_none());
        assert!(store.lease_checkpoint("a", &key(1), &[0; 32]).is_none());
        assert_eq!(store.checkpoint_count(), 1);

        // A regenerated identical answer supersedes the key, not the alias.
        store.commit_checkpoint("a", key(1), checkpoint("t", 9));
        assert_eq!(step(&store, "a", key(1)).unwrap(), "step-9");
        assert_eq!(step(&store, "a", key(2)).unwrap(), "step-1");
        for alias in 10..20 {
            store.alias_checkpoint("a", &key(1), key(alias));
        }
        assert_eq!(step(&store, "a", key(1)).unwrap(), "step-9");
        assert!(step(&store, "a", key(10)).is_none());
        assert_eq!(step(&store, "a", key(19)).unwrap(), "step-9");

        store.commit_checkpoint("a", key(30), checkpoint("t", 11));
        store.evict_checkpoint("a", &checkpoint("t", 9), false);
        assert!(step(&store, "a", key(1)).is_none());
        assert_eq!(step(&store, "a", key(30)).unwrap(), "step-11");
        store.evict_checkpoint("a", &checkpoint("t", 9), true);
        assert!(step(&store, "a", key(30)).is_none());
        assert_eq!(step(&store, "a", key(2)).unwrap(), "step-1");
        drop(lease);
    }

    #[test]
    fn checkpoint_and_lineage_limits_evict_the_least_recently_used() {
        let dirs = Dirs::new();
        let store = dirs.store(HOUR);
        drop(store.lease("a").unwrap());
        for n in 0..MAX_CHECKPOINTS_PER_LINEAGE {
            store.commit_checkpoint("a", key(n), checkpoint("s", n));
        }
        assert!(step(&store, "a", key(0)).is_some(), "touch the oldest");
        store.commit_checkpoint("a", key(1000), checkpoint("s", 1000));
        assert_eq!(store.checkpoint_count(), MAX_CHECKPOINTS_PER_LINEAGE);
        assert!(step(&store, "a", key(0)).is_some());
        assert!(step(&store, "a", key(1)).is_none());

        let pinned = store.lease("a").unwrap();
        for n in 1..MAX_LINEAGES_PER_ACCOUNT {
            drop(store.lease(&format!("l{n}")).unwrap());
        }
        assert_eq!(store.lineage_count(), MAX_LINEAGES_PER_ACCOUNT);
        let evicted_workspace = workspace_path(&store.work_dir, "l1");
        assert!(evicted_workspace.exists());
        drop(store.lease("one-more").unwrap());
        assert_eq!(store.lineage_count(), MAX_LINEAGES_PER_ACCOUNT);
        assert!(!store.lineages.contains_key("l1") && !evicted_workspace.exists());
        assert!(store.lineages.contains_key("a"), "in use, although oldest");
        drop(pinned);

        for lineage in 2..=(MAX_CHECKPOINTS_PER_ACCOUNT / MAX_CHECKPOINTS_PER_LINEAGE + 1) {
            for n in 0..MAX_CHECKPOINTS_PER_LINEAGE {
                store.commit_checkpoint(&format!("l{lineage}"), key(n), checkpoint("s", n));
            }
        }
        assert_eq!(store.checkpoint_count(), MAX_CHECKPOINTS_PER_ACCOUNT);
        assert!(step(&store, "a", key(2)).is_none(), "account-wide LRU");
        assert!(step(&store, "l2", key(0)).is_some());
    }

    #[test]
    fn idle_lineages_expire_but_leased_ones_do_not() {
        let dirs = Dirs::new();
        let store = dirs.store(Duration::from_millis(80));
        let lease = store.lease("a").unwrap();
        store.commit_checkpoint("a", key(1), checkpoint("s", 1));
        std::thread::sleep(Duration::from_millis(120));
        store.reap_expired();
        assert!(step(&store, "a", key(1)).is_some(), "in use");
        drop(lease);
        std::thread::sleep(Duration::from_millis(120));
        assert!(step(&store, "a", key(1)).is_none(), "expired before the reaper ran");
        // Re-opening an expired lineage does not bring its checkpoints back.
        drop(store.lease("a").unwrap());
        assert!(step(&store, "a", key(1)).is_none());
        std::thread::sleep(Duration::from_millis(120));
        store.reap_expired();
        assert_eq!(store.lineage_count(), 0);
        assert!(!workspace_path(&store.work_dir, "a").exists());
    }

    #[test]
    fn a_retired_lineage_ends_with_its_last_user() {
        let dirs = Dirs::new();
        let store = dirs.store(HOUR);
        let lease = store.lease("a").unwrap();
        store.commit_checkpoint("a", key(1), checkpoint("s", 1));
        store.retire_all();
        assert!(step(&store, "a", key(1)).is_none());
        store.commit_checkpoint("a", key(2), checkpoint("s", 2));
        assert_eq!(store.checkpoint_count(), 0, "a turn from before the reset");
        assert!(lease.cwd().exists());
        let cwd = lease.cwd().to_owned();
        drop(lease);
        assert_eq!(store.lineage_count(), 0);
        assert!(!cwd.exists());

        let ephemeral = store.lease_ephemeral().unwrap();
        assert_eq!(store.lineage_count(), 1);
        drop(ephemeral);
        assert_eq!(store.lineage_count(), 0);
    }

    #[test]
    fn retention_deletes_whole_groups_only() {
        let dirs = Dirs::new();
        let store = dirs.store(Duration::from_millis(50));
        let old = Duration::from_secs(48 * 3600);
        let retention = policy(Some(24 * HOUR), None);

        // Source untouched for days, its fork written an hour ago.
        let (source, fork) = (dirs.session(10, old), dirs.session(10, HOUR));
        let lease = store.lease("a").unwrap();
        lease.track_session(&source);
        lease.track_session(&fork);
        let (orphan, recent) = (dirs.session(10, old), dirs.session(10, HOUR));
        let report = store.collect_garbage(&dirs.app(), &retention);
        assert_eq!((report.deleted_sessions, report.remaining_bytes), (1, 30));
        assert!(!dirs.has(&orphan) && dirs.has(&recent));
        assert!(dirs.has(&source) && dirs.has(&fork));

        // The lineage itself is gone; the relationship is still respected.
        drop(lease);
        std::thread::sleep(Duration::from_millis(80));
        store.reap_expired();
        assert_eq!(store.lineage_count(), 0);
        assert_eq!(store.collect_garbage(&dirs.app(), &retention).deleted_sessions, 0);
        // The group ages by its youngest member and then goes in one piece.
        fs::remove_file(dirs.app().join(format!("conversations/{fork}.db"))).unwrap();
        store.retired.lock()[0].last_used = Instant::now();
        assert_eq!(store.collect_garbage(&dirs.app(), &retention).deleted_sessions, 0);
        let soon = policy(Some(Duration::from_millis(1)), None);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(store.collect_garbage(&dirs.app(), &soon).deleted_sessions, 2);
        assert!(session_disk::scan(&dirs.app()).is_empty());
        store.collect_garbage(&dirs.app(), &soon);
        assert!(store.retired.lock().is_empty());

        let mut disabled = soon;
        disabled.disk_cleanup = false;
        let kept = dirs.session(10, old);
        store.collect_garbage(&dirs.app(), &disabled);
        assert!(dirs.has(&kept));
    }

    #[test]
    fn budget_evicts_oldest_idle_groups_until_it_fits() {
        let dirs = Dirs::new();
        let store = dirs.store(HOUR);
        let hours = |n: u64| HOUR * n as u32;
        let live = dirs.session(100, hours(40));
        let lease = store.lease("live").unwrap();
        lease.track_session(&live);
        let ages = [30, 20, 10];
        let [oldest, middle, newest] = ages.map(|age| dirs.session(100, hours(age)));
        // A retired group is as young as its youngest member, and counts as a whole.
        let group = [dirs.session(100, hours(35)), dirs.session(100, hours(5))];
        store.remember_group(group.iter().cloned().collect(), Instant::now());
        let fresh = dirs.session(500, Duration::ZERO);

        let report = store.collect_garbage(&dirs.app(), &policy(None, Some(900)));
        assert_eq!((report.deleted_sessions, report.remaining_bytes), (2, 900));
        assert!(!dirs.has(&oldest) && !dirs.has(&middle));
        assert!(dirs.has(&newest) && dirs.has(&live) && group.iter().all(|id| dirs.has(id)));

        // An impossible budget still spares what is running or was just written.
        let report = store.collect_garbage(&dirs.app(), &policy(None, Some(1)));
        assert_eq!(report.deleted_sessions, 1);
        assert!(!dirs.has(&newest) && dirs.has(&live) && dirs.has(&fresh));
        assert!(group.iter().all(|id| dirs.has(id)), "used moments ago");
        assert_eq!(store.stats.disk_sessions_deleted.load(Ordering::Relaxed), 3);
        assert_eq!(store.stats.disk_bytes.load(Ordering::Relaxed), 800);
    }

    #[test]
    fn evicting_a_lineages_files_forgets_its_sessions_and_checkpoints() {
        let dirs = Dirs::new();
        let store = dirs.store(HOUR);
        let session = dirs.session(10, 48 * HOUR);
        let lease = store.lease("a").unwrap();
        lease.track_session(&session);
        store.commit_checkpoint("a", key(1), checkpoint(&session, 1));
        assert!(store.owns_session("a", &session));
        let now = policy(Some(Duration::from_millis(1)), None);
        std::thread::sleep(Duration::from_millis(20));
        store.collect_garbage(&dirs.app(), &now);
        assert!(dirs.has(&session), "leased");
        drop(lease);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(store.collect_garbage(&dirs.app(), &now).deleted_sessions, 1);
        assert!(!store.owns_session("a", &session));
        assert!(step(&store, "a", key(1)).is_none());
    }

    #[test]
    fn only_the_expected_next_turn_continues_a_session() {
        let turn = |contents: serde_json::Value| {
            crate::protocol::parse_turn(&serde_json::json!({"contents": contents}), "m").unwrap()
        };
        let user = |text: &str| serde_json::json!({"role": "user", "parts": [{"text": text}]});
        let model = |text: &str| serde_json::json!({"role": "model", "parts": [{"text": text}]});
        let mut emitted = SegmentBuilder::default();
        emitted.push_text("answer");
        let first = turn(serde_json::json!([user("q")]));
        let mut head = Head {
            input_hash: first.segment_hashes[1],
            input_segments: 1,
            emitted: emitted.normalized(),
            checkpoint_key: None,
            diverged: false,
        };
        let next = turn(serde_json::json!([user("q"), model("answer"), user("n")]));
        let edited = turn(serde_json::json!([user("Q"), model("answer"), user("n")]));
        let other_answer = turn(serde_json::json!([user("q"), model("other"), user("n")]));
        let longer = turn(serde_json::json!([
            user("q"), model("answer"), user("n"), model("x"), user("y")
        ]));
        for state in [LineageState::Verified, LineageState::Branched, LineageState::Unverified] {
            let verified = state == LineageState::Verified;
            assert!(head.is_continued_by(&next, state));
            assert_eq!(head.is_continued_by(&edited, state), verified);
            assert_eq!(head.is_continued_by(&other_answer, state), verified);
            assert!(!head.is_continued_by(&first, state));
            assert!(!head.is_continued_by(&longer, state));
        }
        head.diverged = true;
        assert!(!head.is_continued_by(&next, LineageState::Unverified));
        assert!(head.is_continued_by(&next, LineageState::Verified));
        assert_eq!(LineageState::parse(Some("VERIFIED!")), LineageState::Unverified);
        assert_eq!(LineageState::parse(None), LineageState::Unverified);
    }
}
