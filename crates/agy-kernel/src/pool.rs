use crate::{
    acp::{AcpCancelHandle, AcpEvent, AcpProcess, ForkMessageId},
    config::AccountConfig,
    error::KernelError,
    fifo_diag::FifoDiagnostics,
    lineage::{DiskReport, Head, LineageLease, LineagePolicy, LineageStore},
    mcp_bridge::{FunctionCall, McpBridge},
    protocol::Usage,
};
use dashmap::DashMap;
use http::StatusCode;
use parking_lot::{Mutex as SyncMutex, RwLock};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, mpsc, oneshot};

pub struct WarmSession {
    pub process: AcpProcess,
    pub acp_session_id: String,
    pub model: String,
    pub session_identity: [u8; 32],
    /// [`AccountPool::generation`] at spawn time; stale sessions are never reused.
    pub generation: u64,
    pub bridge: Option<McpBridge>,
    pub head: Head,
    pub lease: LineageLease,
    pub fifo: FifoDiagnostics,
    pub last_used: Instant,
}

impl WarmSession {
    pub async fn shutdown(mut self) {
        if let Some(bridge) = self.bridge.take() {
            bridge.abort();
        }
        self.process.shutdown().await;
        drop(self.fifo);
        // Only now may the lineage's files and working directory go away.
        drop(self.lease);
    }
}

pub struct ParkedContinuationParts {
    pub account_id: String,
    pub scoped_conversation_id: String,
    pub acp_session_id: String,
    pub model: String,
    pub session_identity: [u8; 32],
    pub generation: u64,
    pub bridge: McpBridge,
    pub allowed_mcp_tools: Arc<RwLock<Vec<String>>>,
    pub cancel_handle: AcpCancelHandle,
    pub event_rx: Option<mpsc::Receiver<AcpEvent>>,
    pub call_rx: mpsc::UnboundedReceiver<FunctionCall>,
    pub done_rx: oneshot::Receiver<(Result<Value, KernelError>, Option<AcpProcess>)>,
    pub head: Head,
    /// Last step id seen in the still unfinished ACP turn.
    pub last_message_id: Option<ForkMessageId>,
    /// Latest cumulative ACP `turnUsage` observed so far in this unfinished ACP turn.
    pub latest_turn_usage: Option<Usage>,
    /// Cumulative ACP `turnUsage` already emitted across earlier tool-call HTTP responses.
    pub reported_turn_usage: Usage,
    pub fork_capable: bool,
    pub lease: LineageLease,
    pub fifo: FifoDiagnostics,
}

pub struct ParkedContinuation {
    pub account_id: String,
    pub scoped_conversation_id: String,
    pub model: String,
    pub expires_at: Instant,
    parts: Option<ParkedContinuationParts>,
    abandon_task: Option<tokio::task::JoinHandle<()>>,
}

impl ParkedContinuation {
    pub fn new(parts: ParkedContinuationParts, expires_at: Instant) -> Self {
        let cancel = parts.cancel_handle.clone();
        let (abandon_tx, abandon_rx) = oneshot::channel();
        parts.bridge.set_abandon_notifier(Some(abandon_tx));
        let abandon_task = tokio::spawn(async move {
            if abandon_rx.await.is_ok() {
                cancel.cancel_and_kill(Duration::from_millis(150)).await;
            }
        });
        Self {
            account_id: parts.account_id.clone(),
            scoped_conversation_id: parts.scoped_conversation_id.clone(),
            model: parts.model.clone(),
            expires_at,
            parts: Some(parts),
            abandon_task: Some(abandon_task),
        }
    }

    pub fn is_dead(&self) -> bool {
        self.parts
            .as_ref()
            .is_none_or(|p| p.bridge.is_abandoned() || p.bridge.pending_len() == 0)
    }

    pub fn lineage_key(&self) -> Option<&str> {
        self.parts.as_ref().map(|p| p.lease.key())
    }

    pub fn bridge(&self) -> Option<&McpBridge> {
        self.parts.as_ref().map(|p| &p.bridge)
    }

    pub fn update_allowed_mcp_tools(&self, bridged_names: Vec<String>) {
        if let Some(parts) = self.parts.as_ref() {
            *parts.allowed_mcp_tools.write() = bridged_names;
        }
    }

    pub fn into_parts(mut self) -> Option<ParkedContinuationParts> {
        if let Some(task) = self.abandon_task.take() {
            task.abort();
        }
        let parts = self.parts.take()?;
        parts.bridge.set_abandon_notifier(None);
        Some(parts)
    }

    pub async fn abort(mut self) {
        if let Some(task) = self.abandon_task.take() {
            task.abort();
        }
        if let Some(parts) = self.parts.take() {
            parts.bridge.abort();
            parts
                .cancel_handle
                .cancel_and_kill(Duration::from_millis(150))
                .await;
        }
    }
}

impl Drop for ParkedContinuation {
    fn drop(&mut self) {
        if let Some(task) = self.abandon_task.take() {
            task.abort();
        }
        if let Some(parts) = self.parts.take() {
            parts.bridge.abort();
            parts.cancel_handle.kill_sync();
        }
    }
}

/// Bound on remembered ACP sessions; clients that send no conversation id mint a new one per
/// request, so this map would otherwise grow for the lifetime of the kernel.
const MAX_KNOWN_ACP_SESSIONS: usize = 4096;

/// A session that is no longer running but whose last turn completed cleanly.
#[derive(Clone)]
pub struct KnownSession {
    pub acp_session_id: String,
    pub session_identity: [u8; 32],
    pub head: Head,
    pub lineage_key: String,
}

/// How often a pool looks at its session files; the reaper itself ticks far more frequently.
const DISK_CLEANUP_INTERVAL: Duration = Duration::from_secs(300);

/// `session_idle_ttl_secs == 0` means "never expire" (same as the panel and gemini-host.py).
fn idle_expired(last_used: Instant, ttl_secs: u64) -> bool {
    ttl_secs != 0 && last_used.elapsed() >= Duration::from_secs(ttl_secs)
}

#[derive(Clone)]
struct CircuitState {
    opened_until: Instant,
    error: KernelError,
}

enum QueueWakeup {
    /// A concurrency slot was transferred directly to this waiter (`active_slots` already covers it).
    Granted,
    /// Account paused, removed, or tripped its anti-ban/quota circuit — abort wait immediately.
    Rejected(KernelError),
}

pub struct AccountPool {
    config: RwLock<AccountConfig>,
    generation: AtomicU64,
    paused: AtomicBool,
    max_concurrency: AtomicUsize,
    active_slots: AtomicUsize,
    consecutive_failures: AtomicUsize,
    circuit: RwLock<Option<CircuitState>>,
    queue: SyncMutex<VecDeque<oneshot::Sender<QueueWakeup>>>,
    conversations: Arc<DashMap<String, ()>>,
    reset_epochs: DashMap<String, u64>,
    known_acp_sessions: DashMap<String, (KnownSession, Instant)>,
    consumed_call_ids: DashMap<String, Instant>,
    warm_sessions: Mutex<HashMap<String, WarmSession>>,
    parked: Mutex<HashMap<String, ParkedContinuation>>,
    lineage_policy: LineagePolicy,
    lineages: Arc<LineageStore>,
    last_disk_cleanup: SyncMutex<Option<Instant>>,
}

impl AccountPool {
    pub fn new(config: AccountConfig) -> Self {
        Self::with_policy(config, LineagePolicy::default())
    }

    pub fn with_policy(config: AccountConfig, lineage_policy: LineagePolicy) -> Self {
        let size = config.max_concurrency.clamp(1, 64);
        Self {
            lineages: LineageStore::new(config.work_dir.clone(), lineage_policy.checkpoint_ttl),
            lineage_policy,
            last_disk_cleanup: SyncMutex::new(None),
            config: RwLock::new(config),
            generation: AtomicU64::new(0),
            paused: AtomicBool::new(false),
            max_concurrency: AtomicUsize::new(size),
            active_slots: AtomicUsize::new(0),
            consecutive_failures: AtomicUsize::new(0),
            circuit: RwLock::new(None),
            queue: SyncMutex::new(VecDeque::new()),
            conversations: Arc::new(DashMap::new()),
            reset_epochs: DashMap::new(),
            known_acp_sessions: DashMap::new(),
            consumed_call_ids: DashMap::new(),
            warm_sessions: Mutex::new(HashMap::new()),
            parked: Mutex::new(HashMap::new()),
        }
    }

    /// Takes over from a pool of the same account. Turns may still be running on the old one,
    /// and their session files must stay protected from this pool's disk cleanup.
    fn inherit_lineages(&mut self, previous: &Self) {
        let same_files = {
            let (old, new) = (previous.config.read(), self.config.read());
            old.work_dir == new.work_dir
                && old.gemini_dir() == new.gemini_dir()
                && old.app_data_dir == new.app_data_dir
        };
        if same_files {
            self.lineages = Arc::clone(&previous.lineages);
        }
    }

    pub fn lineage_policy(&self) -> &LineagePolicy {
        &self.lineage_policy
    }

    pub fn lineages(&self) -> &Arc<LineageStore> {
        &self.lineages
    }

    pub fn config_snapshot(&self) -> AccountConfig {
        let mut cfg = self.config.read().clone();
        cfg.max_concurrency = self.max_concurrency.load(Ordering::Acquire);
        cfg
    }

    pub fn account_id(&self) -> String {
        self.config.read().account_id.clone()
    }

    pub fn is_enabled(&self) -> bool {
        self.config.read().enabled
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
        if paused {
            self.reject_queued(&KernelError::busy("account is paused"));
        }
    }

    pub fn max_concurrency(&self) -> usize {
        self.max_concurrency.load(Ordering::Acquire)
    }

    pub fn active(&self) -> usize {
        self.active_slots.load(Ordering::Acquire)
    }

    pub fn queued_count(&self) -> usize {
        let mut queue = self.queue.lock();
        queue.retain(|tx| !tx.is_closed());
        queue.len()
    }

    pub fn circuit_code(&self) -> Option<&'static str> {
        let now = Instant::now();
        let guard = self.circuit.read();
        guard
            .as_ref()
            .filter(|state| now < state.opened_until)
            .map(|state| state.error.code)
    }

    /// Bumped whenever existing processes must not be reused (proxy change, recycle, removal).
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn set_idle_ttl(&self, ttl_secs: u64) {
        self.config.write().session_idle_ttl_secs = ttl_secs;
    }

    pub fn scale(&self, new_max: usize) -> usize {
        let clamped = new_max.clamp(1, 64);
        self.max_concurrency.store(clamped, Ordering::Release);
        self.config.write().max_concurrency = clamped;
        // Wake waiting requests immediately when capacity grows.
        let mut queue = self.queue.lock();
        while self.check_admissible().is_ok() {
            let current = self.active_slots.load(Ordering::Acquire);
            if current >= clamped {
                break;
            }
            let Some(tx) = queue.pop_front() else {
                break;
            };
            if tx.is_closed() {
                continue;
            }
            if self
                .active_slots
                .compare_exchange(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                queue.push_front(tx);
                continue;
            }
            if tx.send(QueueWakeup::Granted).is_err() {
                self.active_slots.fetch_sub(1, Ordering::AcqRel);
            }
        }
        clamped
    }

    pub async fn update_proxy(
        &self,
        proxy_id: Option<String>,
        proxy_url: Option<String>,
        proxy_sha256: Option<String>,
    ) {
        {
            let mut cfg = self.config.write();
            if let Some(id) = proxy_id {
                cfg.proxy_id = id;
            }
            if let Some(url) = proxy_url {
                cfg.proxy_url = if url.is_empty() { None } else { Some(url) };
            }
            if let Some(sha) = proxy_sha256 {
                cfg.proxy_sha256 = sha;
            }
        }
        self.recycle_idle().await;
    }

    pub fn is_account_lock_error(error: &KernelError) -> bool {
        matches!(
            error.code,
            "gemini_quota_exhausted"
                | "gemini_account_verification_required"
                | "gemini_location_unsupported"
                | "gemini_account_ineligible"
        )
    }

    pub fn is_upstream_circuit_failure(error: &KernelError) -> bool {
        Self::is_account_lock_error(error)
            || matches!(
                error.code,
                "gemini_upstream_unavailable"
                    | "gemini_native_worker_unavailable"
                    | "first_byte_timeout"
                    | "empty_upstream_stream"
                    | "partial_output_nonretryable"
                    | "gemini_inference_invalid_output"
            )
    }

    pub fn reset_circuit(&self) {
        self.consecutive_failures.store(0, Ordering::Release);
        *self.circuit.write() = None;
    }

    pub fn reject_queued(&self, error: &KernelError) {
        let mut queue = self.queue.lock();
        while let Some(tx) = queue.pop_front() {
            let _ = tx.send(QueueWakeup::Rejected(error.clone()));
        }
    }

    pub fn record_failure(&self) -> usize {
        self.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Anti-ban & cascade protection:
    /// - Account-wide quota/eligibility rejections (`429` / `403 verification/location/ineligible`)
    ///   ALWAYS drain currently queued waiters immediately so queued requests do not stampede
    ///   Google with retries; when `failure_threshold > 0 && open_ms > 0`, they also open the
    ///   account circuit for `open_ms` preserving the exact upstream error (including
    ///   `validation_url`).
    /// - Repeated upstream/worker failures open the circuit once `consecutive_failures >=
    ///   failure_threshold` (when both knobs are non-zero). Client 400/404/409 errors never
    ///   penalize the account.
    pub fn record_turn_failure(
        &self,
        error: &KernelError,
        failure_threshold: usize,
        open_ms: u64,
    ) {
        if Self::is_account_lock_error(error) {
            self.record_failure();
            if failure_threshold > 0 && open_ms > 0 {
                *self.circuit.write() = Some(CircuitState {
                    opened_until: Instant::now() + Duration::from_millis(open_ms),
                    error: error.clone(),
                });
            }
            self.reject_queued(error);
            return;
        }
        if !Self::is_upstream_circuit_failure(error) {
            return;
        }
        let failures = self.record_failure();
        if failure_threshold > 0 && open_ms > 0 && failures >= failure_threshold {
            let mut breaker_err = KernelError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "gemini_upstream_unavailable",
                "account circuit breaker open after repeated upstream failures",
            );
            breaker_err.retryable = true;
            *self.circuit.write() = Some(CircuitState {
                opened_until: Instant::now() + Duration::from_millis(open_ms),
                error: breaker_err.clone(),
            });
            self.consecutive_failures.store(0, Ordering::Release);
            self.reject_queued(&breaker_err);
        }
    }

    pub fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Release);
    }

    pub fn current_reset_epoch(&self, raw_conversation_id: &str) -> u64 {
        self.reset_epochs
            .get(raw_conversation_id)
            .map(|v| *v.value())
            .unwrap_or(0)
    }

    pub fn bump_reset_epoch(&self, raw_conversation_id: &str) -> u64 {
        let mut entry = self
            .reset_epochs
            .entry(raw_conversation_id.to_owned())
            .or_insert(0);
        *entry += 1;
        *entry
    }

    pub fn known_acp_session(&self, scoped_conversation_id: &str) -> Option<KnownSession> {
        let (known, last_used) = self.known_acp_sessions.get(scoped_conversation_id)?.clone();
        // A session its lineage no longer owns may already have been deleted from disk.
        if last_used.elapsed() >= self.lineage_policy.checkpoint_ttl
            || !self
                .lineages
                .owns_session(&known.lineage_key, &known.acp_session_id)
        {
            self.known_acp_sessions.remove(scoped_conversation_id);
            return None;
        }
        Some(known)
    }

    /// Records a session whose last turn completed cleanly, making it eligible for
    /// `session/resume` once the live process is gone.
    pub fn remember_acp_session(&self, scoped_conversation_id: &str, session: KnownSession) {
        if self.known_acp_sessions.len() >= MAX_KNOWN_ACP_SESSIONS {
            let mut ages: Vec<Instant> = self.known_acp_sessions.iter().map(|v| v.1).collect();
            ages.sort_unstable();
            let cutoff = ages[ages.len() / 4];
            self.known_acp_sessions.retain(|_, v| v.1 > cutoff);
        }
        self.known_acp_sessions.insert(
            scoped_conversation_id.to_owned(),
            (session, Instant::now()),
        );
    }

    pub fn forget_acp_session(&self, scoped_conversation_id: &str) {
        self.known_acp_sessions.remove(scoped_conversation_id);
    }

    pub fn is_call_consumed(&self, call_id: &str) -> bool {
        self.consumed_call_ids.contains_key(call_id)
    }

    pub fn mark_call_consumed(&self, call_id: String) {
        self.consumed_call_ids.insert(call_id, Instant::now());
        if self.consumed_call_ids.len() > 4096 {
            let cutoff = Instant::now() - Duration::from_secs(3600);
            self.consumed_call_ids.retain(|_, ts| *ts >= cutoff);
        }
    }

    fn check_admissible(&self) -> Result<(), KernelError> {
        if !self.is_enabled() {
            return Err(KernelError::busy("account is disabled"));
        }
        if self.is_paused() {
            return Err(KernelError::busy("account is paused"));
        }
        let now = Instant::now();
        if let Some(state) = self.circuit.read().as_ref() {
            if now < state.opened_until {
                return Err(state.error.clone());
            }
        }
        Ok(())
    }

    fn try_claim_slot(&self) -> bool {
        loop {
            let current = self.active_slots.load(Ordering::Acquire);
            let limit = self.max_concurrency.load(Ordering::Acquire);
            if current >= limit {
                return false;
            }
            if self
                .active_slots
                .compare_exchange(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }

    fn release_slot(&self) {
        let mut queue = self.queue.lock();
        if let Err(err) = self.check_admissible() {
            self.active_slots.fetch_sub(1, Ordering::AcqRel);
            while let Some(tx) = queue.pop_front() {
                let _ = tx.send(QueueWakeup::Rejected(err.clone()));
            }
            return;
        }
        while self.active_slots.load(Ordering::Acquire) <= self.max_concurrency.load(Ordering::Acquire)
        {
            let Some(tx) = queue.pop_front() else {
                break;
            };
            if tx.send(QueueWakeup::Granted).is_ok() {
                // Direct FIFO slot handoff: `active_slots` stays owned by the awakened waiter.
                return;
            }
        }
        self.active_slots.fetch_sub(1, Ordering::AcqRel);
    }

    pub fn acquire(self: &Arc<Self>, conversation_key: &str) -> Result<TurnPermit, KernelError> {
        self.check_admissible()?;
        if self
            .conversations
            .insert(conversation_key.to_owned(), ())
            .is_some()
        {
            return Err(KernelError::conflict(
                "conversation already has an active request",
            ));
        }
        if self.try_claim_slot() {
            Ok(TurnPermit {
                pool: Arc::clone(self),
                conversation_key: conversation_key.to_owned(),
            })
        } else {
            self.conversations.remove(conversation_key);
            Err(KernelError::busy("account concurrency limit is full"))
        }
    }

    /// Acquires a concurrency slot with bounded FIFO waiting (`max_queue`, `queue_timeout`).
    ///
    /// - Zero idle memory overhead: no standby processes or background tasks; the queue stays
    ///   empty until `active_slots >= max_concurrency`.
    /// - Same-conversation duplicate turns still fail immediately with `409 Conflict`.
    /// - Client disconnects, timeouts, pauses, and anti-ban circuit trips release queue/slot
    ///   ownership cleanly without leaking permits or triggering retry stampedes.
    pub async fn acquire_queued(
        self: &Arc<Self>,
        conversation_key: &str,
        max_queue: usize,
        queue_timeout: Duration,
    ) -> Result<TurnPermit, KernelError> {
        self.check_admissible()?;
        if self
            .conversations
            .insert(conversation_key.to_owned(), ())
            .is_some()
        {
            return Err(KernelError::conflict(
                "conversation already has an active request",
            ));
        }
        let mut conv_guard = ConversationGuard {
            pool: Arc::clone(self),
            conversation_key: conversation_key.to_owned(),
            armed: true,
        };
        if self.try_claim_slot() {
            conv_guard.armed = false;
            return Ok(TurnPermit {
                pool: Arc::clone(self),
                conversation_key: conversation_key.to_owned(),
            });
        }
        if max_queue == 0 || queue_timeout.is_zero() {
            return Err(KernelError::busy("account concurrency limit is full"));
        }

        let rx = {
            let mut queue = self.queue.lock();
            self.check_admissible()?;
            if self.try_claim_slot() {
                conv_guard.armed = false;
                return Ok(TurnPermit {
                    pool: Arc::clone(self),
                    conversation_key: conversation_key.to_owned(),
                });
            }
            queue.retain(|tx| !tx.is_closed());
            if queue.len() >= max_queue {
                return Err(KernelError::busy("account queue is full"));
            }
            let (tx, rx) = oneshot::channel();
            queue.push_back(tx);
            rx
        };

        let mut waiter_guard = WaiterDropGuard {
            pool: Arc::clone(self),
            rx: Some(rx),
        };
        let rx_ref = waiter_guard.rx.as_mut().expect("rx present");
        match tokio::time::timeout(queue_timeout, rx_ref).await {
            Ok(Ok(QueueWakeup::Granted)) => {
                waiter_guard.rx = None;
                if let Err(err) = self.check_admissible() {
                    self.release_slot();
                    return Err(err);
                }
                conv_guard.armed = false;
                Ok(TurnPermit {
                    pool: Arc::clone(self),
                    conversation_key: conversation_key.to_owned(),
                })
            }
            Ok(Ok(QueueWakeup::Rejected(err))) => {
                waiter_guard.rx = None;
                Err(err)
            }
            Ok(Err(_closed)) => {
                waiter_guard.rx = None;
                Err(self
                    .check_admissible()
                    .err()
                    .unwrap_or_else(|| KernelError::busy("account queue wait cancelled")))
            }
            Err(_elapsed) => {
                // Dropping `waiter_guard` closes `rx` and returns any racing `Granted` slot.
                Err(KernelError::busy("account queue wait timed out"))
            }
        }
    }

    pub async fn take_warm_session(&self, scoped_conversation_id: &str) -> Option<WarmSession> {
        // Release the map before a possible multi-second shutdown of an expired session.
        let mut session = self
            .warm_sessions
            .lock()
            .await
            .remove(scoped_conversation_id)?;
        let ttl_secs = self.config.read().session_idle_ttl_secs;
        if session.generation != self.generation()
            || idle_expired(session.last_used, ttl_secs)
            || !session.process.is_alive().await
        {
            session.shutdown().await;
            return None;
        }
        Some(session)
    }

    pub async fn put_warm_session(
        &self,
        scoped_conversation_id: String,
        mut session: WarmSession,
        max_live: usize,
    ) {
        let parked_len = self.parked.lock().await.len();
        let warm_budget = max_live.saturating_sub(parked_len);
        if warm_budget == 0
            || session.generation != self.generation()
            || !session.process.is_alive().await
        {
            tokio::spawn(async move {
                session.shutdown().await;
            });
            return;
        }
        session.last_used = Instant::now();
        let mut evicted = Vec::new();
        {
            let mut map = self.warm_sessions.lock().await;
            if let Some(old) = map.remove(&scoped_conversation_id) {
                evicted.push(old);
            }
            while map.len() >= warm_budget {
                let oldest_key = map
                    .iter()
                    .min_by_key(|(_, s)| s.last_used)
                    .map(|(k, _)| k.clone());
                if let Some(key) = oldest_key {
                    if let Some(old) = map.remove(&key) {
                        evicted.push(old);
                    }
                } else {
                    break;
                }
            }
            map.insert(scoped_conversation_id, session);
        }
        // Evicted sessions shut down asynchronously so response EOF never waits on `session/close`
        // or process-group teardown (~200ms–3s).
        for old in evicted {
            tokio::spawn(async move {
                old.shutdown().await;
            });
        }
    }

    pub async fn drop_conversation_state(&self, scoped_conversation_id: &str) {
        self.known_acp_sessions.remove(scoped_conversation_id);
        let warm = self.warm_sessions.lock().await.remove(scoped_conversation_id);
        if let Some(session) = warm {
            session.shutdown().await;
        }
        let parked = self.parked.lock().await.remove(scoped_conversation_id);
        if let Some(cont) = parked {
            cont.abort().await;
        }
    }

    pub async fn park_continuation(&self, cont: ParkedContinuation, max_live: usize) {
        let max_parked = (self.max_concurrency() * 2).clamp(2, 128);
        let mut evicted_parked = Vec::new();
        let parked_len = {
            let mut map = self.parked.lock().await;
            if let Some(prev) = map.remove(&cont.scoped_conversation_id) {
                evicted_parked.push(prev);
            }
            while map.len() >= max_parked {
                let oldest_key = map
                    .iter()
                    .min_by_key(|(_, p)| p.expires_at)
                    .map(|(k, _)| k.clone());
                if let Some(key) = oldest_key {
                    if let Some(old) = map.remove(&key) {
                        evicted_parked.push(old);
                    }
                } else {
                    break;
                }
            }
            map.insert(cont.scoped_conversation_id.clone(), cont);
            map.len()
        };
        // Share the live process budget across parked continuations and idle warm sessions by
        // trimming oldest warm sessions in the background when parked slots grow.
        let warm_budget = max_live.saturating_sub(parked_len);
        let mut evicted_warm = Vec::new();
        {
            let mut warm = self.warm_sessions.lock().await;
            while warm.len() > warm_budget {
                let oldest_key = warm
                    .iter()
                    .min_by_key(|(_, s)| s.last_used)
                    .map(|(k, _)| k.clone());
                if let Some(key) = oldest_key {
                    if let Some(old) = warm.remove(&key) {
                        evicted_warm.push(old);
                    }
                } else {
                    break;
                }
            }
        }
        for old in evicted_parked {
            tokio::spawn(async move {
                old.abort().await;
            });
        }
        for old in evicted_warm {
            tokio::spawn(async move {
                old.shutdown().await;
            });
        }
    }

    pub async fn take_parked_continuation(
        &self,
        scoped_conversation_id: &str,
    ) -> Option<ParkedContinuation> {
        let cont = self.parked.lock().await.remove(scoped_conversation_id)?;
        if Instant::now() >= cont.expires_at || cont.is_dead() {
            cont.abort().await;
            return None;
        }
        Some(cont)
    }

    pub async fn recycle_idle(&self) {
        // Turns in flight right now finish on their old process, which is then discarded.
        self.generation.fetch_add(1, Ordering::AcqRel);
        let sessions: Vec<WarmSession> = {
            let mut map = self.warm_sessions.lock().await;
            map.drain().map(|(_, s)| s).collect()
        };
        for session in sessions {
            session.shutdown().await;
        }
        let parked: Vec<ParkedContinuation> = {
            let mut map = self.parked.lock().await;
            map.drain().map(|(_, p)| p).collect()
        };
        for cont in parked {
            cont.abort().await;
        }
        self.known_acp_sessions.clear();
        self.lineages.retire_all();
    }

    pub async fn reap_expired(&self) {
        let ttl_secs = self.config.read().session_idle_ttl_secs;
        let generation = self.generation();
        let expired_warm: Vec<WarmSession> = {
            let mut map = self.warm_sessions.lock().await;
            let keys: Vec<String> = map
                .iter()
                .filter(|(_, s)| s.generation != generation || idle_expired(s.last_used, ttl_secs))
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter().filter_map(|k| map.remove(&k)).collect()
        };
        for s in expired_warm {
            s.shutdown().await;
        }
        let now = Instant::now();
        let expired_parked: Vec<ParkedContinuation> = {
            let mut map = self.parked.lock().await;
            let keys: Vec<String> = map
                .iter()
                .filter(|(_, p)| now >= p.expires_at || p.is_dead())
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter().filter_map(|k| map.remove(&k)).collect()
        };
        for p in expired_parked {
            p.abort().await;
        }
        let checkpoint_ttl = self.lineage_policy.checkpoint_ttl;
        self.known_acp_sessions
            .retain(|_, (_, last_used)| last_used.elapsed() < checkpoint_ttl);
        self.lineages.reap_expired();
    }

    fn disk_cleanup_due(&self) -> bool {
        let mut last = self.last_disk_cleanup.lock();
        let due = last.is_none_or(|at| at.elapsed() >= DISK_CLEANUP_INTERVAL);
        if due {
            *last = Some(Instant::now());
        }
        due
    }

    /// Deletes expired and over-budget agy session files and rotated CLI logs of this account.
    pub async fn clean_session_files(&self) -> DiskReport {
        let app_dir = {
            let config = self.config.read();
            config.gemini_dir().join(&config.app_data_dir)
        };
        let lineages = Arc::clone(&self.lineages);
        let policy = self.lineage_policy.clone();
        tokio::task::spawn_blocking(move || {
            let _ = crate::session_disk::prune_cli_logs(&app_dir);
            lineages.collect_garbage(&app_dir, &policy)
        })
        .await
        .unwrap_or_default()
    }

    pub async fn idle_session_count(&self) -> usize {
        self.warm_sessions.lock().await.len()
    }

    pub async fn parked_count(&self) -> usize {
        self.parked.lock().await.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parked_tools_survive_two_full_waves_after_scaling() {
        for limit in [1, 25, 64] {
            let pool = AccountPool::new(AccountConfig::default());
            pool.scale(limit);
            let now = Instant::now();
            for i in 0..=limit * 2 {
                let cont = ParkedContinuation {
                    account_id: pool.account_id(),
                    scoped_conversation_id: i.to_string(),
                    model: String::new(),
                    expires_at: now + Duration::from_secs(60 + i as u64),
                    parts: None,
                    abandon_task: None,
                };
                pool.park_continuation(cont, 4).await;
                assert_eq!(pool.parked_count().await, (i + 1).min(limit * 2));
            }
            let parked = pool.parked.lock().await;
            assert!(!parked.contains_key("0"));
            assert!(parked.contains_key("1"));
        }
    }
}

struct ConversationGuard {
    pool: Arc<AccountPool>,
    conversation_key: String,
    armed: bool,
}

impl Drop for ConversationGuard {
    fn drop(&mut self) {
        if self.armed {
            self.pool.conversations.remove(&self.conversation_key);
        }
    }
}

struct WaiterDropGuard {
    pool: Arc<AccountPool>,
    rx: Option<oneshot::Receiver<QueueWakeup>>,
}

impl Drop for WaiterDropGuard {
    fn drop(&mut self) {
        if let Some(mut rx) = self.rx.take() {
            rx.close();
            if matches!(rx.try_recv(), Ok(QueueWakeup::Granted)) {
                self.pool.release_slot();
            }
        }
    }
}

pub struct TurnPermit {
    pool: Arc<AccountPool>,
    conversation_key: String,
}

impl Drop for TurnPermit {
    fn drop(&mut self) {
        self.pool.conversations.remove(&self.conversation_key);
        self.pool.release_slot();
    }
}

pub struct AccountRegistry {
    accounts: DashMap<String, Arc<AccountPool>>,
    lineage_policy: LineagePolicy,
}

impl AccountRegistry {
    pub fn new(accounts: Vec<AccountConfig>, lineage_policy: LineagePolicy) -> Self {
        let registry = Self {
            accounts: DashMap::new(),
            lineage_policy,
        };
        for config in accounts {
            registry.accounts.insert(
                config.account_id.clone(),
                Arc::new(AccountPool::with_policy(config, registry.lineage_policy.clone())),
            );
        }
        registry
    }

    pub fn get(&self, account_id: &str) -> Option<Arc<AccountPool>> {
        self.accounts
            .get(account_id)
            .map(|entry| Arc::clone(entry.value()))
    }

    pub fn all(&self) -> Vec<Arc<AccountPool>> {
        self.accounts
            .iter()
            .map(|entry| Arc::clone(entry.value()))
            .collect()
    }

    pub async fn register(&self, config: AccountConfig) {
        let id = config.account_id.clone();
        let mut pool = AccountPool::with_policy(config, self.lineage_policy.clone());
        if let Some(previous) = self.get(&id) {
            pool.inherit_lineages(&previous);
        }
        let old = self.accounts.insert(id, Arc::new(pool));
        if let Some(prev) = old {
            prev.recycle_idle().await;
        }
    }

    pub async fn remove(&self, account_id: &str) -> bool {
        if let Some((_, pool)) = self.accounts.remove(account_id) {
            pool.reject_queued(&KernelError::busy("account removed"));
            pool.recycle_idle().await;
            true
        } else {
            false
        }
    }

    pub async fn reap_all(&self) {
        for pool in self.all() {
            pool.reap_expired().await;
            if pool.disk_cleanup_due() {
                pool.clean_session_files().await;
            }
        }
    }

    pub async fn shutdown_all(&self) {
        for pool in self.all() {
            pool.recycle_idle().await;
        }
    }
}
