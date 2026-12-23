//! Round manager – speculative round processing.
//!
//! State machine:
//! ```text
//! COLLECTING ──(timer | batch_limit)──> start_round()
//!   creates snapshot, inserts batch, forks for speculative next-block work,
//!   sends to BFT Core, sets self.inflight.
//!
//! INFLIGHT ──(requests arrive)──> inserted speculatively into spec_snap
//!          ──(UC arrives via uc_rx)──> on_uc_result()
//!              Case A: commits proposed_snap, pre-computes proofs, finalizes block,
//!                      immediately promotes spec round (if non-empty).
//!              Case B: discards both snapshots, re-queues all requests.
//! ```

use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch, Notify};
use tokio::time;
use tracing::{debug, error, info, warn};

use super::state::ProcessedRecord;
use super::stub_uc::{self, StubUcParams};
use crate::api::cbor::{
    decode_cbor_value, unicity_certificate_extends, unicity_certificate_reference_time,
    unicity_certificate_state_root, CertDataFields,
};
use crate::config::{ConsistencyProofMode, RoundConfig};
use crate::smt::state_id_to_smt_key;
use crate::storage::{
    AggregatorState, BlockInfo, FinalizedRecord, PendingRound, WalRecord, WalStore,
};
use crate::validation::ValidatedRequest;
use async_trait::async_trait;

use rayon::prelude::*;
use smt_store::{SmtStore, SmtStoreSnapshot};

// ─── Rejection classes mirroring bft-core's certification.CertStatus* ─────────

/// BFT Core rejection classes (must mirror the `CertStatus*` constants in
/// `bft-core/network/protocol/certification/certification_response.go`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertStatus {
    Ok = 0,
    Transient = 1,
    RequestInvalid = 2,
    ProofInvalid = 3,
    Fatal = 255,
}

impl CertStatus {
    pub fn from_u32(v: u32) -> Self {
        match v {
            0 => CertStatus::Ok,
            1 => CertStatus::Transient,
            2 => CertStatus::RequestInvalid,
            3 => CertStatus::ProofInvalid,
            255 => CertStatus::Fatal,
            // Unknown code → treat as Fatal so operators notice instead of
            // silently dropping batches.
            _ => CertStatus::Fatal,
        }
    }
}

/// Typed rejection signalled by BFT Core in a CertificationResponse with
/// `Status != CertStatusOK`. Sent across the `wait_for_uc` future as an
/// `anyhow::Error` so the round manager can downcast and branch.
#[derive(Debug, Clone)]
pub struct CertRejection {
    pub status: CertStatus,
    pub raw_status: u32,
    pub message: String,
}

impl std::fmt::Display for CertRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "BFT Core rejected certification (status={:?}/{}): {}",
            self.status, self.raw_status, self.message
        )
    }
}

impl std::error::Error for CertRejection {}

// ─── BftCommitter trait ───────────────────────────────────────────────────────

/// BFT Core interface.
#[async_trait]
pub trait BftCommitter: Send + Sync {
    /// Submit a block for certification.
    #[allow(clippy::too_many_arguments)]
    async fn commit_block(
        &self,
        block_number: u64,
        new_root: Option<[u8; 32]>,
        prev_root: Option<[u8; 32]>,
        zk_proof: Option<Vec<u8>>,
        reference_time: u64,
        block_size: u64,
        state_size: u64,
    ) -> anyhow::Result<()>;

    /// Wait for the UnicityCertificate for `block_number`.
    async fn wait_for_uc(&self, block_number: u64) -> anyhow::Result<Vec<u8>>;

    /// Latest accepted certificate for startup recovery. Local committers
    /// without an independent certified head use the persisted local tree.
    async fn latest_certificate(&self) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(None)
    }

    /// The reference time a round starting now must pin: the seal timestamp of
    /// the certificate that ended the previous round, which is also what the
    /// next certification request reports as `InputRecord.timestamp`.
    ///
    /// A round builds every leaf value from this value, so it is read once, at
    /// round start, and carried through; re-reading it at commit time could
    /// disagree with the leaves already inserted.
    fn reference_time(&self) -> u64;

    /// Subscribe to authoritative reference-time updates. The initial value is
    /// zero until a live committer has received its first valid certificate.
    fn subscribe_reference_time(&self) -> watch::Receiver<u64>;
}

/// Split a collected batch into the requests still admissible in a round with
/// this reference time and those whose deadline it has already reached.
///
/// The timeout is exclusive and this is the authoritative check: admission runs
/// the same test earlier, against whatever reference time was current then, but
/// only the round that materialises the leaf knows the time the leaf is built
/// under. A request that fails here can never be inserted in a later round
/// either, so it is dropped rather than requeued.
fn partition_expired(
    batch: Vec<ValidatedRequest>,
    reference_time: u64,
) -> (Vec<ValidatedRequest>, Vec<ValidatedRequest>) {
    batch
        .into_iter()
        .partition(|req| reference_time < req.effective_timeout)
}

/// Canonical aggregation-tree relation: the batch a round declares maps
/// `StateID -> TransactionHash`. The tree stores `H(transactionHash, tau)`;
/// the batch keeps the transaction hash so BFT Core re-derives the stored
/// value from the reference time it already enforces.
fn request_smt_pair(request: &ValidatedRequest) -> (rsmt::SmtKey, Vec<u8>) {
    (
        state_id_to_smt_key(&request.state_id),
        request.transaction_hash.clone(),
    )
}

// ─── Stub implementation ──────────────────────────────────────────────────────

pub struct BftCommitterStub {
    pending: Mutex<Option<StubPending>>,
    /// Stands in for the seal timestamp a real BFT Core would return: it
    /// advances by one per round, so successive rounds pin distinct,
    /// increasing reference times as they do against a live core.
    reference_time: std::sync::atomic::AtomicU64,
    reference_time_tx: watch::Sender<u64>,
    partition_id: u32,
    /// Seal hash of the last certificate issued, chained into the next seal.
    last_seal_hash: Mutex<Option<[u8; 32]>>,
}

#[derive(Clone, Copy)]
struct StubPending {
    block_number: u64,
    root: Option<[u8; 32]>,
    prev_root: Option<[u8; 32]>,
    reference_time: u64,
    next_reference_time: u64,
}

impl BftCommitterStub {
    /// A stub certifying [`stub_uc::DEFAULT_PARTITION_ID`].
    pub fn new() -> Self {
        Self::with_partition(stub_uc::DEFAULT_PARTITION_ID)
    }

    /// A stub certifying `partition_id`, which must be positive.
    pub fn with_partition(partition_id: u32) -> Self {
        assert!(partition_id != 0, "stub partition id must be positive");
        let reference_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (reference_time_tx, _) = watch::channel(reference_time);
        Self {
            pending: Mutex::new(None),
            reference_time: std::sync::atomic::AtomicU64::new(reference_time),
            reference_time_tx,
            partition_id,
            last_seal_hash: Mutex::new(None),
        }
    }
}

#[async_trait]
impl BftCommitter for BftCommitterStub {
    async fn commit_block(
        &self,
        block_number: u64,
        new_root: Option<[u8; 32]>,
        prev_root: Option<[u8; 32]>,
        _zk_proof: Option<Vec<u8>>,
        reference_time: u64,
        _block_size: u64,
        _state_size: u64,
    ) -> anyhow::Result<()> {
        let current = self.reference_time();
        anyhow::ensure!(
            reference_time == current,
            "round reference time {reference_time} does not match stub reference time {current}"
        );
        let next_reference_time = reference_time
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("stub reference time overflow"))?;
        let root_hex = new_root
            .map(|r| hex::encode(r))
            .unwrap_or_else(|| "empty".into());
        info!(block = block_number, root = %root_hex, "BftCommitterStub: commit_block");
        *self.pending.lock().unwrap() = Some(StubPending {
            block_number,
            root: new_root,
            prev_root,
            reference_time,
            next_reference_time,
        });
        self.reference_time
            .store(next_reference_time, std::sync::atomic::Ordering::SeqCst);
        self.reference_time_tx.send_replace(next_reference_time);
        Ok(())
    }

    fn reference_time(&self) -> u64 {
        self.reference_time
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn subscribe_reference_time(&self) -> watch::Receiver<u64> {
        self.reference_time_tx.subscribe()
    }

    async fn wait_for_uc(&self, block_number: u64) -> anyhow::Result<Vec<u8>> {
        let pending = self
            .pending
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| anyhow::anyhow!("no stub block pending certification"))?;
        anyhow::ensure!(
            pending.block_number == block_number,
            "stub block {} is pending, requested {block_number}",
            pending.block_number
        );
        info!(block = block_number, "BftCommitterStub: generating stub UC");
        let mut last = self.last_seal_hash.lock().unwrap();
        let uc = stub_uc::generate(&StubUcParams {
            partition_id: self.partition_id,
            block_number,
            prev_root: pending.prev_root.as_ref(),
            new_root: pending.root.as_ref(),
            reference_time: pending.reference_time,
            seal_timestamp: pending.next_reference_time,
            prev_seal_hash: last.as_ref(),
        });
        *last = Some(uc.seal_hash);
        Ok(uc.cbor)
    }
}

// ─── ProvingRoundData ─────────────────────────────────────────────────────────

/// Data held while a ZK proof is being generated in a background thread.
/// When the proof arrives we use this to write the WAL and call `commit_block`.
struct ProvingRoundData<S: SmtStore> {
    block_number: u64,
    /// Reference time the round's leaf values were built from.
    reference_time: u64,
    new_root: Option<[u8; 32]>,
    prev_root: Option<[u8; 32]>,
    new_leaves: u64,
    state_size: u64,
    proposed_snap: S::Snapshot,
    spec_snap: S::Snapshot,
    batch: Vec<ValidatedRequest>,
    inserted: Vec<ProcessedRecord>,
    dropped: usize,
    proof_started_at: std::time::Instant,
}

// ─── InFlightRound ────────────────────────────────────────────────────────────

/// Speculative next-round state, living alongside the inflight round.
///
/// - `Collecting`: `spec_snap` is a fresh fork off the inflight round's
///   `proposed_snap`; requests arriving during the UC wait accumulate in
///   `buffer` without touching the tree. When the round timer ticks or
///   `buffer.len() >= batch_limit`, [`RoundManager::prepare_spec`] runs a
///   single `insert_batch_with_proof` pass on `spec_snap` and transitions
///   to [`SpecState::Prepared`].
/// - `Prepared`: the speculative round's tree update **and** its
///   consistency-proof envelope have been computed in one pass. It is
///   waiting for the inflight round's UC so it can be submitted to BFT.
enum SpecState<S: SmtStore> {
    Collecting {
        snap: S::Snapshot,
        buffer: Vec<ValidatedRequest>,
    },
    Prepared {
        snap: S::Snapshot,
        new_root: Option<[u8; 32]>,
        /// Reference time this speculative round's leaf values were built from.
        reference_time: u64,
        zk_proof: Option<Vec<u8>>,
        batch: Vec<ValidatedRequest>,
        inserted: Vec<ProcessedRecord>,
        dropped: usize,
    },
}

impl<S: SmtStore> SpecState<S> {
    fn discard(self) {
        match self {
            SpecState::Collecting { snap, .. } => snap.discard(),
            SpecState::Prepared { snap, .. } => snap.discard(),
        }
    }
}

/// State of a round that has been proposed to BFT Core and is awaiting its UC.
struct InFlightRound<S: SmtStore> {
    block_number: u64,
    /// Reference time the round's leaf values were built from; reported as the
    /// certification request's `InputRecord.timestamp`.
    reference_time: u64,
    new_root: Option<[u8; 32]>,
    proposed_snap: S::Snapshot,
    spec: SpecState<S>,
    submitted_batch: Vec<ValidatedRequest>,
    inserted: Vec<ProcessedRecord>,
    dropped: usize,
}

// ─── RoundManager ─────────────────────────────────────────────────────────────

pub struct RoundManager<S: SmtStore> {
    config: RoundConfig,
    request_rx: mpsc::Receiver<ValidatedRequest>,
    pending: Vec<ValidatedRequest>,
    smt: S,
    current_root: Option<[u8; 32]>,
    /// Total number of leaves committed to the SMT (across all rounds).
    leaf_count: u64,
    state: Arc<AggregatorState>,
    bft: Arc<dyn BftCommitter>,
    reference_time_rx: watch::Receiver<u64>,
    inflight: Option<InFlightRound<S>>,
    uc_tx: mpsc::Sender<anyhow::Result<Vec<u8>>>,
    uc_rx: mpsc::Receiver<anyhow::Result<Vec<u8>>>,
    shutdown_notify: Arc<Notify>,
    /// Write-ahead log: written before every BFT submission, cleared atomically
    /// with `persist_round`.  `None` for in-memory (non-persistent) backends.
    wal: Option<Arc<dyn WalStore>>,
    /// SP1 prover — `Some` only when `proof_mode == Zk` and the binary was
    /// compiled with `--features zk`.
    prover: Option<Arc<zk_host::Prover>>,
    /// Channel for the background proving thread to return its result.
    proof_tx: mpsc::Sender<anyhow::Result<Vec<u8>>>,
    proof_rx: mpsc::Receiver<anyhow::Result<Vec<u8>>>,
    /// Data held while a ZK proof is generating.  `None` when not proving.
    proving_data: Option<ProvingRoundData<S>>,
    /// Pinning the committed head's certified snapshot failed (the only transient failure of the
    /// publication): the timer retries it while no round is in flight, so the proof service does
    /// not stay unavailable until the next block.
    republish_pending: std::sync::atomic::AtomicBool,
    /// Consecutive failed pins of the current head (only the first is logged loudly).
    republish_failures: std::sync::atomic::AtomicU32,
    /// Test hook: the next n pins fail transiently.
    #[cfg(test)]
    fail_pins: std::sync::atomic::AtomicU32,
    #[cfg(test)]
    fail_proof_read: bool,
}

impl RoundManager<smt_store::MemSmt> {
    /// Create a new in-memory round manager.
    pub fn new(
        config: RoundConfig,
        request_rx: mpsc::Receiver<ValidatedRequest>,
        state: Arc<AggregatorState>,
        bft: Arc<dyn BftCommitter>,
    ) -> Self {
        Self::with_smt(config, request_rx, state, bft, smt_store::MemSmt::new())
    }
}

impl RoundManager<smt_store::DiskSmt> {
    /// Create a round manager backed by a disk SMT.
    pub fn new_with_disk_smt(
        config: RoundConfig,
        request_rx: mpsc::Receiver<ValidatedRequest>,
        state: Arc<AggregatorState>,
        bft: Arc<dyn BftCommitter>,
        store: smt_store::DiskSmt,
    ) -> Self {
        Self::with_smt(config, request_rx, state, bft, store)
    }
}

impl<S: SmtStore> RoundManager<S> {
    /// Generic constructor — works with any `SmtStore` implementation.
    pub fn with_smt(
        config: RoundConfig,
        request_rx: mpsc::Receiver<ValidatedRequest>,
        state: Arc<AggregatorState>,
        bft: Arc<dyn BftCommitter>,
        smt: S,
    ) -> Self {
        let current_root = smt.root_hash();
        let (uc_tx, uc_rx) = mpsc::channel(4);
        let (proof_tx, proof_rx) = mpsc::channel(1);
        let reference_time_rx = bft.subscribe_reference_time();
        let reference_time = *reference_time_rx.borrow();
        if reference_time != 0 {
            state.set_reference_time(reference_time);
        }
        Self {
            config,
            request_rx,
            pending: Vec::new(),
            smt,
            current_root,
            leaf_count: state.record_count(),
            state,
            bft,
            reference_time_rx,
            inflight: None,
            uc_tx,
            uc_rx,
            shutdown_notify: Arc::new(Notify::new()),
            wal: None,
            prover: None,
            proof_tx,
            proof_rx,
            proving_data: None,
            republish_pending: std::sync::atomic::AtomicBool::new(false),
            republish_failures: std::sync::atomic::AtomicU32::new(0),
            #[cfg(test)]
            fail_pins: std::sync::atomic::AtomicU32::new(0),
            #[cfg(test)]
            fail_proof_read: false,
        }
    }

    /// Attach a write-ahead log store.  Call this for disk-backed backends
    /// to enable pre-BFT crash safety.
    pub fn with_wal(mut self, wal: Arc<dyn WalStore>) -> Self {
        self.wal = Some(wal);
        self
    }

    /// Attach a ZK prover.  Required when `proof_mode == Zk`.
    pub fn with_prover(mut self, prover: Arc<zk_host::Prover>) -> Self {
        self.prover = Some(prover);
        self
    }

    /// Get a handle that can be used to signal graceful shutdown.
    pub fn shutdown_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.shutdown_notify)
    }

    /// Run the round manager event loop.
    pub async fn run(mut self) {
        if let Err(e) = self.run_rounds().await {
            error!(err = %e, "round storage or recovery failed, stopping with WAL intact");
            // Leave a permit even if the server is still starting up.
            self.shutdown_notify.notify_one();
        }
    }

    async fn run_rounds(&mut self) -> anyhow::Result<()> {
        self.publish_reference_time();
        // On startup, replay any round that was in-flight when the process last crashed.
        self.recover_pending_round().await?;
        self.publish_reference_time();
        self.publish_current_certified_snapshot().await;
        self.state.notify_waiters();

        let mut timer = time::interval(Duration::from_millis(self.config.round_duration_ms));
        timer.set_missed_tick_behavior(time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = timer.tick() => {
                    self.on_timer_tick().await;
                }
                Some(req) = self.request_rx.recv() => {
                    self.handle_new_request(req).await;
                }
                Some(uc_result) = self.uc_rx.recv() => {
                    self.on_uc_result(uc_result).await?;
                }
                Some(proof_result) = self.proof_rx.recv() => {
                    self.on_proving_complete(proof_result).await;
                }
                changed = self.reference_time_rx.changed() => {
                    if changed.is_ok() {
                        let reference_time = *self.reference_time_rx.borrow_and_update();
                        if reference_time != 0 {
                            self.state.set_reference_time(reference_time);
                            self.sweep_queued_expired();
                        }
                    }
                }
                _ = self.shutdown_notify.notified() => {
                    info!("shutdown signal received, stopping round manager");
                    break;
                }
            }
        }

        // Discard any in-flight round — its state hasn't been committed.
        if let Some(inf) = self.inflight.take() {
            warn!(
                block = inf.block_number,
                "discarding in-flight round on shutdown"
            );
            inf.proposed_snap.discard();
            inf.spec.discard();
        }

        // Discard any round waiting for a ZK proof.
        if let Some(data) = self.proving_data.take() {
            warn!(
                block = data.block_number,
                "discarding ZK proving round on shutdown"
            );
            data.proposed_snap.discard();
            data.spec_snap.discard();
        }

        // Persist SMT state (meaningful for mem-leaves-x shutdown snapshot).
        match self.smt.shutdown_persist() {
            Ok(()) => info!("SMT shutdown persist completed"),
            Err(e) => error!(err = %e, "SMT shutdown persist failed"),
        }
        Ok(())
    }

    fn publish_reference_time(&self) {
        let reference_time = self.bft.reference_time();
        if reference_time != 0 {
            self.state.set_reference_time(reference_time);
        }
    }

    /// Publish the recovered committed root without routing any proof reads
    /// through the round-manager event loop. Returns whether it published.
    async fn publish_current_certified_snapshot(&self) -> bool {
        self.publish_head(false).await
    }

    /// Pin the committed SMT root as a certified snapshot. The only step of the publication that
    /// can fail transiently.
    fn pin_certified_snapshot(&self) -> anyhow::Result<smt_store::CertifiedSmtSnapshot> {
        #[cfg(test)]
        {
            use std::sync::atomic::Ordering::Relaxed;
            let remaining = self.fail_pins.load(Relaxed);
            if remaining > 0 {
                self.fail_pins.store(remaining - 1, Relaxed);
                anyhow::bail!("injected pin failure");
            }
        }
        self.smt.create_certified_snapshot()
    }

    /// `retry`: this is the timer's retry of a failed pin; deterministic refusals are then logged
    /// at debug only (they were reported when the head was first published).
    async fn publish_head(&self, retry: bool) -> bool {
        let Some(block) = self.state.latest_certified_block().await else {
            return false;
        };
        let number = block.block_number;
        if !retry {
            if let Some(marker) = stub_uc::legacy_stub_marker(&block.uc_cbor) {
                warn!(
                    block = block.block_number,
                    marker,
                    "recovered certificate is a legacy stub certificate (not native-valid); \
                     native verifiers and secure batch clients reject it. Reset the stub data \
                     directory (docs/stub-uc-migration.md)"
                );
            } else if let Some(partition) = stub_uc::foreign_partition(&block.uc_cbor) {
                warn!(
                    block = block.block_number,
                    partition,
                    "recovered certificate is for partition {partition}, not the aggregation \
                     partition {}; SDKs that accept only the aggregation partition reject it",
                    stub_uc::DEFAULT_PARTITION_ID
                );
            }
        }
        let uc_root = match decode_cbor_value(&block.uc_cbor)
            .and_then(|certificate| unicity_certificate_state_root(&certificate))
        {
            Ok(root) => root,
            Err(error) => {
                if retry {
                    debug!(block = number, err = %error, "recovered Unicity Certificate is invalid");
                } else {
                    error!(
                        block = number,
                        err = %error,
                        "recovered Unicity Certificate is invalid; proof service unavailable"
                    );
                }
                self.publish_settled();
                self.state.clear_certified_snapshot_for(number);
                return false;
            }
        };
        if uc_root != block.root_hash
            || block.root_hash != self.current_root
            || self.smt.root_hash() != self.current_root
        {
            if retry {
                debug!(
                    block = number,
                    "recovered UC, block, and committed SMT root are out of sync"
                );
            } else {
                warn!(
                    block = number,
                    "recovered UC, block, and committed SMT root are out of sync; proof service unavailable"
                );
            }
            self.publish_settled();
            self.state.clear_certified_snapshot_for(number);
            return false;
        }
        match self.pin_certified_snapshot() {
            Ok(snapshot) => match self.state.publish_certified_snapshot(block, snapshot) {
                Ok(()) => {
                    self.publish_settled();
                    true
                }
                Err(error) => {
                    // every publication refusal is deterministic (for example a legacy
                    // empty-root certificate): never retried
                    error!(err = %error, "failed to publish recovered certified SMT snapshot; \
                           the certified-snapshot proof service stays unavailable");
                    self.publish_settled();
                    self.state.clear_certified_snapshot_for(number);
                    false
                }
            },
            Err(error) => {
                // a pin failure may be transient: retried by the timer between rounds
                if self.note_pin_failure() {
                    error!(err = %error, "failed to pin recovered certified SMT snapshot; it is retried");
                } else {
                    debug!(err = %error, "retry of pinning the certified SMT snapshot failed");
                }
                self.state.clear_certified_snapshot_for(number);
                false
            }
        }
    }

    // ── WAL recovery ──────────────────────────────────────────────────────────

    /// Finish a certified proposal at its original time. Otherwise rebuild
    /// the requests on the certified tree through normal round admission.
    async fn recover_pending_round(&mut self) -> anyhow::Result<()> {
        let Some(wal) = self.wal.clone() else {
            return Ok(());
        };
        let Some(pending) = wal.load_pending_round()? else {
            return Ok(());
        };
        // Status queries can arrive while we wait for the root's certificate.
        for record in &pending.inserted {
            self.state.mark_pending_state_id(&record.state_id);
        }

        let current_block = self.state.current_block_number().await;
        anyhow::ensure!(
            pending.block_number <= current_block,
            "WAL block {} is ahead of local block {current_block}",
            pending.block_number
        );
        let uc = if let Some(saved) = wal.load_pending_certificate()? {
            saved
        } else {
            // Live partition rounds can skip on repeats. The WAL block number
            // is local, so compare certified roots, not the two counters.
            let latest = self.bft.latest_certificate().await?;
            let (root, extends_parent) = match &latest {
                Some(bytes) => {
                    let uc = decode_cbor_value(bytes)?;
                    (
                        unicity_certificate_state_root(&uc)?,
                        unicity_certificate_extends(&uc, pending.prev_root)?,
                    )
                }
                None => (self.current_root, false),
            };
            if current_block == pending.block_number
                && root == pending.new_root
                && root != pending.prev_root
            {
                let bytes = latest
                    .ok_or_else(|| anyhow::anyhow!("WAL tree advanced without a certificate"))?;
                anyhow::ensure!(
                    extends_parent,
                    "certificate for WAL block {current_block} names a different parent"
                );
                bytes
            } else {
                anyhow::ensure!(
                    root == self.current_root,
                    "WAL block {}: certified root {:?} differs from local tree {:?}. Restore a database matching the certified root. The node cannot synchronize the tree itself.",
                    pending.block_number, root.map(hex::encode), self.current_root.map(hex::encode)
                );
                anyhow::ensure!(
                    current_block > pending.block_number || root == pending.prev_root,
                    "WAL block {current_block} does not extend the certified tree"
                );
                return self.requeue_proposal(pending, wal.as_ref()).await;
            }
        };
        anyhow::ensure!(
            current_block == pending.block_number
                && (self.current_root == pending.prev_root
                    || self.current_root == pending.new_root),
            "certified WAL block {} conflicts with the local tree at block {current_block}",
            pending.block_number
        );

        warn!(
            block = pending.block_number,
            count = pending.inserted.len(),
            "WAL: recovering in-flight round from previous run"
        );

        // Reconstruct SMT pairs.  If the SMT was already committed before the crash
        // these insertions will all be no-ops (DuplicateLeaf), leaving the root intact.
        let pairs: Vec<(rsmt::SmtKey, Vec<u8>)> = pending
            .inserted
            .iter()
            .map(|record| {
                (
                    state_id_to_smt_key(&record.state_id),
                    record.transaction_hash.clone(),
                )
            })
            .collect();

        let mut proposed_snap = self.smt.create_snapshot();
        if self.current_root != pending.new_root {
            proposed_snap.insert_batch(&pairs, pending.reference_time, false)?;
        }
        anyhow::ensure!(
            proposed_snap.root_hash()? == pending.new_root,
            "WAL recovery: root mismatch for block {}",
            pending.block_number
        );

        // Reconstruct ProcessedRecord list from the WAL records.
        let inserted: Vec<ProcessedRecord> = pending
            .inserted
            .iter()
            .map(|r| ProcessedRecord {
                state_id_hex: hex::encode(&r.state_id),
                cert_data: CertDataFields {
                    predicate_cbor: r.predicate_cbor.clone(),
                    source_state_hash: r.source_state_hash.clone(),
                    transaction_hash: r.transaction_hash.clone(),
                    expires_at: r.expires_at,
                    witness: r.witness.clone(),
                },
                effective_timeout: r.effective_timeout,
            })
            .collect();

        let spec_snap = proposed_snap.fork();

        self.inflight = Some(InFlightRound {
            block_number: pending.block_number,
            reference_time: pending.reference_time,
            new_root: pending.new_root,
            proposed_snap,
            spec: SpecState::Collecting {
                snap: spec_snap,
                buffer: Vec::new(),
            },
            submitted_batch: Vec::new(), // original requests not re-available after crash
            inserted,
            dropped: 0,
        });

        self.on_uc_result(Ok(uc)).await
    }

    async fn requeue_proposal(
        &mut self,
        pending: PendingRound,
        wal: &dyn WalStore,
    ) -> anyhow::Result<()> {
        // An overtaken proposal may already have some records in the
        // local certified history. Requeue only outstanding commitments.
        for r in pending.inserted {
            let state_id_hex = hex::encode(&r.state_id);
            if self.state.has_record(&state_id_hex) {
                self.state.resolve_state_id_hex(&state_id_hex);
                continue;
            }
            self.pending.push(ValidatedRequest {
                state_id: r.state_id,
                state_id_hex,
                predicate_cbor: r.predicate_cbor,
                source_state_hash: r.source_state_hash,
                transaction_hash: r.transaction_hash,
                expires_at: r.expires_at,
                effective_timeout: r.effective_timeout,
                witness: r.witness,
                // The key was used only during validation, before WAL insertion.
                public_key: Vec::new(),
            });
        }
        self.publish_reference_time();
        self.sweep_queued_expired();
        if self.pending.is_empty() {
            return wal.clear_pending_round();
        }
        // The normal pre-submission WAL write replaces the old entry.
        // Keep it through any interruption while rebuilding or proving.
        self.start_round().await;
        Ok(())
    }

    async fn handle_new_request(&mut self, req: ValidatedRequest) {
        // Inflight round present: route to the speculative buffer (while it
        // is still collecting) or to `self.pending` (after prep, to seed the
        // round-after-next). Collection happens continuously.
        if let Some(inf) = self.inflight.as_mut() {
            match &mut inf.spec {
                SpecState::Collecting { buffer, .. } => {
                    buffer.push(req);
                    if buffer.len() >= self.config.batch_limit {
                        self.prepare_spec().await;
                    }
                }
                SpecState::Prepared { .. } => {
                    self.pending.push(req);
                }
            }
            return;
        }

        // No inflight round: standard collecting path that feeds start_round.
        self.pending.push(req);
        if self.pending.len() >= self.config.batch_limit {
            self.start_round().await;
        }
    }

    /// Records a failed pin of the committed head. Returns whether it is the first one for this
    /// head (the caller logs it loudly; retries stay quiet).
    fn note_pin_failure(&self) -> bool {
        use std::sync::atomic::Ordering::Relaxed;
        self.republish_pending.store(true, Relaxed);
        self.republish_failures.fetch_add(1, Relaxed) == 0
    }

    /// Nothing left to retry for the current head (published, or refused for good).
    fn publish_settled(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        self.republish_pending.store(false, Relaxed);
        self.republish_failures.store(0, Relaxed);
    }

    /// Drop the requests which are only *queued* and whose deadline the consensus reference time
    /// has reached: they can never be inserted in any later round (the reference time never moves
    /// back), and with a round stalled in flight nothing else would ever look at them. Covers
    /// `self.pending` and the speculative buffer which has not touched a tree. Requests in a
    /// submitted batch, a prepared speculative snapshot or a proving round are in-round and exempt:
    /// their fate is decided by the round that holds them. The tombstones and the pending
    /// resolution are done before the waiters are woken (inside `drop_expired_requests`).
    fn sweep_queued_expired(&mut self) {
        let reference_time = self.state.reference_time();
        if reference_time == 0 {
            return;
        }
        let mut expired = Vec::new();
        if self
            .pending
            .iter()
            .any(|r| r.effective_timeout <= reference_time)
        {
            let (keep, gone) = partition_expired(std::mem::take(&mut self.pending), reference_time);
            self.pending = keep;
            expired.extend(gone);
        }
        if let Some(inf) = self.inflight.as_mut() {
            if let SpecState::Collecting { buffer, .. } = &mut inf.spec {
                if buffer.iter().any(|r| r.effective_timeout <= reference_time) {
                    let (keep, gone) = partition_expired(std::mem::take(buffer), reference_time);
                    *buffer = keep;
                    expired.extend(gone);
                }
            }
        }
        if !expired.is_empty() {
            info!(
                count = expired.len(),
                reference_time, "dropping queued requests past their deadline"
            );
            self.state.drop_expired_requests(&expired);
        }
    }

    /// Timer tick: either kick off a new round or prepare a speculative one.
    async fn on_timer_tick(&mut self) {
        self.sweep_queued_expired();
        // Retry an unavailable latest view of the committed head. Only between rounds: with a
        // round in flight the committed SMT is not the state the head certified.
        if self.inflight.is_none()
            && self.proving_data.is_none()
            && self
                .republish_pending
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            // The head was published again: batch waiters (which read the retained catalog) get a
            // fresh read. Outside every lock; a wake asserts nothing.
            if self.publish_head(true).await {
                self.state.notify_waiters();
            }
        }
        match self.inflight.as_ref() {
            None => {
                if !self.pending.is_empty() {
                    self.start_round().await;
                }
            }
            Some(inf) => {
                // Only Collecting specs need prep; Prepared specs are waiting
                // on the inflight UC. Prep is skipped for an empty buffer —
                // nothing to insert, nothing to prove.
                if let SpecState::Collecting { buffer, .. } = &inf.spec {
                    if !buffer.is_empty() {
                        self.prepare_spec().await;
                    }
                }
            }
        }
    }

    // ── Round startup ─────────────────────────────────────────────────────────

    async fn start_round(&mut self) {
        // Don't start a new primary round while a ZK proof is in-flight.
        if self.proving_data.is_some() {
            return;
        }

        let batch = std::mem::take(&mut self.pending);
        if batch.is_empty() {
            return;
        }

        let block_number = self.state.current_block_number().await;
        // Pin the reference time for the whole round: every leaf value binds
        // it and the certification request reports it. Publishing it lets
        // admission reject an already-expired request without waiting for a
        // round, and assign a default deadline to one that omits its timeout.
        let reference_time = self.bft.reference_time();
        self.state.set_reference_time(reference_time);
        let (batch, expired) = partition_expired(batch, reference_time);
        if !expired.is_empty() {
            warn!(
                block = block_number,
                count = expired.len(),
                reference_time,
                "dropping expired certification requests"
            );
            self.state.drop_expired_requests(&expired);
        }
        if batch.is_empty() {
            return;
        }

        info!(
            block = block_number,
            count = batch.len(),
            reference_time,
            "starting round"
        );

        // The authenticated SMT relation is StateID -> TransactionHash. The
        // remaining certification fields are verified by request validation
        // and returned so clients can bind the proof to their transaction.
        let pairs: Vec<(rsmt::SmtKey, Vec<u8>)> = batch.par_iter().map(request_smt_pair).collect();

        let mut proposed_snap = self.smt.create_snapshot();

        // Request the consistency-proof envelope for Rsmt and Zk modes.
        let with_proof = !matches!(self.config.proof_mode, ConsistencyProofMode::Off);
        let (flags, envelope) = match proposed_snap.insert_batch(&pairs, reference_time, with_proof)
        {
            Ok(r) => r,
            Err(e) => {
                warn!(block = block_number, err = %e, "insert_batch failed — discarding round");
                proposed_snap.discard();
                self.pending.extend(batch);
                return;
            }
        };

        let inserted: Vec<ProcessedRecord> = batch
            .iter()
            .zip(flags.iter())
            .filter(|(_, &inserted)| inserted)
            .map(|(req, _)| ProcessedRecord {
                state_id_hex: req.state_id_hex.clone(),
                cert_data: CertDataFields {
                    predicate_cbor: req.predicate_cbor.clone(),
                    source_state_hash: req.source_state_hash.clone(),
                    transaction_hash: req.transaction_hash.clone(),
                    expires_at: req.expires_at,
                    witness: req.witness.clone(),
                },
                effective_timeout: req.effective_timeout,
            })
            .collect();

        let new_root = match proposed_snap.root_hash() {
            Ok(r) => r,
            Err(e) => {
                warn!(block = block_number, err = %e, "root_hash failed — discarding round");
                proposed_snap.discard();
                self.pending.extend(batch);
                return;
            }
        };
        let prev_root = self.current_root;
        let dropped = batch.len() - inserted.len();

        // Fork for speculative next-round work.
        let spec_snap = proposed_snap.fork();

        let new_leaves = inserted.len() as u64;
        let state_size = self.leaf_count + new_leaves;

        // Determine the proof to attach, or start background ZK proving.
        match self.config.proof_mode {
            ConsistencyProofMode::Zk => {
                // For Zk mode: spawn a background thread to generate the proof.
                // WAL and commit_block happen only after the proof arrives.
                let prover = match self.prover.as_ref() {
                    Some(p) => Arc::clone(p),
                    None => {
                        error!(block = block_number, "ZK mode but prover not initialized");
                        proposed_snap.discard();
                        spec_snap.discard();
                        self.pending.extend(batch);
                        return;
                    }
                };
                let envelope = match envelope {
                    Some(e) => e,
                    None => {
                        error!(
                            block = block_number,
                            "ZK mode but insert_batch returned no envelope"
                        );
                        proposed_snap.discard();
                        spec_snap.discard();
                        self.pending.extend(batch);
                        return;
                    }
                };
                let kind_str = self.config.zk_proof_kind.clone();
                let proof_tx = self.proof_tx.clone();
                let prev = prev_root.unwrap_or([0u8; 32]);
                let new = new_root.unwrap_or([0u8; 32]);
                std::thread::spawn(move || {
                    let result = (|| -> anyhow::Result<Vec<u8>> {
                        let kind = kind_str
                            .parse::<zk_host::ZkProofKind>()
                            .map_err(|e| anyhow::anyhow!("invalid zk_proof_kind: {e}"))?;
                        prover.prove_with_kind(&envelope, prev, new, reference_time, kind)
                    })();
                    let _ = proof_tx.blocking_send(result);
                });
                let proof_started_at = std::time::Instant::now();
                info!(
                    block = block_number,
                    "ZK proof started in background thread"
                );
                self.proving_data = Some(ProvingRoundData {
                    block_number,
                    reference_time,
                    new_root,
                    prev_root,
                    new_leaves,
                    state_size,
                    proposed_snap,
                    spec_snap,
                    batch,
                    inserted,
                    dropped,
                    proof_started_at,
                });
                // Return: WAL + commit_block + inflight set in on_proving_complete.
                return;
            }
            _ => {}
        }

        // Off / Rsmt: synchronous path — proof is ready now.
        let zk_proof = match self.config.proof_mode {
            ConsistencyProofMode::Off => None,
            ConsistencyProofMode::Rsmt => envelope,
            ConsistencyProofMode::Zk => unreachable!(),
        };

        // Write WAL before BFT submission so the batch is durable on disk.
        // If this fails, abort the round rather than submit without crash protection.
        if let Some(wal) = &self.wal {
            let wal_entry = PendingRound {
                block_number,
                reference_time,
                prev_root,
                new_root,
                zk_proof: zk_proof.clone(),
                new_leaves,
                state_size,
                inserted: inserted
                    .iter()
                    .map(|r| WalRecord {
                        state_id: hex::decode(&r.state_id_hex).unwrap_or_default(),
                        predicate_cbor: r.cert_data.predicate_cbor.clone(),
                        source_state_hash: r.cert_data.source_state_hash.clone(),
                        transaction_hash: r.cert_data.transaction_hash.clone(),
                        expires_at: r.cert_data.expires_at,
                        effective_timeout: r.effective_timeout,
                        witness: r.cert_data.witness.clone(),
                    })
                    .collect(),
            };
            if let Err(e) = wal.write_pending_round(&wal_entry) {
                error!(block = block_number, err = %e, "WAL write failed — aborting round");
                proposed_snap.discard();
                spec_snap.discard();
                self.pending.extend(batch);
                return;
            }
        }

        if let Err(e) = self
            .bft
            .commit_block(
                block_number,
                new_root,
                prev_root,
                zk_proof,
                reference_time,
                new_leaves,
                state_size,
            )
            .await
        {
            error!(block = block_number, err = %e, "commit_block failed — rolling back");
            proposed_snap.discard();
            spec_snap.discard();
            self.pending.extend(batch);
            return;
        }

        // Spawn a task to await the UC.
        let bft = Arc::clone(&self.bft);
        let uc_tx = self.uc_tx.clone();
        tokio::spawn(async move {
            let result = bft.wait_for_uc(block_number).await;
            let _ = uc_tx.send(result).await;
        });

        let root_hex = new_root.map(hex::encode).unwrap_or_else(|| "empty".into());
        info!(
            block = block_number, count = batch.len(), root = %root_hex,
            "round proposed, waiting for UC"
        );

        self.inflight = Some(InFlightRound {
            block_number,
            reference_time,
            new_root,
            proposed_snap,
            spec: SpecState::Collecting {
                snap: spec_snap,
                buffer: Vec::new(),
            },
            submitted_batch: batch,
            inserted,
            dropped,
        });

        // Seed the new inflight round's speculative buffer with any requests
        // that accumulated in self.pending after a prior spec-prep finished
        // but before this round was submitted.
        self.drain_pending_into_spec_buffer();
    }

    /// Move any pending requests into the current inflight's spec buffer
    /// (if it's still collecting). No-op otherwise.
    fn drain_pending_into_spec_buffer(&mut self) {
        let inf = match self.inflight.as_mut() {
            Some(i) => i,
            None => return,
        };
        if let SpecState::Collecting { buffer, .. } = &mut inf.spec {
            if !self.pending.is_empty() {
                buffer.extend(std::mem::take(&mut self.pending));
            }
        }
    }

    // ── Speculative round preparation / submission ───────────────────────────

    /// Transition the current inflight round's spec state from Collecting to
    /// Prepared by running a single `insert_batch_with_proof` pass on
    /// `spec_snap`. This produces both the tree update and the consistency
    /// proof in one pass, while the inflight round is still waiting for its
    /// UC. Called when the round timer ticks or the buffer fills up.
    async fn prepare_spec(&mut self) {
        // Take the inflight out by value so we can destructure its spec
        // state without fighting the borrow checker.
        let mut inf = match self.inflight.take() {
            Some(i) => i,
            None => return,
        };

        let (mut snap, buffer) = match inf.spec {
            SpecState::Collecting { snap, buffer } => (snap, buffer),
            prepared @ SpecState::Prepared { .. } => {
                // Already prepared — nothing to do.
                inf.spec = prepared;
                self.inflight = Some(inf);
                return;
            }
        };

        if buffer.is_empty() {
            inf.spec = SpecState::Collecting { snap, buffer };
            self.inflight = Some(inf);
            return;
        }

        let block_number = inf.block_number.saturating_add(1);
        let count = buffer.len();
        // The speculative round runs under the reference time known now; if a
        // certificate arrives with a later seal timestamp the promoted round
        // pins that instead and the buffer is re-inserted.
        let reference_time = self.bft.reference_time();
        let (buffer, expired) = partition_expired(buffer, reference_time);
        if !expired.is_empty() {
            warn!(
                block = block_number,
                count = expired.len(),
                reference_time,
                "dropping expired certification requests"
            );
            self.state.drop_expired_requests(&expired);
        }
        if buffer.is_empty() {
            inf.spec = SpecState::Collecting {
                snap,
                buffer: Vec::new(),
            };
            self.inflight = Some(inf);
            return;
        }

        // Build StateID -> TransactionHash pairs, mirroring start_round.
        let pairs: Vec<(rsmt::SmtKey, Vec<u8>)> = buffer.par_iter().map(request_smt_pair).collect();

        let with_proof = !matches!(self.config.proof_mode, ConsistencyProofMode::Off);
        let (flags, zk_proof) = match snap.insert_batch(&pairs, reference_time, with_proof) {
            Ok(r) => r,
            Err(e) => {
                warn!(
                    block = block_number,
                    err = %e,
                    "spec prep insert_batch failed — requeuing buffer"
                );
                snap.discard();
                self.pending.extend(buffer);
                // Replace spec with a fresh empty Collecting fork so the
                // next wave of requests can still accumulate.
                inf.spec = SpecState::Collecting {
                    snap: inf.proposed_snap.fork(),
                    buffer: Vec::new(),
                };
                self.inflight = Some(inf);
                return;
            }
        };

        let inserted: Vec<ProcessedRecord> = buffer
            .iter()
            .zip(flags.iter())
            .filter(|(_, &ok)| ok)
            .map(|(req, _)| ProcessedRecord {
                state_id_hex: req.state_id_hex.clone(),
                cert_data: CertDataFields {
                    predicate_cbor: req.predicate_cbor.clone(),
                    source_state_hash: req.source_state_hash.clone(),
                    transaction_hash: req.transaction_hash.clone(),
                    expires_at: req.expires_at,
                    witness: req.witness.clone(),
                },
                effective_timeout: req.effective_timeout,
            })
            .collect();

        let new_root = match snap.root_hash() {
            Ok(r) => r,
            Err(e) => {
                error!(block = block_number, err = %e, "spec prep root_hash failed");
                snap.discard();
                self.pending.extend(buffer);
                inf.spec = SpecState::Collecting {
                    snap: inf.proposed_snap.fork(),
                    buffer: Vec::new(),
                };
                self.inflight = Some(inf);
                return;
            }
        };
        let dropped = buffer.len() - inserted.len();

        info!(
            count,
            dropped,
            root = %new_root.map(hex::encode).unwrap_or_else(|| "empty".into()),
            "spec round prepared (awaiting UC of previous round)"
        );

        inf.spec = SpecState::Prepared {
            reference_time,
            snap,
            new_root,
            zk_proof,
            batch: buffer,
            inserted,
            dropped,
        };
        self.inflight = Some(inf);
    }

    /// Submit an already-Prepared speculative round to BFT Core and turn it
    /// into the new inflight round. Called right after the previous round's
    /// UC has been committed.
    ///
    /// In Zk mode, `zk_proof` contains the consistency-proof envelope (not yet
    /// an SP1 proof). A background proving thread is spawned and WAL/commit
    /// happen only after the proof arrives via `on_proving_complete`.
    #[allow(clippy::too_many_arguments)]
    async fn submit_prepared_spec(
        &mut self,
        block_number: u64,
        snap: S::Snapshot,
        new_root: Option<[u8; 32]>,
        reference_time: u64,
        zk_proof: Option<Vec<u8>>,
        batch: Vec<ValidatedRequest>,
        inserted: Vec<ProcessedRecord>,
        dropped: usize,
    ) {
        let current_reference_time = self.bft.reference_time();
        if reference_time != current_reference_time {
            warn!(
                block = block_number,
                prepared_reference_time = reference_time,
                current_reference_time,
                "prepared speculative round has stale reference time; rebuilding"
            );
            snap.discard();
            let mut pending = batch;
            pending.extend(std::mem::take(&mut self.pending));
            self.pending = pending;
            self.publish_reference_time();
            self.start_round().await;
            return;
        }

        let prev_root = self.current_root;
        let new_leaves = inserted.len() as u64;
        let state_size = self.leaf_count + new_leaves;

        // In Zk mode the envelope must be proved before submission.
        if matches!(self.config.proof_mode, ConsistencyProofMode::Zk) {
            let prover = match self.prover.as_ref() {
                Some(p) => Arc::clone(p),
                None => {
                    error!(
                        block = block_number,
                        "ZK mode but prover not initialized (spec submit)"
                    );
                    snap.discard();
                    self.pending.extend(batch);
                    return;
                }
            };
            let envelope = match zk_proof {
                Some(e) => e,
                None => {
                    error!(
                        block = block_number,
                        "ZK mode but spec round has no envelope"
                    );
                    snap.discard();
                    self.pending.extend(batch);
                    return;
                }
            };
            let mut snap = snap;
            let spec_snap = snap.fork();
            let kind_str = self.config.zk_proof_kind.clone();
            let proof_tx = self.proof_tx.clone();
            let prev = prev_root.unwrap_or([0u8; 32]);
            let new = new_root.unwrap_or([0u8; 32]);
            std::thread::spawn(move || {
                let result = (|| -> anyhow::Result<Vec<u8>> {
                    let kind = kind_str
                        .parse::<zk_host::ZkProofKind>()
                        .map_err(|e| anyhow::anyhow!("invalid zk_proof_kind: {e}"))?;
                    prover.prove_with_kind(&envelope, prev, new, reference_time, kind)
                })();
                let _ = proof_tx.blocking_send(result);
            });
            let proof_started_at = std::time::Instant::now();
            info!(
                block = block_number,
                "ZK proof started in background thread (spec submit)"
            );
            self.proving_data = Some(ProvingRoundData {
                block_number,
                reference_time,
                new_root,
                prev_root,
                new_leaves,
                state_size,
                proposed_snap: snap,
                spec_snap,
                batch,
                inserted,
                dropped,
                proof_started_at,
            });
            return;
        }

        // Off / Rsmt: synchronous submit.
        let mut snap = snap;
        let new_spec_snap = snap.fork();

        if let Some(wal) = &self.wal {
            let wal_entry = PendingRound {
                block_number,
                reference_time,
                prev_root,
                new_root,
                zk_proof: zk_proof.clone(),
                new_leaves,
                state_size,
                inserted: inserted
                    .iter()
                    .map(|r| WalRecord {
                        state_id: hex::decode(&r.state_id_hex).unwrap_or_default(),
                        predicate_cbor: r.cert_data.predicate_cbor.clone(),
                        source_state_hash: r.cert_data.source_state_hash.clone(),
                        transaction_hash: r.cert_data.transaction_hash.clone(),
                        expires_at: r.cert_data.expires_at,
                        effective_timeout: r.effective_timeout,
                        witness: r.cert_data.witness.clone(),
                    })
                    .collect(),
            };
            if let Err(e) = wal.write_pending_round(&wal_entry) {
                error!(block = block_number, err = %e, "WAL write failed (spec submit) — aborting round");
                snap.discard();
                new_spec_snap.discard();
                self.pending.extend(batch);
                return;
            }
        }

        if let Err(e) = self
            .bft
            .commit_block(
                block_number,
                new_root,
                prev_root,
                zk_proof,
                reference_time,
                new_leaves,
                state_size,
            )
            .await
        {
            error!(block = block_number, err = %e, "commit_block (spec submit) failed — rolling back");
            snap.discard();
            new_spec_snap.discard();
            self.pending.extend(batch);
            return;
        }

        let bft = Arc::clone(&self.bft);
        let uc_tx = self.uc_tx.clone();
        tokio::spawn(async move {
            let result = bft.wait_for_uc(block_number).await;
            let _ = uc_tx.send(result).await;
        });

        let root_hex = new_root.map(hex::encode).unwrap_or_else(|| "empty".into());
        info!(
            block = block_number,
            count = batch.len(),
            root = %root_hex,
            "prepared spec round submitted, waiting for UC"
        );

        self.inflight = Some(InFlightRound {
            block_number,
            reference_time,
            new_root,
            proposed_snap: snap,
            spec: SpecState::Collecting {
                snap: new_spec_snap,
                buffer: Vec::new(),
            },
            submitted_batch: batch,
            inserted,
            dropped,
        });

        // Requests that accumulated in self.pending after spec prep seed the
        // new inflight round's speculative buffer.
        self.drain_pending_into_spec_buffer();
    }

    // ── ZK proof arrival ──────────────────────────────────────────────────────

    /// Called when the background proving thread sends its result.
    /// Writes WAL, calls `commit_block`, and promotes `proving_data` to
    /// an `InFlightRound`.  On error, discards the snapshot and requeues
    /// the batch.
    async fn on_proving_complete(&mut self, result: anyhow::Result<Vec<u8>>) {
        let data = match self.proving_data.take() {
            Some(d) => d,
            None => {
                warn!("ZK proof arrived but no proving_data — ignoring");
                return;
            }
        };

        let proof_bytes = match result {
            Ok(bytes) => {
                let elapsed = data.proof_started_at.elapsed();
                info!(
                    block      = data.block_number,
                    leaves     = data.new_leaves,
                    proof_kind = %self.config.zk_proof_kind,
                    proof_size = bytes.len(),
                    elapsed_ms = elapsed.as_millis(),
                    "ZK proof complete, submitting to BFT Core"
                );
                bytes
            }
            Err(e) => {
                error!(block = data.block_number, err = %e, "ZK proof failed — requeuing batch");
                data.proposed_snap.discard();
                data.spec_snap.discard();
                self.pending.extend(data.batch);
                return;
            }
        };

        // Write WAL now that we have the proof.
        if let Some(wal) = &self.wal {
            let wal_entry = PendingRound {
                block_number: data.block_number,
                reference_time: data.reference_time,
                prev_root: data.prev_root,
                new_root: data.new_root,
                zk_proof: Some(proof_bytes.clone()),
                new_leaves: data.new_leaves,
                state_size: data.state_size,
                inserted: data
                    .inserted
                    .iter()
                    .map(|r| WalRecord {
                        state_id: hex::decode(&r.state_id_hex).unwrap_or_default(),
                        predicate_cbor: r.cert_data.predicate_cbor.clone(),
                        source_state_hash: r.cert_data.source_state_hash.clone(),
                        transaction_hash: r.cert_data.transaction_hash.clone(),
                        expires_at: r.cert_data.expires_at,
                        effective_timeout: r.effective_timeout,
                        witness: r.cert_data.witness.clone(),
                    })
                    .collect(),
            };
            if let Err(e) = wal.write_pending_round(&wal_entry) {
                error!(block = data.block_number, err = %e, "WAL write failed after ZK proof — aborting round");
                data.proposed_snap.discard();
                data.spec_snap.discard();
                self.pending.extend(data.batch);
                return;
            }
        }

        if let Err(e) = self
            .bft
            .commit_block(
                data.block_number,
                data.new_root,
                data.prev_root,
                Some(proof_bytes),
                data.reference_time,
                data.new_leaves,
                data.state_size,
            )
            .await
        {
            error!(block = data.block_number, err = %e, "commit_block after ZK proof failed — rolling back");
            data.proposed_snap.discard();
            data.spec_snap.discard();
            self.pending.extend(data.batch);
            return;
        }

        let bft = Arc::clone(&self.bft);
        let uc_tx = self.uc_tx.clone();
        let block_number = data.block_number;
        tokio::spawn(async move {
            let result = bft.wait_for_uc(block_number).await;
            let _ = uc_tx.send(result).await;
        });

        let root_hex = data
            .new_root
            .map(hex::encode)
            .unwrap_or_else(|| "empty".into());
        info!(
            block = data.block_number, count = data.batch.len(), root = %root_hex,
            "ZK round proposed, waiting for UC"
        );

        self.inflight = Some(InFlightRound {
            block_number: data.block_number,
            reference_time: data.reference_time,
            new_root: data.new_root,
            proposed_snap: data.proposed_snap,
            spec: SpecState::Collecting {
                snap: data.spec_snap,
                buffer: Vec::new(),
            },
            submitted_batch: data.batch,
            inserted: data.inserted,
            dropped: data.dropped,
        });

        self.drain_pending_into_spec_buffer();
    }

    // ── UC arrival ────────────────────────────────────────────────────────────

    async fn on_uc_result(&mut self, uc_result: anyhow::Result<Vec<u8>>) -> anyhow::Result<()> {
        self.publish_reference_time();
        let inf = match self.inflight.take() {
            Some(i) => i,
            None => {
                warn!("UC arrived but no inflight round");
                return Ok(());
            }
        };

        // The certificate encoding determines both the shard-root hash and the
        // validator signing preimage. Enforce the one canonical profile before
        // mutating or persisting the certified SMT state, regardless of which
        // BftCommitter implementation supplied it.
        let proposed_root = inf.new_root;
        let uc_result = uc_result.and_then(|uc_cbor| {
            let value = decode_cbor_value(&uc_cbor)?;
            let certified_root = unicity_certificate_state_root(&value)?;
            let certified_reference_time = unicity_certificate_reference_time(&value)?;
            anyhow::ensure!(
                certified_root == proposed_root,
                "Unicity Certificate root does not match the proposed SMT root"
            );
            anyhow::ensure!(
                certified_reference_time == inf.reference_time,
                "Unicity Certificate reference time {certified_reference_time} does not match round reference time {}",
                inf.reference_time
            );
            Ok(uc_cbor)
        });

        match uc_result {
            Ok(uc_cbor) => {
                // The WAL already holds every inserted record. Save the certificate
                // before advancing the tree so a failed final write is replayable.
                if let Some(wal) = &self.wal {
                    wal.write_pending_certificate(&uc_cbor)?;
                }
                inf.proposed_snap.commit(&mut self.smt)?;
                self.current_root = inf.new_root;
                self.leaf_count += inf.inserted.len() as u64;

                // The committed root has advanced. Stop new callers from
                // selecting the old certified view, then pin the new backend
                // view before any later round can mutate the store again.
                // The head moves to this block even if it is never published: an older block
                // cannot become latest again.
                self.state.clear_certified_snapshot_for(inf.block_number);
                self.publish_settled(); // a new head: its own failure history
                let certified_snapshot = match self.pin_certified_snapshot() {
                    Ok(snapshot) => Some(snapshot),
                    Err(error) => {
                        self.note_pin_failure(); // retried by the timer between rounds
                        error!(
                            block = inf.block_number,
                            err = %error,
                            "failed to pin certified SMT snapshot; proof service unavailable"
                        );
                        None
                    }
                };

                let recovered_state_ids = if inf.submitted_batch.is_empty() {
                    inf.inserted
                        .iter()
                        .map(|record| record.state_id_hex.clone())
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };

                let mut finalized: Vec<_> = inf
                    .inserted
                    .into_iter()
                    .map(|record| FinalizedRecord {
                        state_id_hex: record.state_id_hex,
                        block_number: inf.block_number,
                        reference_time: inf.reference_time,
                        cert_data: record.cert_data,
                        merkle_path_cbor: None,
                    })
                    .collect();
                if let Err(e) = self.cache_proofs(&mut finalized) {
                    warn!(block = inf.block_number, err = %e, "saving records without cached proofs");
                }

                let unique_count = finalized.len();
                let dropped_count = inf.dropped;

                let root_hex = inf
                    .new_root
                    .map(hex::encode)
                    .unwrap_or_else(|| "empty".into());
                let block = BlockInfo {
                    block_number: inf.block_number,
                    root_hash: inf.new_root,
                    uc_cbor,
                };
                self.state.finalize_round(block.clone(), finalized).await?;
                self.state.resolve_requests(&inf.submitted_batch);
                for state_id_hex in &recovered_state_ids {
                    self.state.resolve_state_id_hex(state_id_hex);
                }
                if let Some(snapshot) = certified_snapshot {
                    if let Err(error) = self.state.publish_certified_snapshot(block, snapshot) {
                        error!(
                            block = inf.block_number,
                            err = %error,
                            "failed to publish certified SMT snapshot"
                        );
                        self.state.clear_certified_snapshot_for(inf.block_number);
                    }
                }

                // The whole certified attempt is done (records, block, pending resolution and
                // the snapshot publication or its failure): ask waiters to re-read. No lock is
                // held here, and nothing before this point (proposal, speculative insert,
                // BFT submission, the temporary clear) ever wakes a waiter.
                self.state.notify_waiters();

                info!(
                    block   = inf.block_number,
                    root    = %root_hex,
                    unique  = unique_count,
                    dropped = dropped_count,
                    "round finalized"
                );

                // Continue with the speculative round, if any.
                match inf.spec {
                    SpecState::Prepared {
                        snap,
                        new_root,
                        reference_time,
                        zk_proof,
                        batch,
                        inserted,
                        dropped,
                    } => {
                        let next_block = self.state.current_block_number().await;
                        self.submit_prepared_spec(
                            next_block,
                            snap,
                            new_root,
                            reference_time,
                            zk_proof,
                            batch,
                            inserted,
                            dropped,
                        )
                        .await;
                    }
                    SpecState::Collecting { snap, buffer } => {
                        // Spec was still accumulating (timer hadn't ticked and
                        // batch_limit wasn't reached). Drop the old fork and
                        // requeue its buffer into `self.pending` with no round
                        // inflight; the normal round_duration timer or
                        // batch_limit trigger (handle_new_request/on_timer_tick)
                        // will call start_round() once actually due. Starting
                        // it here unconditionally would fire a new round on
                        // every UC round-trip, collapsing the round cadence to
                        // the BFT commit latency instead of the configured
                        // timer/batch_limit.
                        snap.discard();
                        let mut merged = buffer;
                        merged.extend(std::mem::take(&mut self.pending));
                        self.pending = merged;
                    }
                }
            }
            Err(e) => {
                // A replay has no submitted requests to requeue. Preserve its WAL.
                if inf.submitted_batch.is_empty() {
                    return Err(e);
                }
                // Classify the failure: typed BFT Core rejection (CertRejection)
                // vs generic transport error (connection dropped, sender closed).
                // Treat generic transport errors like Transient — retry the batch.
                let rejection = e.downcast_ref::<CertRejection>().cloned();
                let status = rejection
                    .as_ref()
                    .map(|r| r.status)
                    .unwrap_or(CertStatus::Transient);

                match status {
                    CertStatus::ProofInvalid => {
                        error!(
                            block = inf.block_number,
                            err = %e,
                            "BFT Core rejected batch as proof-invalid — dropping submitted batch"
                        );
                        inf.proposed_snap.discard();
                        // DROP submitted_batch — its proof is inconsistent with
                        // the batch itself; replaying would fail the same way.
                        self.state.resolve_requests(&inf.submitted_batch);
                        // Terminal: these states are no longer pending; waiters re-read now.
                        self.state.notify_waiters();
                        let dropped = inf.submitted_batch.len();
                        drop(inf.submitted_batch);
                        warn!(dropped_requests = dropped, "discarded proof-invalid batch");
                        // Speculative work built on top of the discarded batch is
                        // also invalid against the (unchanged) committed state —
                        // but the *requests* themselves may still be fine, so
                        // requeue them to be re-processed in a fresh round.
                        match inf.spec {
                            SpecState::Collecting { snap, buffer } => {
                                snap.discard();
                                self.pending.extend(buffer);
                            }
                            SpecState::Prepared { snap, batch, .. } => {
                                snap.discard();
                                self.pending.extend(batch);
                            }
                        }
                    }
                    CertStatus::Fatal => {
                        error!(
                            block = inf.block_number,
                            err = %e,
                            "FATAL rejection from BFT Core — shutting down round manager"
                        );
                        inf.proposed_snap.discard();
                        self.state.resolve_requests(&inf.submitted_batch);
                        match inf.spec {
                            SpecState::Collecting { snap, .. } => snap.discard(),
                            SpecState::Prepared { snap, .. } => snap.discard(),
                        }
                        // Terminal: wake waiters, then shut down (the server drains the rest).
                        self.state.notify_waiters();
                        self.shutdown_notify.notify_waiters();
                    }
                    // Transient, RequestInvalid, Ok (unreachable via Err), or
                    // generic transport error: roll back and requeue.
                    _ => {
                        error!(block = inf.block_number, err = %e, "UC failed — rolling back and requeuing");
                        inf.proposed_snap.discard();
                        self.pending.extend(inf.submitted_batch);
                        match inf.spec {
                            SpecState::Collecting { snap, buffer } => {
                                snap.discard();
                                self.pending.extend(buffer);
                            }
                            SpecState::Prepared { snap, batch, .. } => {
                                snap.discard();
                                self.pending.extend(batch);
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn cache_proofs(&mut self, records: &mut [FinalizedRecord]) -> anyhow::Result<()> {
        let keys = records
            .iter()
            .map(|r| hex::decode(&r.state_id_hex).map(|id| state_id_to_smt_key(&id)))
            .collect::<Result<Vec<_>, _>>()?;
        #[cfg(test)]
        if self.fail_proof_read {
            anyhow::bail!("injected proof read failure");
        }
        let proofs = self.smt.get_inclusion_proofs_batch(&keys)?;
        anyhow::ensure!(proofs.len() == records.len(), "incomplete proof batch");
        for (record, proof) in records.iter_mut().zip(proofs) {
            record.merkle_path_cbor = Some(proof.to_bytes());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exclusive certification request deadline every fixture in this module uses.
    const TEST_EXPIRES_AT: u64 = 1_755_003_600;

    #[test]
    fn the_declared_batch_carries_the_transaction_hash() {
        let request = ValidatedRequest {
            state_id_hex: hex::encode([0x11; 32]),
            state_id: vec![0x11; 32],
            predicate_cbor: vec![0x22],
            source_state_hash: vec![0x33; 32],
            transaction_hash: vec![0x44; 32],
            expires_at: Some(TEST_EXPIRES_AT),
            effective_timeout: TEST_EXPIRES_AT,
            witness: vec![0x55; 65],
            public_key: vec![0x66; 33],
        };

        // The batch a round declares carries the transaction hash; the value
        // the tree stores is derived from it and the round's reference time,
        // so BFT Core can re-derive it from the reference time it enforces.
        let (key, value) = request_smt_pair(&request);
        assert_eq!(key, [0x11; 32]);
        assert_eq!(value, request.transaction_hash);
        assert_ne!(
            rsmt::leaf_value(&value, 1_755_000_000).to_vec(),
            request.transaction_hash
        );
    }

    fn request_with_deadline(effective_timeout: u64) -> ValidatedRequest {
        ValidatedRequest {
            state_id_hex: hex::encode([0x11; 32]),
            state_id: vec![0x11; 32],
            predicate_cbor: vec![0x22],
            source_state_hash: vec![0x33; 32],
            transaction_hash: vec![0x44; 32],
            expires_at: None,
            effective_timeout,
            witness: vec![0x55; 65],
            public_key: vec![0x66; 33],
        }
    }

    fn round_config() -> RoundConfig {
        RoundConfig {
            round_duration_ms: 1_000,
            batch_limit: 100,
            proof_mode: ConsistencyProofMode::Off,
            zk_proof_kind: "core".into(),
        }
    }

    /// The timeout is exclusive, and the check that decides is the one made
    /// against the reference time the round actually builds its leaves under.
    #[test]
    fn expired_requests_are_dropped_at_materialisation() {
        let batch = vec![
            request_with_deadline(1_755_000_001),
            request_with_deadline(1_755_000_000),
            request_with_deadline(1_754_999_999),
        ];

        let (admitted, expired) = partition_expired(batch, 1_755_000_000);

        assert_eq!(admitted.len(), 1);
        assert_eq!(admitted[0].effective_timeout, 1_755_000_001);
        assert_eq!(expired.len(), 2);
    }

    /// The committer, driven the way the round manager drives it, issues a chain of
    /// native-profile certificates: the previous root comes from the caller and each
    /// seal chains the previous seal hash.
    #[tokio::test]
    async fn stub_committer_issues_a_native_profile_chain() {
        use ciborium::Value;
        let bft = BftCommitterStub::with_partition(5);
        let mut prev = None;
        let mut seen = Vec::new();
        for (n, root) in [(1u64, Some([0xA1; 32])), (2, Some([0xB2; 32])), (3, None)] {
            let rt = bft.reference_time();
            bft.commit_block(n, root, prev, None, rt, 0, 0)
                .await
                .unwrap();
            let uc = bft.wait_for_uc(n).await.unwrap();
            assert_eq!(stub_uc::legacy_stub_marker(&uc), None);
            let Value::Tag(_, v) = decode_cbor_value(&uc).unwrap() else {
                panic!()
            };
            let Value::Array(v) = *v else { panic!() };
            let Value::Tag(_, seal) = &v[6] else { panic!() };
            let Value::Array(seal) = &**seal else {
                panic!()
            };
            seen.push(seal[5].clone());
            prev = root;
        }
        assert!(matches!(seen[0], Value::Null));
        assert!(matches!(seen[1], Value::Bytes(_)) && seen[1] != seen[2]);
    }

    #[test]
    fn stub_certificate_uses_the_canonical_profile() {
        let encoded = stub_uc::generate(&StubUcParams {
            partition_id: stub_uc::DEFAULT_PARTITION_ID,
            block_number: 7,
            prev_root: Some(&[0x66; 32]),
            new_root: Some(&[0x77; 32]),
            reference_time: 1_755_000_000,
            seal_timestamp: 1_755_000_001,
            prev_seal_hash: None,
        })
        .cbor;
        let value = decode_cbor_value(&encoded).unwrap();
        assert_eq!(
            unicity_certificate_state_root(&value).unwrap(),
            Some([0x77; 32])
        );
        assert_eq!(
            unicity_certificate_reference_time(&value).unwrap(),
            1_755_000_000
        );
        assert_eq!(
            crate::api::cbor::unicity_certificate_next_reference_time(&value).unwrap(),
            1_755_000_001
        );
        assert!(matches!(
            value,
            ciborium::Value::Tag(crate::api::cbor::UNICITY_CERTIFICATE_TAG, _)
        ));
    }

    #[test]
    fn constructing_round_manager_publishes_stub_reference_time() {
        let (request_tx, request_rx) = mpsc::channel(1);
        let state = AggregatorState::new(request_tx, None);
        let bft = Arc::new(BftCommitterStub::new());
        let reference_time = bft.reference_time();

        let _manager = RoundManager::new(round_config(), request_rx, Arc::clone(&state), bft);

        assert_eq!(
            state.effective_timeout(Some(reference_time + 1)),
            Some(reference_time + 1)
        );
    }

    #[tokio::test]
    async fn stale_prepared_round_is_rebuilt_under_current_reference_time() {
        let (request_tx, request_rx) = mpsc::channel(1);
        let state = AggregatorState::new(request_tx, None);
        let bft = Arc::new(BftCommitterStub::new());
        let current_reference_time = bft.reference_time();
        let mut manager = RoundManager::new(round_config(), request_rx, Arc::clone(&state), bft);
        let stale_snap = manager.smt.create_snapshot();
        let batch = vec![request_with_deadline(current_reference_time + 100)];

        manager
            .submit_prepared_spec(
                1,
                stale_snap,
                None,
                current_reference_time - 1,
                None,
                batch,
                Vec::new(),
                0,
            )
            .await;

        let inflight = manager.inflight.as_ref().expect("rebuilt round submitted");
        assert_eq!(inflight.reference_time, current_reference_time);
        assert_eq!(inflight.submitted_batch.len(), 1);
        assert!(manager.pending.is_empty());
    }

    struct FailFirstBlock(Arc<crate::storage_rocksdb::RocksDbStore>);

    impl crate::storage::Store for FailFirstBlock {
        fn persist_round(
            &self,
            block: &BlockInfo,
            records: &[FinalizedRecord],
            next: u64,
        ) -> anyhow::Result<()> {
            anyhow::ensure!(block.block_number != 1, "injected persist_round failure");
            self.0.persist_round(block, records, next)
        }
    }

    // Snapshot workers own DB handles until their request channels close.
    // Keep the last handle here so the lock is released synchronously.
    async fn close_db(db: Arc<rocksdb::DB>) {
        while Arc::strong_count(&db) > 1 {
            time::sleep(Duration::from_millis(1)).await;
        }
    }

    // Expose an independently advancing root, with the same strict timestamp
    // check as the live committer. Only the transport is replaced by the stub.
    struct StrictRoot {
        inner: BftCommitterStub,
        head: Vec<u8>,
    }

    #[async_trait]
    impl BftCommitter for StrictRoot {
        async fn latest_certificate(&self) -> anyhow::Result<Option<Vec<u8>>> {
            tokio::task::yield_now().await;
            Ok(Some(self.head.clone()))
        }
        fn reference_time(&self) -> u64 {
            self.inner.reference_time()
        }
        fn subscribe_reference_time(&self) -> watch::Receiver<u64> {
            self.inner.subscribe_reference_time()
        }
        async fn commit_block(
            &self,
            n: u64,
            root: Option<[u8; 32]>,
            prev: Option<[u8; 32]>,
            proof: Option<Vec<u8>>,
            at: u64,
            size: u64,
            total: u64,
        ) -> anyhow::Result<()> {
            anyhow::ensure!(at == self.reference_time(), "refused old reference time");
            self.inner
                .commit_block(n, root, prev, proof, at, size, total)
                .await
        }
        async fn wait_for_uc(&self, n: u64) -> anyhow::Result<Vec<u8>> {
            self.inner.wait_for_uc(n).await
        }
    }

    fn stub_at(at: u64) -> BftCommitterStub {
        let inner = BftCommitterStub::new();
        inner
            .reference_time
            .store(at, std::sync::atomic::Ordering::Release);
        inner.reference_time_tx.send_replace(at);
        inner
    }

    fn root_at(at: u64, root: Option<[u8; 32]>, input: u64) -> StrictRoot {
        let inner = stub_at(at);
        let head = stub_uc::generate(&StubUcParams {
            partition_id: stub_uc::DEFAULT_PARTITION_ID,
            block_number: 7,
            reference_time: input,
            seal_timestamp: at,
            prev_root: None,
            new_root: root.as_ref(),
            prev_seal_hash: None,
        })
        .cbor;
        StrictRoot { inner, head }
    }

    async fn open_manager(
        dir: &tempfile::TempDir,
        bft: Arc<dyn BftCommitter>,
    ) -> (
        RoundManager<smt_store::DiskSmt>,
        Arc<crate::storage_rocksdb::RocksDbStore>,
        Arc<rocksdb::DB>,
    ) {
        use crate::storage_rocksdb::RocksDbStore;
        let (store, db) = RocksDbStore::open(dir.path().to_str().unwrap(), 0).unwrap();
        let wal = Arc::new(store);
        let (tx, rx) = mpsc::channel(4);
        let state = AggregatorState::new(tx, Some(wal.clone()));
        state.apply_recovered(wal.recover().unwrap()).await;
        let manager = RoundManager::new_with_disk_smt(
            round_config(),
            rx,
            state,
            bft,
            smt_store::DiskSmt::open(db.clone(), 0).unwrap(),
        )
        .with_wal(wal.clone());
        (manager, wal, db)
    }

    async fn restart_while_waiting(strict: bool) {
        let dir = tempfile::tempdir().unwrap();
        let initial = 1_755_000_000;
        for restart in 0..=3 {
            let at = initial + restart;
            let bft: Arc<dyn BftCommitter> = if strict {
                Arc::new(root_at(at, None, initial - 1))
            } else {
                Arc::new(stub_at(at))
            };
            let (mut manager, wal, db) = open_manager(&dir, bft).await;
            if restart == 0 {
                manager.pending.push(request_with_deadline(initial + 10));
                let mut expiring = request_with_deadline(initial + 1);
                expiring.state_id = vec![0x12; 32];
                expiring.state_id_hex = hex::encode(&expiring.state_id);
                manager.pending.push(expiring);
                manager.start_round().await;
            } else {
                manager.recover_pending_round().await.unwrap();
            }
            let pending = wal.load_pending_round().unwrap().unwrap();
            assert_eq!(pending.reference_time, at);
            assert_eq!(pending.inserted.len(), if restart == 0 { 2 } else { 1 });
            assert_eq!(pending.inserted[0].effective_timeout, initial + 10);
            assert!(wal.load_pending_certificate().unwrap().is_none());
            if restart == 3 {
                let uc = manager.uc_rx.recv().await.unwrap();
                manager.on_uc_result(uc).await.unwrap();
                assert!(wal.load_pending_round().unwrap().is_none());
                let record = wal.recover().unwrap().records.remove(0).1;
                assert_eq!(record.reference_time, at);
                let proof =
                    rsmt::InclusionProof::from_bytes(&record.merkle_path_cbor.unwrap()).unwrap();
                assert!(rsmt::verify_inclusion(
                    &proof,
                    &pending.new_root.unwrap(),
                    &[0x11; 32],
                    &rsmt::leaf_value(&[0x44; 32], at)
                ));
                assert_eq!(manager.state.proof_status_hint(&[0x11; 32]), "included");
            }
            // Before the last restart the manager never consumes the UC.
            drop((manager, wal));
            close_db(db).await;
        }
    }

    #[tokio::test]
    async fn logged_request_is_pending_while_recovery_waits_for_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let at = 1_755_000_000;
        let (mut m, wal, db) = open_manager(&dir, Arc::new(stub_at(at))).await;
        m.pending.push(request_with_deadline(at + 1));
        m.start_round().await;
        drop((m, wal, db));

        let (mut m, _, _) = open_manager(&dir, Arc::new(root_at(at + 1, None, at))).await;
        let state = m.state.clone();
        let id = [0x11; 32];
        let recovery = m.recover_pending_round();
        tokio::pin!(recovery);
        // StrictRoot yields before returning the certificate.
        assert!(futures::poll!(&mut recovery).is_pending());
        assert_eq!(state.proof_status_hint(&id), "pending");
        assert!(matches!(
            state.get_inclusion_proof(&id).await.unwrap(),
            crate::storage::InclusionProofLookup::Pending
        ));
        recovery.await.unwrap();
        assert_eq!(state.proof_status_hint(&id), "expired");
    }

    #[tokio::test]
    async fn restart_waiting_three_times_with_stub() {
        time::timeout(Duration::from_secs(15), restart_while_waiting(false))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn restart_waiting_three_times_with_strict_root() {
        time::timeout(Duration::from_secs(15), restart_while_waiting(true))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn restart_waiting_reconciles_the_certified_head() {
        time::timeout(Duration::from_secs(15), async {
            let dir = tempfile::tempdir().unwrap();
            let at = 1_755_000_000;
            let (mut m, wal, db) = open_manager(&dir, Arc::new(root_at(at, None, at - 1))).await;
            m.pending.push(request_with_deadline(at + 1));
            m.start_round().await;
            let proposal = wal.load_pending_round().unwrap().unwrap();
            drop((m, wal));
            close_db(db).await;

            // With no matching local tree or with a contradictory time, stop
            // without discarding the only copy of the proposed records.
            for (root, input) in [(Some([0x99; 32]), at), (proposal.new_root, at + 1)] {
                let bft = Arc::new(root_at(at + 2, root, input));
                let (mut m, wal, db) = open_manager(&dir, bft).await;
                assert!(m.recover_pending_round().await.is_err());
                assert_eq!(
                    wal.load_pending_round().unwrap().unwrap().new_root,
                    proposal.new_root
                );
                assert!(wal.recover().unwrap().records.is_empty());
                drop((m, wal));
                close_db(db).await;
            }

            // Already certified before expiry. Do not propose it again at the
            // newer seal time, even though its local certificate was never saved.
            let bft = Arc::new(root_at(at + 2, proposal.new_root, at));
            let (mut m, wal, db) = open_manager(&dir, bft.clone()).await;
            m.recover_pending_round().await.unwrap();
            assert!(wal.load_pending_round().unwrap().is_none());
            assert_eq!(wal.recover().unwrap().blocks[0].uc_cbor, bft.head);
            assert_eq!(bft.reference_time(), at + 2);
            drop((m, wal));
            close_db(db).await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn restart_waiting_requeues_an_overtaken_proposal_on_the_synced_tree() {
        time::timeout(Duration::from_secs(15), async {
            let dir = tempfile::tempdir().unwrap();
            let at = 1_755_000_000;
            let (mut m, wal, db) = open_manager(&dir, Arc::new(root_at(at, None, at - 1))).await;
            m.pending.push(request_with_deadline(at + 10));
            m.start_round().await;
            let proposal = wal.load_pending_round().unwrap().unwrap();
            drop((m, wal));
            close_db(db).await;

            // Model a local store caught up to a different committed block 1.
            let (mut m, wal, db) = open_manager(&dir, Arc::new(root_at(at, None, at - 1))).await;
            let mut other = request_with_deadline(at + 10);
            other.state_id = vec![0x22; 32];
            other.state_id_hex = hex::encode(&other.state_id);
            m.pending.push(other);
            m.start_round().await;
            let result = m.uc_rx.recv().await.unwrap();
            m.on_uc_result(result).await.unwrap();
            let synced = m.current_root;
            wal.write_pending_round(&proposal).unwrap();
            drop((m, wal));
            close_db(db).await;

            let (mut m, wal, db) = open_manager(&dir, Arc::new(root_at(at + 1, synced, at))).await;
            m.recover_pending_round().await.unwrap();
            let replacement = wal.load_pending_round().unwrap().unwrap();
            assert_eq!(replacement.block_number, 2);
            assert_eq!(replacement.prev_root, synced);
            assert_eq!(replacement.state_size, 2);
            let result = m.uc_rx.recv().await.unwrap();
            m.on_uc_result(result).await.unwrap();
            assert_eq!(wal.recover().unwrap().records.len(), 2);
            assert!(wal.load_pending_round().unwrap().is_none());
            drop((m, wal));
            close_db(db).await;
        })
        .await
        .unwrap();
    }

    async fn restart_after_failure(proof_read: bool) {
        use crate::storage::{InclusionProofLookup, Store, ViewSelector};
        use crate::storage_rocksdb::RocksDbStore;
        use smt_store::DiskSmt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_str().unwrap();
        let id = [0x11; 32];
        let bft = Arc::new(BftCommitterStub::new());
        let reference_time = bft.reference_time();
        let (store, db) = RocksDbStore::open(path, 0).unwrap();
        {
            let wal = Arc::new(store);
            let backend: Arc<dyn Store> = if proof_read {
                wal.clone()
            } else {
                Arc::new(FailFirstBlock(wal.clone()))
            };
            let (tx, rx) = mpsc::channel(4);
            let state = AggregatorState::new(tx, Some(backend));
            let mut manager = RoundManager::new_with_disk_smt(
                round_config(),
                rx,
                state.clone(),
                bft.clone(),
                DiskSmt::open(db.clone(), 0).unwrap(),
            )
            .with_wal(wal.clone());
            let first = request_with_deadline(u64::MAX);
            let mut second = request_with_deadline(u64::MAX);
            second.state_id = vec![0x12; 32];
            second.state_id_hex = hex::encode(&second.state_id);
            if proof_read {
                // A later round forces the uncached path to use a different root.
                for (request, fail) in [(first, true), (second, false)] {
                    manager.fail_proof_read = fail;
                    manager.pending.push(request);
                    manager.start_round().await;
                    let result = manager.uc_rx.recv().await.unwrap();
                    manager.on_uc_result(result).await.unwrap();
                }
                assert_eq!(state.current_block_number().await, 3);
            } else {
                // Even with a second request queued, the loop must stop at block 1.
                manager.config.batch_limit = 1;
                state.submit_request(first).await.unwrap();
                state.submit_request(second).await.unwrap();
                let shutdown = manager.shutdown_notify();
                manager.run().await;
                shutdown.notified().await;
                assert_eq!(state.current_block_number().await, 1);
                assert!(state.latest_finalized_block().await.is_none());
                assert_eq!(state.proof_status_hint(&id), "pending");
                assert_eq!(bft.reference_time(), reference_time + 1);
                assert_eq!(wal.load_pending_round().unwrap().unwrap().block_number, 1);
                assert!(wal.load_pending_certificate().unwrap().is_some());
            }
        }
        close_db(db).await;

        let (store, db) = RocksDbStore::open(path, 0).unwrap();
        let recovered = store.recover().unwrap();
        let disk = DiskSmt::open(db.clone(), 0).unwrap();
        assert!(disk.root_hash().is_some());
        assert_eq!(recovered.records.len(), if proof_read { 2 } else { 0 });
        if proof_read {
            assert!(recovered.records[0].1.merkle_path_cbor.is_none());
        }
        let store = Arc::new(store);
        let (tx, rx) = mpsc::channel(4);
        let state = AggregatorState::new(tx, Some(store.clone()));
        state.apply_recovered(recovered).await;
        let mut manager =
            RoundManager::new_with_disk_smt(round_config(), rx, state.clone(), bft, disk)
                .with_wal(store.clone());
        manager.recover_pending_round().await.unwrap();
        assert!(manager.inflight.is_none());
        assert!(store.load_pending_certificate().unwrap().is_none());
        let head = if proof_read { 2 } else { 1 };
        let persisted = store.recover().unwrap();
        assert_eq!(persisted.records.len(), head as usize);
        assert_eq!(state.proof_status_hint(&id), "included");
        assert_eq!(state.current_block_number().await, head + 1);
        assert!(store.load_pending_round().unwrap().is_none());
        assert!(manager.publish_current_certified_snapshot().await);
        let InclusionProofLookup::Proof(proof) = state.get_inclusion_proof(&id).await.unwrap()
        else {
            panic!("missing certified proof");
        };
        assert_eq!(proof.block_number, head);
        assert_eq!(proof.uc_cbor, persisted.blocks.last().unwrap().uc_cbor);
        assert_eq!(proof.reference_time, Some(reference_time));
        let path = rsmt::InclusionProof::from_bytes(&proof.merkle_path_cbor).unwrap();
        let value = rsmt::leaf_value(&[0x44; 32], reference_time);
        assert!(rsmt::verify_inclusion(
            &path,
            &manager.smt.root_hash().unwrap(),
            &id,
            &value
        ));
        state
            .get_inclusion_proofs_batch(&[id], ViewSelector::Latest)
            .await
            .unwrap();
        drop((manager, state, store));
        close_db(db).await;
    }

    #[tokio::test]
    async fn certified_record_survives_proof_read_failure() {
        time::timeout(Duration::from_secs(15), restart_after_failure(true))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn certified_record_survives_persist_round_failure() {
        time::timeout(Duration::from_secs(15), restart_after_failure(false))
            .await
            .unwrap();
    }

    /// A persisted block as recovery sees it: the stub UC of `new_root` for block 1.
    async fn recovered_state(
        uc_cbor: Vec<u8>,
    ) -> (Arc<AggregatorState>, RoundManager<smt_store::MemSmt>) {
        let (request_tx, request_rx) = mpsc::channel(1);
        let state = AggregatorState::new(request_tx, None);
        state
            .finalize_round(
                BlockInfo {
                    block_number: 1,
                    root_hash: None,
                    uc_cbor,
                },
                vec![],
            )
            .await
            .unwrap();
        let manager = RoundManager::new(
            round_config(),
            request_rx,
            Arc::clone(&state),
            Arc::new(BftCommitterStub::new()),
        );
        (state, manager)
    }

    fn empty_root_uc() -> Vec<u8> {
        stub_uc::generate(&StubUcParams {
            partition_id: stub_uc::DEFAULT_PARTITION_ID,
            block_number: 1,
            reference_time: 1_755_000_000,
            seal_timestamp: 1_755_000_001,
            prev_root: None,
            new_root: None,
            prev_seal_hash: None,
        })
        .cbor
    }

    #[tokio::test]
    async fn recovery_never_publishes_a_legacy_empty_byte_string_root_as_canonical_empty() {
        // the stub certifies an empty tree with `h''` (what the earlier forced-initial-block
        // revision persisted)
        let uc = empty_root_uc();
        assert!(crate::api::cbor::unicity_certificate_has_legacy_empty_root(
            &decode_cbor_value(&uc).unwrap()
        ));
        let (state, manager) = recovered_state(uc).await;
        manager.publish_current_certified_snapshot().await;
        assert!(
            state
                .get_non_inclusion_proof([7u8; 32])
                .await
                .is_ok_and(|r| matches!(
                    r,
                    crate::storage::NonInclusionProofLookup::CertifiedStateUnavailable
                )),
            "no certified-empty snapshot is served from legacy data"
        );
        // the block itself stays (v2 can still carry its unchanged UC)
        assert!(state.latest_finalized_block().await.is_some());
    }

    #[tokio::test]
    async fn recovery_keeps_a_canonical_null_root_snapshot_usable() {
        // the same block with the native null hash (canonical certified empty tree, round > 0)
        let mut value = decode_cbor_value(&empty_root_uc()).unwrap();
        {
            let ciborium::value::Value::Tag(_, inner) = &mut value else {
                panic!()
            };
            let ciborium::value::Value::Array(uc) = &mut **inner else {
                panic!()
            };
            let ciborium::value::Value::Tag(_, ir) = &mut uc[1] else {
                panic!()
            };
            let ciborium::value::Value::Array(f) = &mut **ir else {
                panic!()
            };
            f[4] = ciborium::value::Value::Null;
        }
        let uc = crate::api::cbor::encode_cbor_value(&value).unwrap();
        assert!(!crate::api::cbor::unicity_certificate_has_legacy_empty_root(&value));
        let (state, manager) = recovered_state(uc).await;
        manager.publish_current_certified_snapshot().await;
        assert!(
            state
                .get_non_inclusion_proof([7u8; 32])
                .await
                .is_ok_and(|r| matches!(r, crate::storage::NonInclusionProofLookup::Proof(_))),
            "a canonical null-root snapshot is published and serves the empty-tree proof"
        );
    }

    fn null_root_uc() -> Vec<u8> {
        let mut value = decode_cbor_value(&empty_root_uc()).unwrap();
        {
            let ciborium::value::Value::Tag(_, inner) = &mut value else {
                panic!()
            };
            let ciborium::value::Value::Array(uc) = &mut **inner else {
                panic!()
            };
            let ciborium::value::Value::Tag(_, ir) = &mut uc[1] else {
                panic!()
            };
            let ciborium::value::Value::Array(f) = &mut **ir else {
                panic!()
            };
            f[4] = ciborium::value::Value::Null;
        }
        crate::api::cbor::encode_cbor_value(&value).unwrap()
    }

    async fn serves_non_inclusion(state: &AggregatorState) -> bool {
        state
            .get_non_inclusion_proof([7u8; 32])
            .await
            .is_ok_and(|r| matches!(r, crate::storage::NonInclusionProofLookup::Proof(_)))
    }

    fn retry_pending(manager: &RoundManager<smt_store::MemSmt>) -> bool {
        manager
            .republish_pending
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[tokio::test]
    async fn a_transient_pin_failure_is_retried_between_rounds() {
        let (state, mut manager) = recovered_state(null_root_uc()).await;
        manager
            .fail_pins
            .store(2, std::sync::atomic::Ordering::Relaxed);
        assert!(!manager.publish_current_certified_snapshot().await);
        assert!(retry_pending(&manager));
        assert!(!serves_non_inclusion(&state).await);
        let woken = state.longpoll().notify_count();
        manager.on_timer_tick().await; // second injected failure
        assert!(retry_pending(&manager));
        assert!(!serves_non_inclusion(&state).await);
        assert_eq!(
            state.longpoll().notify_count(),
            woken,
            "a failed retry wakes nobody"
        );
        manager.on_timer_tick().await; // pins now
        assert!(
            serves_non_inclusion(&state).await,
            "the timer republished the head"
        );
        assert_eq!(
            state.longpoll().notify_count(),
            woken + 1,
            "the successful retry wakes the waiters, with no further block"
        );
        assert!(!retry_pending(&manager));
        // a settled head has a fresh failure history
        assert!(manager.note_pin_failure());
        assert!(
            !manager.note_pin_failure(),
            "only the first failure is loud"
        );
    }

    #[tokio::test]
    async fn the_retry_waits_for_the_round_in_flight() {
        let (state, mut manager) = recovered_state(null_root_uc()).await;
        manager
            .fail_pins
            .store(1, std::sync::atomic::Ordering::Relaxed);
        assert!(!manager.publish_current_certified_snapshot().await);
        manager.inflight = Some(InFlightRound {
            block_number: 2,
            reference_time: 0,
            new_root: None,
            proposed_snap: manager.smt.create_snapshot(),
            spec: SpecState::Collecting {
                snap: manager.smt.create_snapshot(),
                buffer: vec![],
            },
            submitted_batch: vec![],
            inserted: vec![],
            dropped: 0,
        });
        manager.on_timer_tick().await;
        assert!(
            retry_pending(&manager),
            "not retried while a round is in flight"
        );
        assert!(!serves_non_inclusion(&state).await);
        let inf = manager.inflight.take().unwrap();
        inf.proposed_snap.discard();
        if let SpecState::Collecting { snap, .. } = inf.spec {
            snap.discard();
        }
        manager.on_timer_tick().await;
        assert!(serves_non_inclusion(&state).await);
    }

    #[tokio::test]
    async fn a_publication_refusal_is_deterministic_and_never_retried() {
        let (state, mut manager) = recovered_state(empty_root_uc()).await; // legacy h'' root
        assert!(!manager.publish_current_certified_snapshot().await);
        assert!(!retry_pending(&manager));
        manager.on_timer_tick().await;
        assert!(!serves_non_inclusion(&state).await);
    }
}
