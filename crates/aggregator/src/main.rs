//! Aggregator entry point.

use clap::Parser;
#[cfg(unix)]
use libc;
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{info, warn};

use smt_store::SmtStore as _;
use uni_aggregator::{
    config::{Config, ConsistencyProofMode, RoundConfig},
    round::{BftCommitter, BftCommitterStub, LiveBftCommitter, LiveBftConfig, RoundManager},
    storage::{AggregatorState, WalStore},
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    raise_fd_limit();
    let cfg = Config::parse();

    tracing_subscriber::fmt()
        .with_env_filter(&cfg.log_level)
        .init();

    // Resolve effective SMT backend early so we can log it.
    let smt_backend = if cfg.smt_backend.is_empty() {
        if cfg.db_path.is_empty() {
            "mem"
        } else {
            "disk"
        }
    } else {
        cfg.smt_backend.as_str()
    };
    let db_display = if cfg.db_path.is_empty() {
        "none"
    } else {
        &cfg.db_path
    };

    info!("Unicity Aggregator starting (Rust)");
    info!(listen = %cfg.listen, round_ms = cfg.round_duration_ms, batch = cfg.batch_limit,
          mode = %cfg.bft_mode, smt = %smt_backend, db = %db_display);

    let (req_tx, req_rx) = mpsc::channel(10_000);

    let bft: Arc<dyn BftCommitter> = match cfg.bft_mode.as_str() {
        "stub" | "test" => {
            anyhow::ensure!(
                cfg.partition_id != 0,
                "stub BFT mode needs a positive --partition-id"
            );
            anyhow::ensure!(
                cfg.shard_id.as_bytes() == [0x80],
                "stub BFT mode certifies an unsharded partition; --shard-id must be the empty shard (0x80)"
            );
            info!(partition = cfg.partition_id, "BFT mode: stub (native-valid test certificates; test-only trust anchor, see `stub-anchor trust-base`)");
            Arc::new(BftCommitterStub::with_partition(cfg.partition_id))
        }
        "live" => {
            info!("BFT mode: live — connecting to BFT Core");
            if cfg.fake_state_transitions {
                warn!("fake-state-transitions enabled — PreviousHash from UC, not SMT root");
            }
            let peer_id: libp2p::PeerId = cfg
                .bft_peer_id
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid bft_peer_id '{}': {e}", cfg.bft_peer_id))?;
            let bft_addr: libp2p::Multiaddr = cfg
                .bft_addr
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid bft_addr '{}': {e}", cfg.bft_addr))?;
            let p2p_addr: libp2p::Multiaddr = cfg
                .p2p_addr
                .parse()
                .map_err(|e| anyhow::anyhow!("invalid p2p_addr '{}': {e}", cfg.p2p_addr))?;
            let auth_key = hex::decode(&cfg.auth_key_hex)
                .map_err(|e| anyhow::anyhow!("invalid auth_key_hex: {e}"))?;
            let sig_key = hex::decode(&cfg.sig_key_hex)
                .map_err(|e| anyhow::anyhow!("invalid sig_key_hex: {e}"))?;

            // The wire is chosen explicitly: proof generation does not select the root's
            // protocol (l1 with proofs off still wants 8 elements with a null proof).
            let request_wire = cfg
                .bft_wire
                .request_wire(cfg.consistency_proof_mode)
                .map_err(|e| anyhow::anyhow!(e))?;
            let live_cfg = LiveBftConfig {
                partition_id: cfg.partition_id,
                shard_id: cfg.shard_id.as_bytes().to_vec(),
                bft_peer_id: peer_id,
                bft_addr,
                listen_addr: p2p_addr,
                auth_key_bytes: auth_key,
                sig_key_bytes: sig_key,
                fake_state_transitions: cfg.fake_state_transitions,
                uc_timeout_ms: cfg.uc_timeout_ms,
                request_wire,
            };
            Arc::new(LiveBftCommitter::start(live_cfg)?)
        }
        other => anyhow::bail!("unknown bft_mode: {other} (supported: stub, live)"),
    };

    let round_cfg = RoundConfig::from(&cfg);

    // Fail fast if ZK mode is requested but the binary wasn't compiled with it.
    if matches!(round_cfg.proof_mode, ConsistencyProofMode::Zk) && !cfg!(feature = "zk") {
        anyhow::bail!(
            "consistency-proof-mode=zk requires the binary to be compiled with \
             `--features aggregator/zk` (SP1 prover not available in this build)"
        );
    }

    // Initialize the ZK prover if needed (setup can take seconds).
    let zk_prover: Option<std::sync::Arc<zk_host::Prover>> =
        if matches!(round_cfg.proof_mode, ConsistencyProofMode::Zk) {
            info!("initializing SP1 prover (this may take a moment)…");
            let prover = tokio::task::spawn_blocking(|| zk_host::Prover::new())
                .await
                .map_err(|e| anyhow::anyhow!("prover init thread panicked: {e}"))??;
            info!("SP1 prover ready");
            Some(std::sync::Arc::new(prover))
        } else {
            None
        };

    // Backends that require a DB path.
    if matches!(
        smt_backend,
        "disk" | "mem-leaves" | "mem-leaves-x" | "mem-full"
    ) && cfg.db_path.is_empty()
    {
        anyhow::bail!("smt-backend '{}' requires --db-path to be set", smt_backend);
    }

    // Helper: attach optional ZK prover and spawn a RoundManager.
    macro_rules! spawn_rm {
        ($rm:expr, $state:expr) => {{
            let rm = if let Some(ref p) = zk_prover {
                $rm.with_prover(std::sync::Arc::clone(p))
            } else {
                $rm
            };
            let notify = rm.shutdown_notify();
            let handle = tokio::spawn(async move {
                rm.run().await;
            });
            ($state, notify, handle)
        }};
    }

    let (state, shutdown_notify, rm_handle) = if cfg.db_path.is_empty() {
        // Pure in-memory, no DB.
        let state = AggregatorState::new(req_tx, None);
        state.set_default_request_ttl(cfg.default_request_ttl_secs);
        state.set_shard_id(cfg.shard_id.as_bytes().to_vec());
        state.set_retention_limits(cfg.retention_limits());
        let rm = RoundManager::new(round_cfg, req_rx, Arc::clone(&state), bft);
        spawn_rm!(rm, state)
    } else {
        use smt_store::mem::PersistMode;
        use smt_store::{DiskSmt, MemSmt};
        use uni_aggregator::storage_rocksdb::RocksDbStore;

        let recover_t0 = std::time::Instant::now();
        info!(path = %cfg.db_path, "opening RocksDB");
        let (store, arc_db) = RocksDbStore::open(&cfg.db_path, cfg.cache_mb * 1024 * 1024)?;
        let store = Arc::new(store);

        // Retain a WAL handle before converting the store to a trait object.
        let wal: Arc<dyn WalStore> = Arc::clone(&store) as Arc<dyn WalStore>;

        let recovered = store.recover()?;
        info!(
            records = recovered.records.len(),
            blocks = recovered.blocks.len(),
            block_number = recovered.block_number,
            "recovered from RocksDB"
        );

        let state = AggregatorState::new(
            req_tx,
            Some(store as Arc<dyn uni_aggregator::storage::Store>),
        );
        state.set_default_request_ttl(cfg.default_request_ttl_secs);
        state.set_shard_id(cfg.shard_id.as_bytes().to_vec());
        state.set_retention_limits(cfg.retention_limits());
        state.apply_recovered(recovered).await;

        match smt_backend {
            "disk" => {
                let disk_smt = DiskSmt::open(arc_db, cfg.cache_mb * 1024 * 1024)?;
                info!(root = %disk_smt.root_hash().map(|r| hex::encode(r)).unwrap_or_else(|| "empty".into()),
                      recovered_ms = recover_t0.elapsed().as_millis() as u64, "disk-backed SMT ready");
                let rm = RoundManager::new_with_disk_smt(round_cfg, req_rx, Arc::clone(&state), bft, disk_smt)
                    .with_wal(wal);
                spawn_rm!(rm, state)
            }
            "mem-leaves" => {
                let mem_smt = MemSmt::open(arc_db, PersistMode::LeavesOnly)?;
                info!(root = %mem_smt.root_hash().map(|r| hex::encode(r)).unwrap_or_else(|| "empty".into()),
                      recovered_ms = recover_t0.elapsed().as_millis() as u64, "in-memory SMT (leaves-only) ready");
                let rm = RoundManager::with_smt(round_cfg, req_rx, Arc::clone(&state), bft, mem_smt)
                    .with_wal(wal);
                spawn_rm!(rm, state)
            }
            "mem-leaves-x" => {
                let mem_smt = MemSmt::open(arc_db, PersistMode::LeavesWithShutdownSnapshot)?;
                info!(root = %mem_smt.root_hash().map(|r| hex::encode(r)).unwrap_or_else(|| "empty".into()),
                      recovered_ms = recover_t0.elapsed().as_millis() as u64, "in-memory SMT (leaves + shutdown snapshot) ready");
                let rm = RoundManager::with_smt(round_cfg, req_rx, Arc::clone(&state), bft, mem_smt)
                    .with_wal(wal);
                spawn_rm!(rm, state)
            }
            "mem-full" => {
                let mem_smt = MemSmt::open(arc_db, PersistMode::Full)?;
                info!(root = %mem_smt.root_hash().map(|r| hex::encode(r)).unwrap_or_else(|| "empty".into()),
                      recovered_ms = recover_t0.elapsed().as_millis() as u64, "in-memory SMT (full-nodes) ready");
                let rm = RoundManager::with_smt(round_cfg, req_rx, Arc::clone(&state), bft, mem_smt)
                    .with_wal(wal);
                spawn_rm!(rm, state)
            }
            "mem" => {
                let mem_smt = MemSmt::open(arc_db, PersistMode::None)?;
                info!(recovered_ms = recover_t0.elapsed().as_millis() as u64,
                      "in-memory SMT (no persistence) with DB ready");
                let rm = RoundManager::with_smt(round_cfg, req_rx, Arc::clone(&state), bft, mem_smt)
                    .with_wal(wal);
                spawn_rm!(rm, state)
            }
            other => anyhow::bail!("unknown smt-backend: '{other}' (supported: disk, mem, mem-leaves, mem-leaves-x, mem-full)"),
        }
    };

    // Long-poll limits and the global active-work budget.
    uni_aggregator::longpoll::validate_limits(
        cfg.long_poll_max_wait_ms,
        cfg.long_poll_max_waiters,
        cfg.retention_limits().batch_timeout,
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    anyhow::ensure!(
        cfg.concurrency_limit >= 1,
        "--concurrency-limit must be positive"
    );
    state.longpoll().configure(
        cfg.long_poll_max_wait_ms,
        cfg.long_poll_max_waiters,
        cfg.retention_limits().batch_timeout,
    );
    state.longpoll().set_concurrency(cfg.concurrency_limit);

    // let listener = tokio::net::TcpListener::bind(&cfg.listen).await?;
    let listener = bind_listener(&cfg.listen, 4096)?;
    info!(listen = %cfg.listen, "HTTP server ready");

    // Run the HTTP server until SIGINT or a fatal certification shutdown, then drain in order,
    // while storage is still open: refuse new waits and wake the parked ones to a final read,
    // let in-flight requests finish for the grace period, then really cancel and join the
    // remaining connections, wait for the proof workers (which own their accounting) to stop,
    // and only then stop and join the round manager.
    let mut server = uni_aggregator::api::transport::spawn_with(
        listener,
        Arc::clone(&state),
        uni_aggregator::api::transport::TransportConfig {
            max_connections: cfg.max_connections.max(1),
            ..Default::default()
        },
    );
    let mut shutdown_failed = false;
    tokio::select! {
        _ = server.wait() => {
            warn!("HTTP accept loop ended");
        }
        _ = tokio::signal::ctrl_c() => {
            info!("received SIGINT, initiating graceful shutdown");
        }
        _ = shutdown_notify.notified() => {
            shutdown_failed = true;
            warn!("round manager requested shutdown, draining");
        }
    }
    let mut rm_handle = rm_handle;
    match uni_aggregator::lifecycle::shutdown(
        server,
        &state,
        &shutdown_notify,
        &mut rm_handle,
        uni_aggregator::lifecycle::ShutdownLimits::default(),
    )
    .await
    {
        Ok(()) => info!("shutdown complete"),
        Err(e) => {
            // Not a clean shutdown: storage is left as it is (the WAL recovers it on the next
            // start) and the process exits with an error instead of claiming success.
            tracing::error!(err = %e, "shutdown did not complete");
            shutdown_failed = true;
        }
    }
    if shutdown_failed {
        std::process::exit(1);
    }

    Ok(())
}

/// Bind a TCP listener with an explicit backlog (default tokio bind uses ~128).
fn bind_listener(addr: &str, backlog: i32) -> anyhow::Result<tokio::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let addr: std::net::SocketAddr = addr.parse()?;
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.bind(&addr.into())?;
    socket.listen(backlog)?;
    socket.set_nonblocking(true)?;
    Ok(tokio::net::TcpListener::from_std(socket.into())?)
}

/// Raise the process's soft file-descriptor limit to the hard limit so that
/// high-concurrency (or badly written) perf tests don't hit
/// EMFILE (os error 24).
fn raise_fd_limit() {
    #[cfg(unix)]
    unsafe {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) == 0 && rlim.rlim_cur < rlim.rlim_max {
            rlim.rlim_cur = rlim.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &rlim);
        }
    }
}
