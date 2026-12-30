use std::net::{SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zenon_core::{
    BootstrapHardwareProfile, KernelCapabilities, Lsn, NamespaceId, Result, ShardLaneLut, TabletId,
    ZenonError,
};
use zenon_engine::{EngineStats, NamespaceSnapshotEntry};
use zenon_observability::ObservabilityRuntime;
use zenon_pool::PoolStats;
use zenon_raft::{CompletedLiveSync, NodeId, TopologySnapshot, TopologyWatch};
use zenon_storage::{CowSnapshotManifest, LocalSnapshotInfo, NamespaceQuota};
use zenon_tls::TlsEngine;
use zenon_wal::WalRingBroker;

use crate::config::ServerConfig;
use crate::runtime::bootstrap::start_server;
use crate::runtime::writer::lanes::IntraLaneMesh;
use crate::runtime::writer::{EngineCmd, WriterWake};

pub(crate) const POLL_TIMEOUT_MS: i32 = 20;
pub(crate) const CLUSTER_POLL_TIMEOUT_MS: i32 = 1;
pub(crate) const MAX_GROUP_COMMIT_BATCH: usize = 128;
pub(crate) const WORKER_PLAN_CACHE_CAP: usize = 512;
pub(crate) const DEFAULT_TENANT_ID: u32 = 1;
pub(crate) const MAX_UDS_CTL_CONNS: usize = 16;
pub(crate) const MAX_LOGISTICS_POLLFDS: usize = 2 + MAX_UDS_CTL_CONNS;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolStatsSnapshot {
    pub hits: u64,
    pub misses: u64,
    pub releases: u64,
    pub evictions: u64,
    pub poisoned_drops: u64,
    pub idle_conns: usize,
    pub mux_conns: usize,
    pub mux_active_streams: u32,
}

impl From<PoolStats> for PoolStatsSnapshot {
    #[inline]
    fn from(s: PoolStats) -> Self {
        Self {
            hits: s.hits,
            misses: s.misses,
            releases: s.releases,
            evictions: s.evictions,
            poisoned_drops: s.poisoned_drops,
            idle_conns: s.idle_conns,
            mux_conns: s.mux_conns,
            mux_active_streams: s.mux_active_streams,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct AdminStats {
    pub active_connections: usize,
    pub engine: EngineStats,
    pub repacked_tablets: u64,
    pub coalesced_pairs: u64,
    pub wal_reclaimed_segments: u64,
    pub undo_gc_records: u64,
    pub sealed_tablets: u64,
    pub pool_stats: PoolStatsSnapshot,
    pub worker_guard_pages: bool,
    pub pax_manifest_gen: u64,
    pub pax_checkpoint_lsn: u64,
    pub boot_recovery_ms: u64,
    pub wal_preconverted_slots: u64,
    pub pitr_archived_segments: u64,
    pub pitr_archive_gaps: u64,
    pub rdma_enabled: bool,
    pub rdma_active_peers: usize,
    pub rdma_tx_frames: u64,
    pub rdma_rx_frames: u64,
    pub rdma_tx_bytes: u64,
    pub rdma_rx_bytes: u64,
    pub auto_heal_migrations: u64,
    pub live_voters: usize,
}

pub(crate) struct EventFd {
    fd: OwnedFd,
}

impl EventFd {
    pub(crate) fn new() -> Result<Self> {
        // SAFETY: eventfd with EFD_NONBLOCK | EFD_CLOEXEC returns a valid owned fd or -1.
        let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw < 0 {
            return Err(ZenonError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: raw is a freshly created valid eventfd file descriptor.
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(raw) },
        })
    }

    #[inline(always)]
    pub(crate) fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    #[inline]
    pub(crate) fn signal(&self) {
        let val = 1u64.to_ne_bytes();
        // SAFETY: self.fd is a valid eventfd and val is an 8-byte buffer.
        let _ = unsafe {
            libc::write(
                self.fd.as_raw_fd(),
                val.as_ptr().cast::<libc::c_void>(),
                val.len(),
            )
        };
    }

    #[inline]
    pub(crate) fn drain(&self) {
        let mut buf = [0u8; 8];
        // SAFETY: self.fd is a valid non-blocking eventfd and buf is an 8-byte buffer.
        let _ = unsafe {
            libc::read(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
            )
        };
    }
}

pub(crate) struct RuntimeHandles {
    pub(crate) admin_addr: Option<SocketAddr>,
    pub(crate) metrics_addr: Option<SocketAddr>,
    pub(crate) wal_broker: Arc<WalRingBroker>,
    pub(crate) shutdown_flag: Arc<AtomicBool>,
    pub(crate) cmd_tx: mpsc::Sender<EngineCmd>,
    pub(crate) writer_wake: Arc<WriterWake>,
    pub(crate) intra_lane_mesh: Arc<IntraLaneMesh>,
    pub(crate) worker_reply_efds: Vec<Arc<EventFd>>,
    pub(crate) logistics_wakes: Vec<Arc<EventFd>>,
    pub(crate) worker_handles: Vec<JoinHandle<()>>,
    pub(crate) logistics_handles: Vec<JoinHandle<()>>,
    pub(crate) writer_handle: Option<JoinHandle<()>>,
    pub(crate) secondary_writer_handles: Vec<JoinHandle<()>>,
    pub(crate) forwarder_handle: Option<JoinHandle<()>>,
    pub(crate) cdc_egress_handle: Option<JoinHandle<()>>,
    pub(crate) admin_handle: Option<JoinHandle<()>>,
    pub(crate) metrics_handle: Option<JoinHandle<()>>,
}

impl RuntimeHandles {
    pub(crate) fn shutdown_all(&mut self) {
        self.shutdown_flag.store(true, Ordering::Release);
        self.wal_broker.wake_all();
        for efd in &self.worker_reply_efds {
            efd.signal();
        }
        for efd in &self.logistics_wakes {
            efd.signal();
        }
        if let Some(a) = self.admin_addr {
            let _ = TcpStream::connect_timeout(&a, Duration::from_millis(50));
        }
        if let Some(h) = self.admin_handle.take() {
            let _ = h.join();
        }
        if let Some(a) = self.metrics_addr {
            let _ = TcpStream::connect_timeout(&a, Duration::from_millis(50));
        }
        if let Some(h) = self.metrics_handle.take() {
            let _ = h.join();
        }
        for h in self.worker_handles.drain(..) {
            let _ = h.join();
        }
        for h in self.logistics_handles.drain(..) {
            let _ = h.join();
        }
        let _ = self.cmd_tx.send(EngineCmd::Shutdown);
        self.writer_wake.notify_always();
        self.intra_lane_mesh.shutdown_secondary_lanes();
        if let Some(h) = self.writer_handle.take() {
            let _ = h.join();
        }
        for h in self.secondary_writer_handles.drain(..) {
            let _ = h.join();
        }
        if let Some(h) = self.cdc_egress_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.forwarder_handle.take() {
            let _ = h.join();
        }
    }
}

pub struct ZenonServer {
    pub(crate) listen_addr: SocketAddr,
    pub(crate) peer_listen_addr: Option<SocketAddr>,
    pub(crate) uds_socket_path: Option<PathBuf>,
    pub(crate) observability: Arc<ObservabilityRuntime>,
    pub(crate) client_tls: Option<Arc<TlsEngine>>,
    pub(crate) peer_tls: Option<Arc<TlsEngine>>,
    pub(crate) hardware: &'static BootstrapHardwareProfile,
    pub(crate) topology_watch: TopologyWatch,
    pub(crate) handles: RuntimeHandles,
    pub(crate) joined: bool,
}

impl ZenonServer {
    pub fn start(cfg: ServerConfig) -> Result<Self> {
        start_server(cfg)
    }

    #[inline(always)]
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    #[inline(always)]
    pub fn peer_listen_addr(&self) -> Option<SocketAddr> {
        self.peer_listen_addr
    }

    #[inline(always)]
    pub fn uds_socket_path(&self) -> Option<&Path> {
        self.uds_socket_path.as_deref()
    }

    #[inline(always)]
    pub fn admin_addr(&self) -> Option<SocketAddr> {
        self.handles.admin_addr
    }

    #[inline(always)]
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.handles.metrics_addr
    }

    #[inline]
    pub fn observability(&self) -> &Arc<ObservabilityRuntime> {
        &self.observability
    }

    #[inline(always)]
    pub fn is_shutdown(&self) -> bool {
        self.handles.shutdown_flag.load(Ordering::Acquire)
    }

    #[inline]
    pub fn client_tls(&self) -> Option<&Arc<TlsEngine>> {
        self.client_tls.as_ref()
    }

    #[inline]
    pub fn peer_tls(&self) -> Option<&Arc<TlsEngine>> {
        self.peer_tls.as_ref()
    }

    #[inline(always)]
    pub fn hardware(&self) -> &'static BootstrapHardwareProfile {
        self.hardware
    }

    #[inline(always)]
    pub fn kernel_caps(&self) -> KernelCapabilities {
        self.hardware.kernel
    }

    #[inline]
    pub fn topology_snapshot(&self) -> Arc<TopologySnapshot> {
        self.topology_watch.current()
    }

    #[inline(always)]
    pub fn writer_core_count(&self) -> usize {
        self.handles.intra_lane_mesh.lane_count()
    }

    #[inline(always)]
    pub fn shard_lane_lut(&self) -> ShardLaneLut {
        self.handles.intra_lane_mesh.lut()
    }

    pub fn coordinate_intra_node_2pc(
        &self,
        tx_id: u64,
        ns_id: NamespaceId,
        table_id: zenon_core::TableId,
        participants: &[zenon_core::TabletId],
    ) -> bool {
        self.handles
            .intra_lane_mesh
            .run_local_2pc(tx_id, ns_id, table_id, participants)
    }

    #[inline]
    pub fn wal_broker(&self) -> &Arc<WalRingBroker> {
        &self.handles.wal_broker
    }

    fn call_writer_raw<T>(
        &self,
        build: impl FnOnce(mpsc::SyncSender<T>) -> EngineCmd,
    ) -> Result<T> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.handles
            .cmd_tx
            .send(build(tx))
            .map_err(|_| ZenonError::Io(std::io::Error::other("server stopped")))?;
        self.handles.writer_wake.notify_always();
        rx.recv()
            .map_err(|_| ZenonError::Io(std::io::Error::other("writer reply channel closed")))
    }

    fn call_writer<T>(
        &self,
        build: impl FnOnce(mpsc::SyncSender<Result<T>>) -> EngineCmd,
    ) -> Result<T> {
        self.call_writer_raw(build)?
    }

    pub fn transfer_leader(&self, target: Option<NodeId>) -> Result<NodeId> {
        self.call_writer(|reply| EngineCmd::TransferLeader { target, reply })
    }

    pub fn stats(&self) -> Result<AdminStats> {
        self.call_writer_raw(EngineCmd::GetStats)
    }

    pub fn seal_all(&self) -> Result<usize> {
        self.call_writer(EngineCmd::SealAll)
    }

    pub fn capture_snapshot(&self, name: impl Into<String>) -> Result<CowSnapshotManifest> {
        self.call_writer(|reply| EngineCmd::CaptureSnapshot {
            name: name.into(),
            reply,
        })
    }

    pub fn list_namespaces(&self) -> Result<Vec<NamespaceSnapshotEntry>> {
        self.call_writer_raw(EngineCmd::ListNamespaces)
    }

    pub fn set_namespace_quota(&self, ns_id: NamespaceId, quota: NamespaceQuota) -> Result<()> {
        self.call_writer(|reply| EngineCmd::SetNamespaceQuota {
            ns_id,
            quota,
            reply,
        })
    }

    pub fn hibernate_namespace(&self, ns_id: NamespaceId) -> Result<u64> {
        self.call_writer(|reply| EngineCmd::HibernateNamespace {
            ns_id,
            reply: Some(reply),
        })
    }

    pub fn snapshot_namespace_hardlink(
        &self,
        ns_id: NamespaceId,
        name: impl Into<String>,
    ) -> Result<PathBuf> {
        self.call_writer(|reply| EngineCmd::SnapshotNamespaceHardlink {
            ns_id,
            name: name.into(),
            reply,
        })
    }

    pub fn list_namespace_snapshots(&self, ns_id: NamespaceId) -> Result<Vec<LocalSnapshotInfo>> {
        self.call_writer(|reply| EngineCmd::ListNamespaceSnapshots { ns_id, reply })
    }

    pub fn rollback_namespace_snapshot(
        &self,
        ns_id: NamespaceId,
        name: impl Into<String>,
    ) -> Result<u64> {
        self.call_writer(|reply| EngineCmd::RollbackNamespaceSnapshot {
            ns_id,
            name: name.into(),
            reply,
        })
    }

    pub fn clone_namespace_snapshot(
        &self,
        src_ns_id: NamespaceId,
        snap_name: impl Into<String>,
        dst_ns_name: impl Into<String>,
    ) -> Result<NamespaceId> {
        self.call_writer(|reply| EngineCmd::CloneNamespaceSnapshot {
            src_ns_id,
            snap_name: snap_name.into(),
            dst_ns_name: dst_ns_name.into(),
            reply,
        })
    }

    pub fn drop_namespace_snapshot(
        &self,
        ns_id: NamespaceId,
        name: impl Into<String>,
    ) -> Result<()> {
        self.call_writer(|reply| EngineCmd::DropNamespaceSnapshot {
            ns_id,
            name: name.into(),
            reply,
        })
    }

    pub fn start_live_sync(
        &self,
        ns_id: NamespaceId,
        tablet_id: TabletId,
        target: NodeId,
        base_lsn: Lsn,
        pax_bytes: Vec<u8>,
        hot_bytes: Vec<u8>,
    ) -> Result<u64> {
        self.call_writer(|reply| EngineCmd::StartLiveSync {
            ns_id,
            tablet_id,
            target,
            base_lsn,
            pax_bytes,
            hot_bytes,
            reply,
        })
    }

    pub fn drain_completed_live_syncs(&self) -> Result<Vec<CompletedLiveSync>> {
        self.call_writer_raw(EngineCmd::DrainLiveSyncs)
    }

    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if self.joined {
            return;
        }
        self.joined = true;
        self.handles.shutdown_all();
    }
}

impl Drop for ZenonServer {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}
