mod apply;
mod boxes;
mod cluster;
pub(crate) mod lanes;
mod locks;
mod loop_core;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

use arc_swap::ArcSwap;
use zenon_backup::{BackupProfileRegistry, RedactedBackupProfile};
use zenon_core::{Lsn, NamespaceId, RaftTerm, Result, SpscRing, TableId, TabletId, TxId, Value};
use crate::runtime::lanes::FrontlineLaneHandle;
use zenon_identity::{ActorContext, IdentityEngine};
use zenon_lock::WaiterId;
use zenon_planner::Statement;
use zenon_pool::ZenonPoolManager;
use zenon_storage::{CowSnapshotManifest, LocalSnapshotInfo, NamespaceQuota};
use zenon_stream::ProducerId;
use zenon_topology::{CompletedLiveSync, NodeId};
use zenon_transport::{
    BoxAckReq, BoxPushReq, BoxWatchCloseReq, BoxWatchOpenReq, LockAcquireReq, LockReleaseReq,
};
use zenon_wal::TxDurabilityBits;
use zenon_worker::ExecResult;

use crate::config::ServerConfig;
use crate::ingress::ConnHandle;
use crate::runtime::server::{AdminStats, EventFd};
use crate::runtime::snapshot_bus::SnapshotPublisher;
use crate::topology_runtime::NativeForwardConn;
use zenon_engine::{NamespaceSnapshotEntry, PreparedBackupView, ReadSnapshot, WorkerReadMetrics};

pub(crate) use loop_core::{WriterCoreArgs, run_writer_core};

#[repr(align(64))]
struct AlignedWakeFlag(AtomicBool);

#[repr(align(64))]
pub(crate) struct WriterWake {
    sleeping: AlignedWakeFlag,
    efd: EventFd,
}

impl WriterWake {
    pub(crate) fn new() -> Result<Self> {
        Ok(Self {
            sleeping: AlignedWakeFlag(AtomicBool::new(false)),
            efd: EventFd::new()?,
        })
    }

    #[inline]
    pub(crate) fn notify(&self) {
        fence(Ordering::SeqCst);
        if self.sleeping.0.load(Ordering::Relaxed) {
            self.efd.signal();
        }
    }

    #[inline]
    pub(crate) fn notify_always(&self) {
        self.efd.signal();
    }

    pub(crate) fn sleep_poll(&self, timeout_ms: i32) {
        self.sleeping.0.store(true, Ordering::SeqCst);
        let mut pfd = libc::pollfd {
            fd: self.efd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: pfd points to a single valid pollfd struct for self.efd.
        let _ = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        self.efd.drain();
        self.sleeping.0.store(false, Ordering::Release);
    }
}

pub(crate) enum EngineCmd {
    GetStats(mpsc::SyncSender<AdminStats>),
    SealAll(mpsc::SyncSender<Result<usize>>),
    CaptureSnapshot {
        name: String,
        reply: mpsc::SyncSender<Result<CowSnapshotManifest>>,
    },
    TransferLeader {
        target: Option<NodeId>,
        reply: mpsc::SyncSender<Result<NodeId>>,
    },
    ShadowTick {
        seal_threshold: usize,
    },
    SealTabletToColdPax {
        table_id: TableId,
        tablet_id: TabletId,
    },
    RepackColdPax {
        table_id: TableId,
        tablet_id: TabletId,
    },
    ReclaimWalSlots {
        checkpoint_lsn: Lsn,
    },
    HibernateNamespace {
        ns_id: NamespaceId,
        reply: Option<mpsc::SyncSender<Result<u64>>>,
    },
    ListNamespaces(mpsc::SyncSender<Vec<NamespaceSnapshotEntry>>),
    SetNamespaceQuota {
        ns_id: NamespaceId,
        quota: NamespaceQuota,
        reply: mpsc::SyncSender<Result<()>>,
    },
    SnapshotNamespaceHardlink {
        ns_id: NamespaceId,
        name: String,
        reply: mpsc::SyncSender<Result<PathBuf>>,
    },
    ListNamespaceSnapshots {
        ns_id: NamespaceId,
        reply: mpsc::SyncSender<Result<Vec<LocalSnapshotInfo>>>,
    },
    RollbackNamespaceSnapshot {
        ns_id: NamespaceId,
        name: String,
        reply: mpsc::SyncSender<Result<u64>>,
    },
    CloneNamespaceSnapshot {
        src_ns_id: NamespaceId,
        snap_name: String,
        dst_ns_name: String,
        reply: mpsc::SyncSender<Result<NamespaceId>>,
    },
    DropNamespaceSnapshot {
        ns_id: NamespaceId,
        name: String,
        reply: mpsc::SyncSender<Result<()>>,
    },
    PrepareBackupSnapshot {
        backup_id: u64,
        namespace_filter: Option<NamespaceId>,
        reply: mpsc::SyncSender<Result<PreparedBackupView>>,
    },
    CleanupBackupSnapshots {
        snap_name: String,
        ns_ids: Vec<u32>,
    },
    MountRestoredNamespace {
        ns_name: String,
        archived_ns_id: u32,
        quota: NamespaceQuota,
        staged_ns_dir: PathBuf,
        reply: mpsc::SyncSender<Result<NamespaceId>>,
    },
    StartLiveSync {
        ns_id: NamespaceId,
        tablet_id: TabletId,
        target: NodeId,
        base_lsn: Lsn,
        pax_bytes: Vec<u8>,
        hot_bytes: Vec<u8>,
        reply: mpsc::SyncSender<Result<u64>>,
    },
    DrainLiveSyncs(mpsc::SyncSender<Vec<CompletedLiveSync>>),
    Shutdown,
}

pub(crate) struct ReplyMeta {
    pub(crate) stream_id: u32,
    pub(crate) ns_id: u32,
    pub(crate) req_tx_id: u64,
    pub(crate) op: u8,
    pub(crate) req_flags: u8,
    pub(crate) use_crc: bool,
}

pub(crate) enum WriteReq {
    Exec {
        worker_id: usize,
        handle: ConnHandle,
        ns_id: NamespaceId,
        conn_tx: Option<TxId>,
        producer: ProducerId,
        sql: Arc<str>,
        params: Vec<Value>,
        meta: ReplyMeta,
    },
    RbacDdl {
        worker_id: usize,
        handle: ConnHandle,
        actor: ActorContext,
        stmt: Box<Statement>,
        meta: ReplyMeta,
    },
    NamespaceDdl {
        worker_id: usize,
        handle: ConnHandle,
        ns_id: NamespaceId,
        actor: ActorContext,
        stmt: Box<Statement>,
        meta: ReplyMeta,
    },
    AbortTx {
        tx_id: TxId,
    },
    ProducerConnect {
        ns_id: NamespaceId,
        producer: ProducerId,
    },
    ConnClosed {
        worker_id: usize,
        handle: ConnHandle,
        ns_id: NamespaceId,
        producer: ProducerId,
        now_ns: u64,
    },
    LockAcquire {
        worker_id: usize,
        handle: ConnHandle,
        ns_id: NamespaceId,
        producer: ProducerId,
        stream_id: u32,
        req: LockAcquireReq,
    },
    LockRelease {
        worker_id: usize,
        handle: ConnHandle,
        ns_id: NamespaceId,
        producer: ProducerId,
        stream_id: u32,
        req: LockReleaseReq,
    },
    LockCancel {
        worker_id: usize,
        handle: ConnHandle,
        ns_id: NamespaceId,
        producer: ProducerId,
        stream_id: u32,
        waiter_id: WaiterId,
    },
    BoxPush {
        worker_id: usize,
        handle: ConnHandle,
        ns_id: NamespaceId,
        producer: ProducerId,
        stream_id: u32,
        req: BoxPushReq,
    },
    BoxWatchOpen {
        worker_id: usize,
        handle: ConnHandle,
        ns_id: NamespaceId,
        producer: ProducerId,
        stream_id: u32,
        req: BoxWatchOpenReq,
    },
    BoxAck {
        worker_id: usize,
        handle: ConnHandle,
        ns_id: NamespaceId,
        producer: ProducerId,
        stream_id: u32,
        req: BoxAckReq,
    },
    BoxWatchClose {
        worker_id: usize,
        handle: ConnHandle,
        ns_id: NamespaceId,
        producer: ProducerId,
        stream_id: u32,
        req: BoxWatchCloseReq,
    },
}

pub(crate) struct WriteReply {
    pub(crate) handle: ConnHandle,
    pub(crate) meta: ReplyMeta,
    pub(crate) conn_tx: Option<TxId>,
    pub(crate) tx_still_pending: bool,
    pub(crate) result: Result<ExecResult>,
}

struct PendingReply {
    worker_id: usize,
    durability: TxDurabilityBits,
    reply: WriteReply,
}

struct ShadowCounters {
    repacked_tablets: u64,
    coalesced_pairs: u64,
    wal_reclaimed_segments: u64,
    undo_gc_records: u64,
    sealed_tablets: u64,
}

enum PendingProposalKind {
    Ddl,
    CommitTx(TxId),
    AutocommitStaged { tx_id: TxId, result: ExecResult },
}

struct PendingProposal {
    lsn: Lsn,
    term: RaftTerm,
    kind: PendingProposalKind,
    conflict_keys: Vec<(TableId, Vec<u8>)>,
    worker_id: usize,
    handle: ConnHandle,
    meta: ReplyMeta,
}

struct PendingRead {
    req_id: u64,
    worker_id: usize,
    handle: ConnHandle,
    ns_id: NamespaceId,
    sql: Arc<str>,
    params: Vec<Value>,
    meta: ReplyMeta,
    deadline_ns: u64,
}

struct PendingMetaProposal {
    lsn: Option<(RaftTerm, Lsn)>,
    op_bytes: Vec<u8>,
    worker_id: usize,
    handle: ConnHandle,
    meta: ReplyMeta,
    command_tag: &'static str,
    deadline_ns: u64,
    last_send_ns: u64,
}

struct WriterServices<'a> {
    cfg: &'a ServerConfig,
    identity: &'a IdentityEngine,
    forward_pool: &'a ZenonPoolManager<NativeForwardConn>,
    backup_profiles: &'a Mutex<BackupProfileRegistry>,
    backup_profiles_redacted: &'a ArcSwap<Vec<RedactedBackupProfile>>,
}

struct WorkerReplyBus<'a> {
    out_rings: &'a [Arc<SpscRing<WriteReply>>],
    out_efds: &'a [Arc<EventFd>],
    notify_workers: &'a mut [bool],
}

struct SnapshotSlot<'a> {
    current: &'a mut Arc<ReadSnapshot>,
    published: &'a Arc<SnapshotPublisher>,
}

struct LogisticsHandle<'a> {
    tx: &'a FrontlineLaneHandle,
    wake: &'a Arc<EventFd>,
}

struct WriterTelemetry<'a> {
    worker_metrics: &'a [Arc<WorkerReadMetrics>],
    wal_preconverted_slots: &'a AtomicU64,
    pitr_archived_segments: &'a AtomicU64,
    pitr_archive_gaps: &'a AtomicU64,
    shadow_stats: &'a mut ShadowCounters,
}

fn push_reply_to_worker(
    worker_id: usize,
    mut reply: WriteReply,
    out_rings: &[Arc<SpscRing<WriteReply>>],
    out_efds: &[Arc<EventFd>],
    notify_workers: &mut [bool],
) {
    loop {
        match out_rings[worker_id].try_push(reply) {
            Ok(()) => {
                notify_workers[worker_id] = true;
                return;
            }
            Err(returned) => {
                reply = returned;
                out_efds[worker_id].signal();
                thread::yield_now();
            }
        }
    }
}

fn flush_worker_signals(out_efds: &[Arc<EventFd>], notify_workers: &mut [bool]) {
    for (w, needs_sig) in notify_workers.iter_mut().enumerate() {
        if *needs_sig {
            out_efds[w].signal();
            *needs_sig = false;
        }
    }
}
