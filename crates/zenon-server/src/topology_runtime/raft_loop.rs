use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use hashbrown::HashMap;
use zenon_core::{
    BucketId, CoreClock, CoreId, Lsn, RaftTerm, Result, StorageEnv, TableId, ZenonError,
};
use zenon_tls::TlsEngine;
use zenon_topology::{
    AllowAllAuth, FailureDomain, LinuxPeerMesh, LogEntry, META_TABLET_ID, MetaCommand, MetaState,
    MultiRaftCore, NodeId, NodeInfo, PeerMsgType, PreSharedKeyAuth, RaftConfig, RaftMessage,
    RaftRole, ReadIndexResult, ReplicaDesc, ReplicaRole, TopologyMode, TopologyNet, TopologyWatch,
    decode_peer_frame, encode_peer_frame,
};
use zenon_wal::{CoreWal, WalConfig};

use crate::config::ServerConfig;

use super::meta_apply::IDENTITY_OP_FWD_TAG;
use super::{DATA_TABLET_ID, LocalRaftView, PeerSpec, ReplicatedSqlOp};

pub(super) enum PeerTransport {
    AllowAll(LinuxPeerMesh<AllowAllAuth>),
    Psk(LinuxPeerMesh<PreSharedKeyAuth>),
}

impl PeerTransport {
    fn new(
        local_node: NodeId,
        listen_addr: SocketAddr,
        psk: Option<&[u8]>,
        seed: u64,
        peer_tls: Option<Arc<TlsEngine>>,
    ) -> Result<Self> {
        match psk {
            Some(secret) => {
                let auth = PreSharedKeyAuth::new(secret)?;
                Ok(Self::Psk(LinuxPeerMesh::new_with_tls(
                    local_node,
                    listen_addr,
                    auth,
                    seed,
                    peer_tls,
                )?))
            }
            None => Ok(Self::AllowAll(LinuxPeerMesh::new_with_tls(
                local_node,
                listen_addr,
                AllowAllAuth,
                seed,
                peer_tls,
            )?)),
        }
    }

    #[inline]
    fn local_addr(&self) -> SocketAddr {
        match self {
            Self::AllowAll(m) => m.local_addr(),
            Self::Psk(m) => m.local_addr(),
        }
    }

    #[inline]
    fn register_peer(&mut self, node_id: NodeId, addr: SocketAddr) {
        match self {
            Self::AllowAll(m) => m.register_peer(node_id, addr),
            Self::Psk(m) => m.register_peer(node_id, addr),
        }
    }

    #[inline]
    pub(super) fn send_to(&mut self, to: NodeId, frame: &[u8]) -> Result<()> {
        match self {
            Self::AllowAll(m) => m.send_to(to, frame),
            Self::Psk(m) => m.send_to(to, frame),
        }
    }

    #[inline]
    fn poll_incoming(&mut self, out: &mut Vec<(NodeId, Vec<u8>)>) -> Result<usize> {
        match self {
            Self::AllowAll(m) => m.poll_incoming(out),
            Self::Psk(m) => m.poll_incoming(out),
        }
    }
}

pub(crate) struct ClusterRuntime<E: StorageEnv> {
    pub(super) mode: TopologyMode,
    pub(super) local_node: NodeId,
    pub(super) raft: MultiRaftCore,
    pub(super) meta: MetaState,
    pub(super) watch: TopologyWatch,
    view: Arc<LocalRaftView>,
    pub(super) transport: PeerTransport,
    raft_wal: CoreWal<E>,
    peer_client_addrs: HashMap<NodeId, SocketAddr>,
    incoming_buf: Vec<(NodeId, Vec<u8>)>,
    pub(super) frame_scratch: Vec<u8>,
    pub(super) last_meta_reported: Option<(Option<NodeId>, Option<NodeId>)>,
    pub(super) last_watch_reported: Option<(Option<NodeId>, Option<NodeId>)>,
    pub(super) last_hot_standby_term: RaftTerm,
    next_read_req_id: u64,
}

impl<E: StorageEnv> ClusterRuntime<E> {
    pub(crate) fn open(
        cfg: &ServerConfig,
        bound_client_addr: SocketAddr,
        watch: TopologyWatch,
        view: Arc<LocalRaftView>,
        open_env: fn(u64) -> Result<E>,
    ) -> Result<Self> {
        let local_node = cfg.node_id;
        if local_node.0 == 0 {
            return Err(ZenonError::InvalidArg("node_id must be > 0".into()));
        }
        let mode = cfg.topology_mode;

        let listen_peer_addr = cfg
            .peer_listen_addr
            .or_else(|| {
                cfg.peers
                    .iter()
                    .find(|p| p.node_id == local_node)
                    .map(|p| p.peer_addr)
            })
            .ok_or_else(|| {
                ZenonError::InvalidArg("peer_listen_addr required in cluster mode".into())
            })?;

        let seed = 0x5A45_4E4F_4E00u64 ^ ((local_node.0 as u64) << 16);
        let mut transport = PeerTransport::new(
            local_node,
            listen_peer_addr,
            cfg.peer_psk.as_deref(),
            seed.wrapping_add(1),
            cfg.peer_tls.clone(),
        )?;
        let actual_peer_addr = transport.local_addr();

        let mut peers = cfg.peers.clone();
        if let Some(local_spec) = peers.iter_mut().find(|p| p.node_id == local_node) {
            local_spec.peer_addr = actual_peer_addr;
            local_spec.client_addr = bound_client_addr;
        } else {
            peers.push(PeerSpec {
                node_id: local_node,
                peer_addr: actual_peer_addr,
                client_addr: bound_client_addr,
                role: ReplicaRole::Voter,
                domain: FailureDomain::default(),
            });
        }
        peers.sort_unstable_by_key(|p| p.node_id);

        let mut peer_client_addrs = HashMap::with_capacity(peers.len());
        let mut replicas = Vec::with_capacity(peers.len());
        for p in &peers {
            peer_client_addrs.insert(p.node_id, p.client_addr);
            if p.node_id != local_node {
                transport.register_peer(p.node_id, p.peer_addr);
            }
            replicas.push(ReplicaDesc {
                node_id: p.node_id,
                core_id: CoreId(0),
                role: p.role,
            });
        }

        let initial_leader = match mode {
            TopologyMode::Quorum => None,
            TopologyMode::LocalAsync => replicas
                .iter()
                .find(|r| r.role.is_voter())
                .map(|r| r.node_id),
            TopologyMode::Standalone => Some(local_node),
        };
        let initial_hot_standby = replicas
            .iter()
            .find(|r| r.role == ReplicaRole::HotStandby)
            .map(|r| r.node_id);

        let raft_cfg = RaftConfig {
            quiescent_idle_ticks: 0,
            ..cfg.raft_config
        };
        let mut raft = MultiRaftCore::new(local_node, raft_cfg)?;
        let now_ns = CoreClock::now_ns();
        raft.register_tablet(
            META_TABLET_ID,
            mode,
            replicas.clone(),
            initial_leader,
            now_ns,
        )?;
        raft.register_tablet(
            DATA_TABLET_ID,
            mode,
            replicas.clone(),
            initial_leader,
            now_ns,
        )?;

        let raft_wal_dir = cfg.data_dir.join("raft_wal");
        let mut raft_wal =
            open_or_recover_raft_wal(&raft_wal_dir, cfg.wal_config, seed + 2, open_env)?;
        let _ = raft.recover_raft_state(&mut raft_wal)?;

        let mut meta = MetaState::new(local_node, mode);
        for p in &peers {
            let _ = meta.apply(MetaCommand::RegisterNode(NodeInfo {
                id: p.node_id,
                client_addr: p.client_addr.to_string(),
                peer_addr: p.peer_addr.to_string(),
                domain: p.domain.clone(),
                alive: true,
            }));
        }
        let _ = meta.apply(MetaCommand::CreateTablet {
            tablet_id: DATA_TABLET_ID,
            table_id: TableId(0),
            bucket_id: BucketId(0),
            min_key: Vec::new(),
            max_key: Vec::new(),
            mode,
            replicas,
            leader: initial_leader,
            hot_standby: initial_hot_standby,
        });
        watch.publish(meta.compile_snapshot());

        if let Some(g) = raft.tablet(DATA_TABLET_ID) {
            view.sync_from_group(g, local_node);
        }

        Ok(Self {
            mode,
            local_node,
            raft,
            meta,
            watch,
            view,
            transport,
            raft_wal,
            peer_client_addrs,
            incoming_buf: Vec::with_capacity(64),
            frame_scratch: Vec::with_capacity(1024),
            last_meta_reported: None,
            last_watch_reported: Some((initial_leader, initial_hot_standby)),
            last_hot_standby_term: RaftTerm(0),
            next_read_req_id: 1,
        })
    }

    #[inline]
    pub(crate) fn peer_local_addr(&self) -> SocketAddr {
        self.transport.local_addr()
    }

    #[inline]
    pub(crate) fn is_data_leader(&self) -> bool {
        self.raft
            .tablet(DATA_TABLET_ID)
            .is_some_and(|g| g.role == RaftRole::Leader)
    }

    #[inline]
    pub(crate) fn is_lease_valid(&self, now_ns: u64) -> bool {
        self.raft.is_lease_valid(DATA_TABLET_ID, now_ns)
    }

    #[inline]
    pub(crate) fn is_within_staleness(&self, now_ns: u64, max_staleness_ns: u64) -> bool {
        self.raft
            .is_within_staleness(DATA_TABLET_ID, now_ns, max_staleness_ns)
    }

    pub(crate) fn leader_client_addr(&self) -> Option<(NodeId, SocketAddr)> {
        let leader = self
            .raft
            .tablet(DATA_TABLET_ID)
            .and_then(|g| g.leader_id)
            .or_else(|| {
                self.watch
                    .current()
                    .tablet(DATA_TABLET_ID)
                    .and_then(|t| t.leader)
            })?;
        let addr = self.peer_client_addrs.get(&leader).copied().or_else(|| {
            self.watch
                .current()
                .node(leader)
                .and_then(|n| n.client_addr.parse::<SocketAddr>().ok())
        })?;
        Some((leader, addr))
    }

    pub(crate) fn propose_sql(
        &mut self,
        op: &ReplicatedSqlOp,
        now_ns: u64,
    ) -> Result<(RaftTerm, Lsn)> {
        let payload = serde_json::to_vec(op)
            .map_err(|e| ZenonError::InvalidArg(format!("replicated sql encode: {e}")))?;
        let (term, lsn) = self.raft.propose(DATA_TABLET_ID, payload, now_ns)?;
        self.persist_and_flush();
        self.sync_view();
        Ok((term, lsn))
    }

    pub(crate) fn request_read_index(&mut self, now_ns: u64) -> Result<(u64, Option<Lsn>)> {
        let req_id = self.next_read_req_id;
        self.next_read_req_id = self.next_read_req_id.wrapping_add(1).max(1);
        let ready = self
            .raft
            .request_read_index(DATA_TABLET_ID, req_id, now_ns)?;
        self.persist_and_flush();
        self.sync_view();
        Ok((req_id, ready))
    }

    pub(crate) fn drain_completed_reads(&mut self) -> Vec<ReadIndexResult> {
        self.raft.drain_completed_reads()
    }

    pub(crate) fn drain_committed_data(&mut self) -> Vec<LogEntry> {
        self.raft.drain_committed(DATA_TABLET_ID)
    }

    pub(crate) fn initiate_transfer_leader(
        &mut self,
        target: Option<NodeId>,
        now_ns: u64,
    ) -> Result<NodeId> {
        if self.mode != TopologyMode::Quorum {
            return Err(ZenonError::InvalidArg(
                "leader transfer requires quorum mode".into(),
            ));
        }
        let resolved_target = {
            let g = self
                .raft
                .tablet(DATA_TABLET_ID)
                .ok_or_else(|| ZenonError::NotFound("data tablet missing".into()))?;
            if g.role != RaftRole::Leader {
                return Err(ZenonError::TxConflict("not raft leader".into()));
            }
            target
                .or_else(|| g.hot_standby().filter(|&id| id != self.local_node))
                .or_else(|| {
                    g.voters
                        .iter()
                        .find(|r| r.node_id != self.local_node)
                        .map(|r| r.node_id)
                })
                .ok_or_else(|| ZenonError::InvalidArg("no eligible voter for transfer".into()))?
        };

        self.raft
            .initiate_transfer_leader(DATA_TABLET_ID, resolved_target, now_ns)?;
        if self
            .raft
            .tablet(META_TABLET_ID)
            .is_some_and(|g| g.role == RaftRole::Leader)
        {
            let _ = self
                .raft
                .initiate_transfer_leader(META_TABLET_ID, resolved_target, now_ns);
        }
        self.persist_and_flush();
        self.sync_view();
        Ok(resolved_target)
    }

    pub(crate) fn poll_and_step(&mut self, now_ns: u64) -> bool {
        let mut did_work = false;
        self.incoming_buf.clear();
        let _ = self.transport.poll_incoming(&mut self.incoming_buf);
        if !self.incoming_buf.is_empty() {
            did_work = true;
            for (from, raw) in self.incoming_buf.drain(..) {
                let Ok((hdr, payload, _)) = decode_peer_frame(&raw) else {
                    continue;
                };
                match hdr.msg_type {
                    PeerMsgType::RaftMsg => {
                        if let Ok(msg) = serde_json::from_slice::<RaftMessage>(payload) {
                            self.raft.step(now_ns, from, msg);
                        }
                    }
                    PeerMsgType::TopologyPush
                        if payload.first() == Some(&IDENTITY_OP_FWD_TAG)
                            && payload.len() > 1
                            && self
                                .raft
                                .tablet(META_TABLET_ID)
                                .is_some_and(|g| g.role == RaftRole::Leader) =>
                    {
                        let cmd = MetaCommand::IdentityOp(payload[1..].to_vec());
                        let _ = MetaState::propose_command(&mut self.raft, &cmd, now_ns);
                    }
                    _ => {}
                }
            }
        }

        self.raft.tick(now_ns);
        self.maybe_assign_hot_standby(now_ns);
        self.sync_meta_and_watch(now_ns);
        if self.persist_and_flush() {
            did_work = true;
        }
        self.sync_view();
        did_work
    }

    pub(super) fn persist_and_flush(&mut self) -> bool {
        let sync = self.mode == TopologyMode::Quorum;
        let _ = self.raft.persist_ready_entries(&mut self.raft_wal, sync);
        let outbox = self.raft.drain_outbox();
        if outbox.is_empty() {
            return false;
        }
        for out in outbox {
            if let Ok(payload) = serde_json::to_vec(&out.msg)
                && encode_peer_frame(
                    PeerMsgType::RaftMsg,
                    self.local_node,
                    &payload,
                    &mut self.frame_scratch,
                )
                .is_ok()
            {
                let _ = self.transport.send_to(out.to, &self.frame_scratch);
            }
        }
        true
    }

    #[inline]
    pub(super) fn sync_view(&self) {
        if let Some(g) = self.raft.tablet(DATA_TABLET_ID) {
            self.view.sync_from_group(g, self.local_node);
        }
    }

    pub(crate) fn close(self) {
        let _ = self.raft_wal.close();
    }
}

fn open_or_recover_raft_wal<E: StorageEnv>(
    dir: &Path,
    wal_cfg: WalConfig,
    seed: u64,
    open_env: fn(u64) -> Result<E>,
) -> Result<CoreWal<E>> {
    let env = open_env(seed)?;
    let has_segments = std::fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| e.file_name().to_str().is_some_and(|n| n.ends_with(".wal")));
    if has_segments {
        let (wal, _) = CoreWal::recover(env, dir, wal_cfg)?;
        Ok(wal)
    } else {
        CoreWal::open(env, dir, wal_cfg)
    }
}
