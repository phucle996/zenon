use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use hashbrown::HashMap;
use zenon_core::{
    BucketId, CoreClock, CoreId, Lsn, NamespaceId, RaftTerm, Result, ShardLaneLut, StorageEnv,
    TableId, TabletId, ZenonError,
};
use zenon_tls::TlsEngine;
use zenon_topology::{
    AllowAllAuth, AutoHealAction, AutoHealDriver, CompletedLiveSync, ConfChangeOp,
    DEFAULT_SYNC_WINDOW_SLOTS, FailureDomain, LinuxPeerMesh, LiveSyncConfig, LiveSyncDesc,
    LiveSyncReceiver, LiveSyncSender, LogEntry, META_TABLET_ID, MetaCommand, MetaState,
    MultiRaftCore, NodeId, NodeInfo, PEER_KEEPALIVE_TAG, PeerHealthTable, PeerMsgType,
    PlacementDriver, PreSharedKeyAuth, RaftConfig, RaftMessage, RaftRole, RdmaMeshStats,
    ReadIndexResult, ReplicaDesc, ReplicaRole, SyncCreditStatus, SyncedReplicaSpec, TopologyMode,
    TopologyNet, TopologyWatch, decode_peer_frame, decode_sync_chunk_header_asm,
    decode_sync_credit, encode_peer_frame,
};
use zenon_wal::{CoreWal, WalConfig};

use crate::config::ServerConfig;
use crate::runtime::writer::lanes::{IntraLaneMesh, IntraLaneMsg};

use super::meta_apply::{IDENTITY_OP_FWD_TAG, META_CMD_FWD_TAG};
use zenon_engine::{ReplicatedEntry, ZenonEngine, encode_replicated_entry};

use super::{DATA_TABLET_ID, LocalRaftView, PeerSpec};

const PEER_KEEPALIVE_INTERVAL_NS: u64 = 250_000_000;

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

    #[inline]
    pub(super) fn rdma_stats(&self) -> RdmaMeshStats {
        match self {
            Self::AllowAll(m) => m.rdma_stats(),
            Self::Psk(m) => m.rdma_stats(),
        }
    }

    #[inline]
    pub(super) fn is_peer_rdma_active(&self, peer: NodeId) -> bool {
        match self {
            Self::AllowAll(m) => m.is_peer_rdma_active(peer),
            Self::Psk(m) => m.is_peer_rdma_active(peer),
        }
    }
}

pub(crate) struct ClusterRuntime<E: StorageEnv> {
    pub(super) mode: TopologyMode,
    pub(super) local_node: NodeId,
    pub(super) shard_lane_lut: ShardLaneLut,
    pub(super) intra_lane_mesh: Arc<IntraLaneMesh>,
    pub(super) default_ns_shards: u16,
    pub(super) default_ns_replicas: u16,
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
    pub(super) last_reported_voters: Vec<NodeId>,
    pub(super) last_hot_standby_term: RaftTerm,
    next_read_req_id: u64,
    next_sync_id: u64,
    live_sync_senders: Vec<LiveSyncSender>,
    live_sync_receivers: HashMap<(u64, u64), LiveSyncReceiver>,
    completed_live_syncs: Vec<CompletedLiveSync>,
    peer_health: PeerHealthTable,
    auto_heal: AutoHealDriver,
    dead_node_timeout_ns: u64,
    target_data_replicas: usize,
    last_keepalive_ns: u64,
}

impl<E: StorageEnv> ClusterRuntime<E> {
    pub(crate) fn open(
        cfg: &ServerConfig,
        bound_client_addr: SocketAddr,
        watch: TopologyWatch,
        view: Arc<LocalRaftView>,
        intra_lane_mesh: Arc<IntraLaneMesh>,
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
            if !actual_peer_addr.ip().is_unspecified() || local_spec.peer_addr.port() == 0 {
                local_spec.peer_addr = actual_peer_addr;
            }
            if !bound_client_addr.ip().is_unspecified() || local_spec.client_addr.port() == 0 {
                local_spec.client_addr = bound_client_addr;
            }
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

        let now_ns = CoreClock::now_ns();
        let mut peer_client_addrs = HashMap::with_capacity(peers.len());
        let mut data_replicas = Vec::with_capacity(peers.len());
        let mut meta_replicas = Vec::with_capacity(peers.len());
        let mut peer_health = PeerHealthTable::new();
        for p in &peers {
            peer_client_addrs.insert(p.node_id, p.client_addr);
            if p.node_id != local_node {
                transport.register_peer(p.node_id, p.peer_addr);
                peer_health.register_peer(p.node_id, now_ns);
            }
            let meta_role = if p.role.is_spare() {
                ReplicaRole::Learner
            } else {
                p.role
            };
            meta_replicas.push(ReplicaDesc {
                node_id: p.node_id,
                core_id: CoreId(0),
                role: meta_role,
            });
            if !p.role.is_spare() {
                data_replicas.push(ReplicaDesc {
                    node_id: p.node_id,
                    core_id: CoreId(0),
                    role: p.role,
                });
            }
        }
        let target_data_replicas = data_replicas.iter().filter(|r| r.role.is_voter()).count();
        let local_is_data_member = data_replicas.iter().any(|r| r.node_id == local_node);

        let initial_leader = match mode {
            TopologyMode::Quorum => None,
            TopologyMode::LocalAsync => data_replicas
                .iter()
                .find(|r| r.role.is_voter())
                .map(|r| r.node_id),
            TopologyMode::Standalone => Some(local_node),
        };
        let initial_hot_standby = data_replicas
            .iter()
            .find(|r| r.role == ReplicaRole::HotStandby)
            .map(|r| r.node_id);

        let raft_cfg = RaftConfig {
            quiescent_idle_ticks: 0,
            ..cfg.raft_config
        };
        let mut raft = MultiRaftCore::new(local_node, raft_cfg)?;
        raft.register_tablet(
            META_TABLET_ID,
            mode,
            meta_replicas,
            initial_leader,
            now_ns,
        )?;
        if local_is_data_member {
            raft.register_tablet(
                DATA_TABLET_ID,
                mode,
                data_replicas.clone(),
                initial_leader,
                now_ns,
            )?;
        }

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
        let initial_voter_ids: Vec<NodeId> = data_replicas
            .iter()
            .filter(|r| r.role.is_voter())
            .map(|r| r.node_id)
            .collect();
        let _ = meta.apply(MetaCommand::CreateTablet {
            tablet_id: DATA_TABLET_ID,
            table_id: TableId(0),
            bucket_id: BucketId(0),
            min_key: Vec::new(),
            max_key: Vec::new(),
            mode,
            replicas: data_replicas,
            leader: initial_leader,
            hot_standby: initial_hot_standby,
        });

        let shard_lane_lut = intra_lane_mesh.lut();
        let voter_count = peers.iter().filter(|p| p.role.is_voter()).count().max(1);
        let default_ns_shards = if cfg.default_ns_shards > 0 {
            cfg.default_ns_shards
        } else if mode == TopologyMode::Standalone {
            1
        } else {
            voter_count.min(4) as u16
        };
        let default_ns_replicas = if cfg.default_ns_replicas > 0 {
            cfg.default_ns_replicas
        } else if mode == TopologyMode::Standalone || voter_count < 3 {
            1
        } else {
            3
        };
        if let Ok(planned_default) = PlacementDriver::plan_namespace_shards(
            NamespaceId::DEFAULT,
            default_ns_shards,
            default_ns_replicas,
            mode,
            &meta.nodes,
            &shard_lane_lut,
        ) {
            for shard_topo in &planned_default {
                if shard_topo.replicas.iter().any(|r| r.node_id == local_node) {
                    let lane = zenon_core::decode_shard_tablet_id(shard_topo.tablet_id)
                        .map_or(0, |(_, s)| shard_lane_lut.lane_for_shard(s));
                    if lane == 0 {
                        let _ = raft.register_tablet(
                            shard_topo.tablet_id,
                            mode,
                            shard_topo.replicas.clone(),
                            shard_topo.leader,
                            now_ns,
                        );
                    } else {
                        let _ = intra_lane_mesh.send(
                            0,
                            lane,
                            IntraLaneMsg::RegisterShard {
                                tablet_id: shard_topo.tablet_id,
                                mode,
                                replicas: shard_topo.replicas.clone(),
                                leader: shard_topo.leader,
                            },
                        );
                    }
                }
            }
            let _ = meta.apply(MetaCommand::CreateNamespaceTopology {
                ns_id: NamespaceId::DEFAULT,
                name: "default".into(),
                shards: default_ns_shards,
                replicas: default_ns_replicas,
                shard_tablets: planned_default,
            });
        }
        watch.publish(meta.compile_snapshot());

        if let Some(g) = raft.tablet(DATA_TABLET_ID) {
            view.sync_from_group(g, local_node);
        }

        Ok(Self {
            mode,
            local_node,
            shard_lane_lut,
            intra_lane_mesh,
            default_ns_shards,
            default_ns_replicas,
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
            last_reported_voters: initial_voter_ids,
            last_hot_standby_term: RaftTerm(0),
            next_read_req_id: 1,
            next_sync_id: 1,
            live_sync_senders: Vec::new(),
            live_sync_receivers: HashMap::new(),
            completed_live_syncs: Vec::new(),
            peer_health,
            auto_heal: AutoHealDriver::new(),
            dead_node_timeout_ns: cfg.dead_node_timeout_ms.saturating_mul(1_000_000),
            target_data_replicas,
            last_keepalive_ns: now_ns,
        })
    }

    #[inline]
    pub(crate) fn rdma_stats(&self) -> RdmaMeshStats {
        self.transport.rdma_stats()
    }

    #[inline]
    pub(crate) fn auto_heal_migrations(&self) -> u64 {
        self.auto_heal.completed_migrations()
    }

    #[inline]
    pub(crate) fn data_voter_count(&self) -> usize {
        self.raft
            .tablet(DATA_TABLET_ID)
            .map_or(0, |g| g.voters.len())
    }

    pub(crate) fn start_live_sync(
        &mut self,
        ns_id: NamespaceId,
        tablet_id: TabletId,
        target: NodeId,
        base_lsn: Lsn,
        pax_bytes: Vec<u8>,
        hot_bytes: Vec<u8>,
    ) -> Result<u64> {
        let sync_id = self.next_sync_id;
        self.next_sync_id = sync_id.wrapping_add(1).max(1);
        let cfg = LiveSyncConfig {
            skip_sw_crc_on_hw: self.transport.is_peer_rdma_active(target),
            ..LiveSyncConfig::default()
        };
        let sender = LiveSyncSender::new(
            LiveSyncDesc {
                sync_id,
                ns_id,
                tablet_id,
                target_node: target,
                base_lsn,
            },
            pax_bytes,
            hot_bytes,
            cfg,
        )?;
        self.live_sync_senders.push(sender);
        Ok(sync_id)
    }

    pub(crate) fn feed_live_sync_delta(&mut self, tablet_id: TabletId, lsn: Lsn, payload: &[u8]) {
        for sender in &mut self.live_sync_senders {
            if sender.tablet_id == tablet_id && !sender.is_done() {
                sender.feed_wal_delta(lsn, payload.to_vec());
            }
        }
    }

    pub(crate) fn drain_completed_live_syncs(&mut self) -> Vec<CompletedLiveSync> {
        std::mem::take(&mut self.completed_live_syncs)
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
    pub(crate) fn effective_ns_shards(&self, requested: Option<u16>) -> u16 {
        requested.unwrap_or(self.default_ns_shards).max(1)
    }

    #[inline]
    pub(crate) fn effective_ns_replicas(&self, requested: Option<u16>) -> u16 {
        requested.unwrap_or(self.default_ns_replicas).max(1)
    }

    pub(crate) fn namespace_shards_count(&self, ns_id: NamespaceId) -> u16 {
        self.meta
            .namespaces
            .get(&ns_id)
            .map_or(1, |ns| ns.shards.max(1))
    }

    pub(crate) fn coordinate_local_2pc(
        &self,
        tx_id: u64,
        ns_id: NamespaceId,
        table_id: TableId,
        participants: &[zenon_core::TabletId],
    ) -> bool {
        self.intra_lane_mesh
            .run_local_2pc(tx_id, ns_id, table_id, participants)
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

    pub(crate) fn propose_replicated_deferred(
        &mut self,
        entry: &ReplicatedEntry,
        now_ns: u64,
    ) -> Result<(RaftTerm, Lsn)> {
        let payload = encode_replicated_entry(entry);
        self.raft.propose_deferred(DATA_TABLET_ID, payload, now_ns)
    }

    pub(crate) fn flush_replicated(&mut self, now_ns: u64) {
        self.raft.flush_replication(DATA_TABLET_ID, now_ns);
        self.persist_and_flush();
        self.sync_view();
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
                self.peer_health.record_contact(from, now_ns);
                if let Some(node) = self.meta.nodes.iter_mut().find(|n| n.id == from)
                    && !node.alive
                {
                    node.alive = true;
                }
                match hdr.msg_type {
                    PeerMsgType::RaftMsg => {
                        if let Ok(msg) = serde_json::from_slice::<RaftMessage>(payload) {
                            self.raft.step(now_ns, from, msg);
                        }
                    }
                    PeerMsgType::TopologyPush
                        if payload.first() == Some(&PEER_KEEPALIVE_TAG) => {}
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
                    PeerMsgType::TopologyPush
                        if payload.first() == Some(&META_CMD_FWD_TAG)
                            && payload.len() > 1
                            && self
                                .raft
                                .tablet(META_TABLET_ID)
                                .is_some_and(|g| g.role == RaftRole::Leader) =>
                    {
                        if let Ok(cmd) = serde_json::from_slice::<MetaCommand>(&payload[1..]) {
                            let _ = MetaState::propose_command(&mut self.raft, &cmd, now_ns);
                        }
                    }
                    PeerMsgType::SyncChunk => {
                        if payload.len() >= zenon_topology::SYNC_CHUNK_HEADER_SIZE
                            && let Ok(hdr_bytes) = payload
                                [..zenon_topology::SYNC_CHUNK_HEADER_SIZE]
                                .try_into()
                            && let Some(chdr) = decode_sync_chunk_header_asm(hdr_bytes)
                        {
                            let key = (chdr.sync_id, chdr.tablet_id);
                            let recv = self.live_sync_receivers.entry(key).or_insert_with(|| {
                                LiveSyncReceiver::new(
                                    chdr.sync_id,
                                    NamespaceId(chdr.ns_id),
                                    TabletId(chdr.tablet_id),
                                    from,
                                    DEFAULT_SYNC_WINDOW_SLOTS,
                                )
                            });
                            let transport = &mut self.transport;
                            if let Ok(true) = recv.on_chunk(self.local_node, payload, |to, frame| {
                                transport.send_to(to, frame)
                            }) && let Some(done) = recv.take_completed()
                            {
                                self.completed_live_syncs.push(done);
                            }
                        }
                    }
                    PeerMsgType::SyncCredit => {
                        if let Ok(credit) = decode_sync_credit(payload) {
                            let mut completed_lsn = None;
                            for sender in &mut self.live_sync_senders {
                                let _ = sender.on_credit(credit);
                                if sender.sync_id == credit.sync_id && sender.is_done() {
                                    completed_lsn = Some(sender.final_lsn());
                                }
                            }
                            self.live_sync_senders.retain(|s| !s.is_done());
                            if credit.status == SyncCreditStatus::CutoverComplete as u8
                                && let Some(final_lsn) = completed_lsn
                                && let Some(AutoHealAction::ProposeConfChange {
                                    tablet_id,
                                    op,
                                    synced_lsn,
                                }) = self
                                    .auto_heal
                                    .on_sync_completed(credit.sync_id, final_lsn)
                            {
                                let res = match (&op, synced_lsn) {
                                    (ConfChangeOp::AddLearner(desc), Some(lsn)) => self
                                        .raft
                                        .propose_add_learner_synced(tablet_id, *desc, lsn, now_ns),
                                    _ => self.raft.propose_conf_change(tablet_id, op, now_ns),
                                };
                                if let Ok((_, idx)) = res {
                                    self.auto_heal.record_stage_index(tablet_id, idx);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        if now_ns.saturating_sub(self.last_keepalive_ns) >= PEER_KEEPALIVE_INTERVAL_NS {
            self.last_keepalive_ns = now_ns;
            if encode_peer_frame(
                PeerMsgType::TopologyPush,
                self.local_node,
                &[PEER_KEEPALIVE_TAG],
                &mut self.frame_scratch,
            )
            .is_ok()
            {
                for node in &self.meta.nodes {
                    if node.id != self.local_node {
                        let _ = self.transport.send_to(node.id, &self.frame_scratch);
                    }
                }
            }
        }

        if self.dead_node_timeout_ns > 0
            && self.peer_health.scan_dead(now_ns, self.dead_node_timeout_ns) > 0
        {
            for dead_id in self.peer_health.dead_peers() {
                if let Some(node) = self.meta.nodes.iter_mut().find(|n| n.id == dead_id) {
                    node.alive = false;
                }
            }
        }

        if self.mode == TopologyMode::Quorum
            && self.is_data_leader()
            && let Some(action) = self
                .raft
                .tablet(DATA_TABLET_ID)
                .and_then(|g| self.auto_heal.advance_job(g, &self.peer_health, now_ns))
        {
            did_work = true;
            match action {
                AutoHealAction::ProposeConfChange { tablet_id, op, .. } => {
                    if let Ok((_, idx)) = self.raft.propose_conf_change(tablet_id, op, now_ns) {
                        self.auto_heal.record_stage_index(tablet_id, idx);
                    }
                }
                AutoHealAction::Completed {
                    tablet_id,
                    dead_node,
                    target_node,
                } => {
                    if self.is_meta_leader()
                        && let Some(mg) = self.raft.tablet(META_TABLET_ID)
                    {
                        if mg.learners.iter().any(|l| l.node_id == target_node) {
                            let _ = self.raft.propose_conf_change(
                                META_TABLET_ID,
                                ConfChangeOp::PromoteVoter(target_node),
                                now_ns,
                            );
                        } else if mg.voters.iter().any(|v| v.node_id == dead_node) {
                            let _ = self.raft.propose_conf_change(
                                META_TABLET_ID,
                                ConfChangeOp::RemoveReplica(dead_node),
                                now_ns,
                            );
                        }
                    }
                    let _ = tablet_id;
                    self.last_reported_voters.clear();
                }
                AutoHealAction::StartLiveSync { .. } => {}
            }
        }

        if !self.live_sync_receivers.is_empty() {
            let local_node = self.local_node;
            let transport = &mut self.transport;
            let mut finished_keys = Vec::new();
            for (&key, recv) in &mut self.live_sync_receivers {
                if let Ok(true) =
                    recv.flush_pending_credit(local_node, |to, f| transport.send_to(to, f))
                {
                    did_work = true;
                }
                if let Some(done) = recv.take_completed() {
                    self.completed_live_syncs.push(done);
                }
                if recv.is_complete_and_flushed() {
                    finished_keys.push(key);
                }
            }
            for k in finished_keys {
                self.live_sync_receivers.remove(&k);
            }
        }

        if !self.live_sync_senders.is_empty() {
            let local_node = self.local_node;
            let transport = &mut self.transport;
            for sender in &mut self.live_sync_senders {
                if let Ok(n) = sender.step_send(local_node, |to, frame| transport.send_to(to, frame))
                    && n > 0
                {
                    did_work = true;
                }
            }
            self.live_sync_senders.retain(|s| !s.is_done());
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
        let Ok(outbox) = self.raft.persist_and_drain_outbox(&mut self.raft_wal, sync) else {
            return false;
        };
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

impl<E: StorageEnv + Send> ClusterRuntime<E> {
    pub(crate) fn drive_auto_heal(
        &mut self,
        engine: &mut ZenonEngine<E>,
        now_ns: u64,
    ) -> bool {
        let mut installed_any = false;
        let mut remaining = Vec::new();
        for done in self.drain_completed_live_syncs() {
            if !done.pax_bytes.starts_with(b"ZNSP") || !done.hot_bytes.starts_with(b"ZNSH") {
                remaining.push(done);
                continue;
            }
            let deltas: Vec<(Lsn, &[u8])> = done
                .wal_deltas
                .iter()
                .map(|d| (d.lsn, d.payload.as_slice()))
                .collect();
            if let Ok((raft_term, _rows)) =
                engine.install_live_sync_snapshot(&done.pax_bytes, &done.hot_bytes, &deltas)
            {
                let mut replicas = self
                    .meta
                    .tablets
                    .get(&done.tablet_id)
                    .map(|t| t.replicas.clone())
                    .unwrap_or_default();
                if !replicas.iter().any(|r| r.node_id == self.local_node) {
                    replicas.push(ReplicaDesc {
                        node_id: self.local_node,
                        core_id: CoreId(0),
                        role: ReplicaRole::Learner,
                    });
                }
                self.raft.register_synced_replica(
                    SyncedReplicaSpec {
                        tablet_id: done.tablet_id,
                        mode: self.mode,
                        replicas,
                        snapshot_index: done.final_lsn,
                        snapshot_term: RaftTerm(raft_term),
                        leader_id: done.source_node,
                    },
                    now_ns,
                );
                self.view.set_applied_index(done.final_lsn);
                self.sync_view();
                installed_any = true;
            }
        }
        self.completed_live_syncs = remaining;

        if self.mode == TopologyMode::Quorum
            && self.is_data_leader()
            && self.target_data_replicas >= 2
            && let Some(AutoHealAction::StartLiveSync {
                tablet_id,
                dead_node,
                target_node,
            }) = self.raft.tablet(DATA_TABLET_ID).and_then(|g| {
                self.auto_heal.plan_repair(
                    self.local_node,
                    g,
                    self.target_data_replicas,
                    &self.peer_health,
                    &self.meta.nodes,
                )
            })
            && let Some((base_lsn, raft_term)) = self
                .raft
                .tablet(tablet_id)
                .map(|g| (g.last_applied, g.current_term))
            && let Ok((pax_bytes, hot_bytes)) =
                engine.export_live_sync_snapshot(raft_term.0, base_lsn)
            && let Ok(sync_id) = self.start_live_sync(
                NamespaceId::DEFAULT,
                tablet_id,
                target_node,
                base_lsn,
                pax_bytes,
                hot_bytes,
            )
        {
            self.auto_heal
                .register_sync_job(sync_id, tablet_id, dead_node, target_node, now_ns);
        }

        installed_any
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
