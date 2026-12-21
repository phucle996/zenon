use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use hashbrown::HashMap;
use serde::{Deserialize, Serialize};
use zenon_core::{
    BucketId, ColType, CoreClock, CoreId, Lsn, RaftTerm, Result, StorageEnv, TableId, TabletId,
    TxId, Value, ZenonError,
};
use zenon_identity::ScramClient;
use zenon_planner::OutputCol;
use zenon_pool::{
    PoolMode, PoolableResource, TargetRole, ZenonPoolKey, ZenonPoolManager, set_current_thread_lane,
};
use zenon_tls::TlsEngine;
use zenon_topology::{
    AllowAllAuth, ConfChangeOp, FailureDomain, LinuxPeerMesh, LogEntry, META_TABLET_ID,
    MetaCommand, MetaState, MultiRaftCore, NodeId, NodeInfo, PeerMsgType, PlacementDriver,
    PreSharedKeyAuth, RaftConfig, RaftMessage, RaftRole, ReadIndexResult, ReplicaDesc, ReplicaRole,
    TabletRaftGroup, TabletTopology, TopologyEpoch, TopologyMode, TopologyNet, TopologySnapshot,
    TopologyWatch, decode_peer_frame, encode_peer_frame,
};
use zenon_transport::{
    AUTH_REQUIRED_CERT_IDENTITY, AUTH_REQUIRED_NONE, AUTH_REQUIRED_PASSWORD, AUTH_REQUIRED_SCRAM,
    ErrorRespPayload, HelloAck, HelloReq, NativeFlags, NativeFrameHeader, NativeOp, OkAckPayload,
    PrepareAck, PrepareReq, WireColDesc, WireColType, WireValue, ZNW1_HEADER_SIZE, ZNW1_MAGIC,
    ZNW1_MAX_FRAME_BYTES, decode_columnar_chunk, decode_row_chunk, decode_znw1_frame,
    decode_znw1_header_asm, encode_params, encode_znw1_frame,
};
use zenon_wal::{CoreWal, WalConfig};
use zenon_worker::ExecResult;

use crate::config::{AuthMode, ServerConfig};
use crate::engine::wal_writer::{ReplyMeta, WriteReply, WriterWake};
use crate::ingress::ConnHandle;

pub const DATA_TABLET_ID: TabletId = TabletId(1);

const FORWARD_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const FORWARD_IO_TIMEOUT: Duration = Duration::from_secs(5);
const FORWARD_LEADER_WAIT_MS: u64 = 1500;
const FORWARD_APPLY_WAIT_MS: u64 = 180;
const FORWARD_POOL_LANE: usize = 0;
const FORWARD_POOL_TENANT_ID: u32 = 1;
const IDENTITY_OP_FWD_TAG: u8 = 0x5A;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSpec {
    pub node_id: NodeId,
    pub peer_addr: SocketAddr,
    pub client_addr: SocketAddr,
    pub role: ReplicaRole,
    pub domain: FailureDomain,
}

pub fn parse_topology_mode(raw: &str) -> std::result::Result<TopologyMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "standalone" => Ok(TopologyMode::Standalone),
        "quorum" => Ok(TopologyMode::Quorum),
        "local_async" | "local-async" | "localasync" => Ok(TopologyMode::LocalAsync),
        other => Err(format!(
            "unsupported topology mode '{other}' (expected standalone|quorum|local_async)"
        )),
    }
}

pub fn parse_peer_specs(raw: &str) -> std::result::Result<Vec<PeerSpec>, String> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(parse_single_peer_spec(trimmed)?);
    }
    if out.is_empty() {
        return Err("peer list must not be empty".into());
    }
    Ok(out)
}

fn parse_single_peer_spec(spec: &str) -> std::result::Result<PeerSpec, String> {
    let (id_str, rest) = spec
        .split_once('=')
        .ok_or_else(|| format!("invalid peer spec '{spec}' (expected id=peer:client:role)"))?;
    let id: u32 = id_str
        .trim()
        .parse()
        .map_err(|e| format!("invalid peer node id '{id_str}': {e}"))?;
    if id == 0 {
        return Err("peer node id must be > 0".into());
    }
    let (addrs_part, role_str) = rest
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid peer spec '{spec}' (missing :role)"))?;
    let role = match role_str.trim().to_ascii_lowercase().as_str() {
        "voter" => ReplicaRole::Voter,
        "hot_standby" | "hotstandby" | "standby" => ReplicaRole::HotStandby,
        "learner" => ReplicaRole::Learner,
        other => {
            return Err(format!(
                "invalid replica role '{other}' in '{spec}' (expected voter|hot_standby|learner)"
            ));
        }
    };
    let (peer_addr, client_addr) = split_two_socket_addrs(addrs_part)?;
    Ok(PeerSpec {
        node_id: NodeId(id),
        peer_addr,
        client_addr,
        role,
        domain: FailureDomain::default(),
    })
}

fn split_two_socket_addrs(s: &str) -> std::result::Result<(SocketAddr, SocketAddr), String> {
    let bytes = s.as_bytes();
    let split_idx = if bytes.first() == Some(&b'[') {
        let close = s
            .find("]:")
            .ok_or_else(|| format!("invalid IPv6 peer address pair '{s}'"))?;
        let after_bracket = close + 2;
        let rel = s[after_bracket..]
            .find(':')
            .ok_or_else(|| format!("missing client address in '{s}'"))?;
        after_bracket + rel
    } else {
        let first = s
            .find(':')
            .ok_or_else(|| format!("invalid address pair '{s}'"))?;
        let rel = s[first + 1..]
            .find(':')
            .ok_or_else(|| format!("missing client address in '{s}'"))?;
        first + 1 + rel
    };
    let peer_str = &s[..split_idx];
    let client_str = &s[split_idx + 1..];
    let peer_addr = peer_str
        .parse::<SocketAddr>()
        .map_err(|e| format!("invalid peer addr '{peer_str}': {e}"))?;
    let client_addr = client_str
        .parse::<SocketAddr>()
        .map_err(|e| format!("invalid client addr '{client_str}': {e}"))?;
    Ok((peer_addr, client_addr))
}

#[repr(align(64))]
pub(crate) struct LocalRaftView {
    mode: TopologyMode,
    role: AtomicU8,
    term: AtomicU64,
    leader_id: AtomicU32,
    hot_standby: AtomicU32,
    commit_index: AtomicU64,
    applied_index: AtomicU64,
    lease_deadline_ns: AtomicU64,
    last_leader_contact_ns: AtomicU64,
    lead_transferee: AtomicU32,
    voter_count: AtomicU32,
    is_local_voter: AtomicBool,
}

impl LocalRaftView {
    pub(crate) fn new_standalone(local_node: NodeId) -> Self {
        Self {
            mode: TopologyMode::Standalone,
            role: AtomicU8::new(role_to_u8(RaftRole::Leader)),
            term: AtomicU64::new(1),
            leader_id: AtomicU32::new(local_node.0),
            hot_standby: AtomicU32::new(0),
            commit_index: AtomicU64::new(0),
            applied_index: AtomicU64::new(0),
            lease_deadline_ns: AtomicU64::new(u64::MAX),
            last_leader_contact_ns: AtomicU64::new(CoreClock::now_ns()),
            lead_transferee: AtomicU32::new(0),
            voter_count: AtomicU32::new(1),
            is_local_voter: AtomicBool::new(true),
        }
    }

    pub(crate) fn new_cluster(
        mode: TopologyMode,
        is_local_voter: bool,
        voter_count: u32,
        now_ns: u64,
    ) -> Self {
        let init_role = if mode == TopologyMode::LocalAsync && is_local_voter {
            RaftRole::Leader
        } else {
            RaftRole::Follower
        };
        let init_lease = if mode == TopologyMode::LocalAsync && is_local_voter {
            u64::MAX
        } else {
            0
        };
        Self {
            mode,
            role: AtomicU8::new(role_to_u8(init_role)),
            term: AtomicU64::new(u64::from(init_role == RaftRole::Leader)),
            leader_id: AtomicU32::new(0),
            hot_standby: AtomicU32::new(0),
            commit_index: AtomicU64::new(0),
            applied_index: AtomicU64::new(0),
            lease_deadline_ns: AtomicU64::new(init_lease),
            last_leader_contact_ns: AtomicU64::new(now_ns),
            lead_transferee: AtomicU32::new(0),
            voter_count: AtomicU32::new(voter_count),
            is_local_voter: AtomicBool::new(is_local_voter),
        }
    }

    pub(crate) fn sync_from_group(&self, g: &TabletRaftGroup, local_node: NodeId) {
        self.role.store(role_to_u8(g.role), Ordering::Release);
        self.term.store(g.current_term.0, Ordering::Release);
        self.leader_id
            .store(g.leader_id.map_or(0, |n| n.0), Ordering::Release);
        self.hot_standby
            .store(g.hot_standby().map_or(0, |n| n.0), Ordering::Release);
        self.commit_index.store(g.commit_index.0, Ordering::Release);
        self.lease_deadline_ns
            .store(g.lease_deadline_ns, Ordering::Release);
        self.last_leader_contact_ns
            .store(g.last_leader_contact_ns, Ordering::Release);
        self.lead_transferee
            .store(g.lead_transferee.map_or(0, |n| n.0), Ordering::Release);
        self.voter_count
            .store(g.voters.len() as u32, Ordering::Release);
        let is_voter = g
            .local_replica_role(local_node)
            .is_some_and(ReplicaRole::is_voter);
        self.is_local_voter.store(is_voter, Ordering::Release);
    }

    #[inline]
    pub(crate) fn set_applied_index(&self, lsn: Lsn) {
        self.applied_index.store(lsn.0, Ordering::Release);
    }

    #[inline]
    pub(crate) fn role(&self) -> RaftRole {
        u8_to_role(self.role.load(Ordering::Acquire))
    }

    #[inline]
    pub(crate) fn term(&self) -> RaftTerm {
        RaftTerm(self.term.load(Ordering::Acquire))
    }

    #[inline]
    pub(crate) fn leader_id(&self) -> Option<NodeId> {
        let raw = self.leader_id.load(Ordering::Acquire);
        if raw == 0 { None } else { Some(NodeId(raw)) }
    }

    #[inline]
    pub(crate) fn hot_standby(&self) -> Option<NodeId> {
        let raw = self.hot_standby.load(Ordering::Acquire);
        if raw == 0 { None } else { Some(NodeId(raw)) }
    }

    #[inline]
    pub(crate) fn commit_index(&self) -> Lsn {
        Lsn(self.commit_index.load(Ordering::Acquire))
    }

    #[inline]
    pub(crate) fn applied_index(&self) -> Lsn {
        Lsn(self.applied_index.load(Ordering::Acquire))
    }

    #[inline]
    pub(crate) fn is_lease_valid(&self, now_ns: u64) -> bool {
        if self.role() != RaftRole::Leader || self.lead_transferee.load(Ordering::Acquire) != 0 {
            return false;
        }
        if self.mode != TopologyMode::Quorum || self.voter_count.load(Ordering::Acquire) <= 1 {
            return true;
        }
        now_ns <= self.lease_deadline_ns.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn is_within_staleness(&self, now_ns: u64, max_staleness_ns: u64) -> bool {
        if self.role() == RaftRole::Leader {
            return self.is_lease_valid(now_ns);
        }
        let last = self.last_leader_contact_ns.load(Ordering::Acquire);
        last > 0 && now_ns.saturating_sub(last) <= max_staleness_ns
    }
}

#[inline]
const fn role_to_u8(r: RaftRole) -> u8 {
    match r {
        RaftRole::Follower => 0,
        RaftRole::PreCandidate => 1,
        RaftRole::Candidate => 2,
        RaftRole::Leader => 3,
    }
}

#[inline]
const fn u8_to_role(v: u8) -> RaftRole {
    match v {
        1 => RaftRole::PreCandidate,
        2 => RaftRole::Candidate,
        3 => RaftRole::Leader,
        _ => RaftRole::Follower,
    }
}

#[inline]
const fn role_to_str(r: RaftRole) -> &'static str {
    match r {
        RaftRole::Follower => "Follower",
        RaftRole::PreCandidate => "PreCandidate",
        RaftRole::Candidate => "Candidate",
        RaftRole::Leader => "Leader",
    }
}

pub(crate) fn format_topology_json(watch: &TopologyWatch, view: &LocalRaftView) -> String {
    let snap = watch.current();
    let mut val = snap
        .to_json()
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "raft_role".into(),
            serde_json::json!(role_to_str(view.role())),
        );
        obj.insert("raft_term".into(), serde_json::json!(view.term().0));
        obj.insert(
            "commit_index".into(),
            serde_json::json!(view.commit_index().0),
        );
        obj.insert(
            "applied_index".into(),
            serde_json::json!(view.applied_index().0),
        );
        obj.insert(
            "leader_id".into(),
            serde_json::json!(view.leader_id().map(|n| n.0)),
        );
        obj.insert(
            "hot_standby".into(),
            serde_json::json!(view.hot_standby().map(|n| n.0)),
        );
    }
    serde_json::to_string(&val).unwrap_or_else(|_| "{}".into())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ReplicatedStmt {
    pub(crate) sql: String,
    pub(crate) params: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ReplicatedSqlOp {
    pub(crate) commit_ts: TxId,
    pub(crate) stmts: Vec<ReplicatedStmt>,
}

enum PeerTransport {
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
    fn send_to(&mut self, to: NodeId, frame: &[u8]) -> Result<()> {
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
    mode: TopologyMode,
    local_node: NodeId,
    raft: MultiRaftCore,
    meta: MetaState,
    watch: TopologyWatch,
    view: Arc<LocalRaftView>,
    transport: PeerTransport,
    raft_wal: CoreWal<E>,
    peer_client_addrs: HashMap<NodeId, SocketAddr>,
    incoming_buf: Vec<(NodeId, Vec<u8>)>,
    frame_scratch: Vec<u8>,
    last_meta_reported: Option<(Option<NodeId>, Option<NodeId>)>,
    last_watch_reported: Option<(Option<NodeId>, Option<NodeId>)>,
    last_hot_standby_term: RaftTerm,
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
    pub(crate) fn is_meta_leader(&self) -> bool {
        self.raft
            .tablet(META_TABLET_ID)
            .is_some_and(|g| g.role == RaftRole::Leader)
    }

    pub(crate) fn propose_identity_op(
        &mut self,
        op_bytes: Vec<u8>,
        now_ns: u64,
    ) -> Result<(RaftTerm, Lsn)> {
        let cmd = MetaCommand::IdentityOp(op_bytes);
        let (term, lsn) = MetaState::propose_command(&mut self.raft, &cmd, now_ns)?;
        self.persist_and_flush();
        self.sync_view();
        Ok((term, lsn))
    }

    pub(crate) fn forward_identity_op_to_meta_leader(&mut self, op_bytes: &[u8]) -> Result<()> {
        let Some(meta_leader) = self.raft.tablet(META_TABLET_ID).and_then(|g| g.leader_id) else {
            return Err(ZenonError::TxConflict(
                "no meta-raft leader available".into(),
            ));
        };
        if meta_leader == self.local_node {
            return Err(ZenonError::TxConflict(
                "local node is meta-raft leader".into(),
            ));
        }
        let mut payload = Vec::with_capacity(1 + op_bytes.len());
        payload.push(IDENTITY_OP_FWD_TAG);
        payload.extend_from_slice(op_bytes);
        encode_peer_frame(
            PeerMsgType::TopologyPush,
            self.local_node,
            &payload,
            &mut self.frame_scratch,
        )?;
        self.transport.send_to(meta_leader, &self.frame_scratch)
    }

    #[inline]
    pub(crate) fn drain_identity_ops(&mut self) -> Vec<Vec<u8>> {
        self.meta.drain_identity_ops()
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

    fn maybe_assign_hot_standby(&mut self, now_ns: u64) {
        if self.mode != TopologyMode::Quorum {
            return;
        }
        let candidate = {
            let Some(g) = self.raft.tablet(DATA_TABLET_ID) else {
                return;
            };
            if g.role != RaftRole::Leader
                || g.current_term == self.last_hot_standby_term
                || g.voters.len() < 2
                || g.commit_index.0 == 0
            {
                return;
            }
            let cur_hs = g.hot_standby();
            let cur_hs_alive_synced = cur_hs.is_some_and(|hs| {
                hs != self.local_node && g.peer_match_index(hs).is_some_and(|m| m.0 > 0)
            });
            if cur_hs_alive_synced {
                self.last_hot_standby_term = g.current_term;
                return;
            }
            let replica_lsns: Vec<(NodeId, Lsn)> = g
                .voters
                .iter()
                .filter(|r| r.node_id != self.local_node)
                .map(|r| (r.node_id, g.peer_match_index(r.node_id).unwrap_or(Lsn(0))))
                .collect();
            if !replica_lsns.iter().any(|(_, lsn)| lsn.0 > 0) {
                return;
            }
            let topo = TabletTopology {
                tablet_id: DATA_TABLET_ID,
                table_id: TableId(0),
                bucket_id: BucketId(0),
                min_key: Vec::new(),
                max_key: Vec::new(),
                mode: self.mode,
                leader: Some(self.local_node),
                hot_standby: cur_hs,
                replicas: g.voters.iter().chain(g.learners.iter()).copied().collect(),
                lease_deadline_ns: g.lease_deadline_ns,
                epoch: self.meta.epoch,
            };
            (
                g.current_term,
                PlacementDriver::elect_hot_standby(&topo, &self.meta.nodes, &replica_lsns),
            )
        };

        let (term, Some(new_hs)) = candidate else {
            return;
        };
        if self
            .raft
            .propose_conf_change(
                DATA_TABLET_ID,
                ConfChangeOp::SetHotStandby(Some(new_hs)),
                now_ns,
            )
            .is_ok()
        {
            self.last_hot_standby_term = term;
            if self
                .raft
                .tablet(META_TABLET_ID)
                .is_some_and(|g| g.role == RaftRole::Leader)
            {
                let _ = self.raft.propose_conf_change(
                    META_TABLET_ID,
                    ConfChangeOp::SetHotStandby(Some(new_hs)),
                    now_ns,
                );
            }
        }
    }

    fn sync_meta_and_watch(&mut self, now_ns: u64) {
        let _ = self
            .meta
            .apply_committed_meta_raft(&mut self.raft, &self.watch);

        let (leader, hot_standby, lease_deadline_ns, replicas) = {
            let Some(g) = self.raft.tablet(DATA_TABLET_ID) else {
                return;
            };
            let reps: Vec<ReplicaDesc> =
                g.voters.iter().chain(g.learners.iter()).copied().collect();
            (g.leader_id, g.hot_standby(), g.lease_deadline_ns, reps)
        };

        if self.mode == TopologyMode::Quorum
            && leader.is_some()
            && self
                .raft
                .tablet(META_TABLET_ID)
                .is_some_and(|g| g.role == RaftRole::Leader)
            && self.last_meta_reported != Some((leader, hot_standby))
        {
            let cmd = MetaCommand::AdvanceLeader {
                tablet_id: DATA_TABLET_ID,
                leader,
                hot_standby,
                lease_deadline_ns,
            };
            if MetaState::propose_command(&mut self.raft, &cmd, now_ns).is_ok() {
                self.last_meta_reported = Some((leader, hot_standby));
            }
        }

        if self.last_watch_reported != Some((leader, hot_standby)) {
            self.last_watch_reported = Some((leader, hot_standby));
            let cur = self.watch.current();
            let mut tablets: Vec<TabletTopology> = cur.tablets.values().cloned().collect();
            let next_epoch = TopologyEpoch(cur.epoch.0 + 1);
            if let Some(t) = tablets.iter_mut().find(|t| t.tablet_id == DATA_TABLET_ID) {
                t.leader = leader;
                t.hot_standby = hot_standby;
                t.lease_deadline_ns = lease_deadline_ns;
                t.replicas = replicas;
                t.epoch = next_epoch;
            }
            let next = Arc::new(TopologySnapshot::build(
                next_epoch,
                self.mode,
                self.local_node,
                cur.nodes.clone(),
                tablets,
            ));
            self.watch.publish(next);
        }
    }

    fn persist_and_flush(&mut self) -> bool {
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
    fn sync_view(&self) {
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

pub(crate) struct ForwardReq {
    pub(crate) worker_id: usize,
    pub(crate) handle: ConnHandle,
    pub(crate) sql: String,
    pub(crate) params: Vec<Value>,
    pub(crate) meta: ReplyMeta,
    pub(crate) preferred_leader: Option<(NodeId, SocketAddr)>,
}

pub(crate) struct ForwardedReply {
    pub(crate) worker_id: usize,
    pub(crate) reply: WriteReply,
}

#[derive(Debug)]
pub(crate) struct NativeForwardConn {
    addr: SocketAddr,
    stream: TcpStream,
    next_stream_id: u32,
    healthy: bool,
    tx_clean: bool,
    created_ms: u64,
    last_used_ms: u64,
}

impl PoolableResource for NativeForwardConn {
    #[inline]
    fn is_healthy(&self) -> bool {
        self.healthy
    }

    #[inline]
    fn is_tx_clean(&self) -> bool {
        self.tx_clean
    }

    #[inline]
    fn reset_session(&mut self) -> bool {
        self.healthy && self.tx_clean
    }

    fn close(&mut self) {
        self.healthy = false;
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
    }

    #[inline]
    fn created_at_ms(&self) -> u64 {
        self.created_ms
    }

    #[inline]
    fn last_used_at_ms(&self) -> u64 {
        self.last_used_ms
    }

    #[inline]
    fn touch_at_ms(&mut self, now_ms: u64) {
        self.last_used_ms = now_ms;
    }
}

#[derive(Default)]
struct LeaderKeyTracker {
    last_leader: Option<NodeId>,
    key_epoch: u64,
}

impl LeaderKeyTracker {
    fn key_for(
        &mut self,
        pool: &ZenonPoolManager<NativeForwardConn>,
        leader: NodeId,
        snap_epoch: u64,
    ) -> ZenonPoolKey {
        if self.last_leader != Some(leader) {
            self.last_leader = Some(leader);
            self.key_epoch = snap_epoch.max(self.key_epoch.saturating_add(1));
        }
        let mut key = ZenonPoolKey::new(
            leader.0,
            0,
            TargetRole::Leader,
            PoolMode::Transaction,
            FORWARD_POOL_TENANT_ID,
            0,
            self.key_epoch,
        );
        if pool.core().is_bucket_draining(FORWARD_POOL_LANE, &key) {
            self.key_epoch = snap_epoch.max(self.key_epoch.saturating_add(1));
            key = key.with_epoch(self.key_epoch);
        }
        key
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_forwarder_thread(
    local_node: NodeId,
    mode: TopologyMode,
    auth: AuthMode,
    shutdown: Arc<AtomicBool>,
    watch: TopologyWatch,
    view: Arc<LocalRaftView>,
    pool: Arc<ZenonPoolManager<NativeForwardConn>>,
    req_rx: mpsc::Receiver<ForwardReq>,
    reply_tx: mpsc::Sender<ForwardedReply>,
    writer_wake: Arc<WriterWake>,
) {
    set_current_thread_lane(FORWARD_POOL_LANE);
    let _ = pool.sync_topology(&watch);
    let mut key_tracker = LeaderKeyTracker::default();

    while !shutdown.load(Ordering::Acquire) {
        let req = match req_rx.recv_timeout(Duration::from_millis(25)) {
            Ok(r) => r,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = pool.sync_topology(&watch);
                let _ = pool.sweep_lane(FORWARD_POOL_LANE, CoreClock::wall_ms());
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };

        let _ = pool.sync_topology(&watch);
        let applied_before = view.applied_index().0;
        let res = forward_with_retries(
            local_node,
            &auth,
            &watch,
            &view,
            &pool,
            &mut key_tracker,
            req.preferred_leader,
            &req.sql,
            &req.params,
        );

        if res.is_ok() && mode == TopologyMode::Quorum {
            let deadline_ns =
                CoreClock::coarse_ns().saturating_add(FORWARD_APPLY_WAIT_MS * 1_000_000);
            while view.applied_index().0 <= applied_before
                && CoreClock::coarse_ns() < deadline_ns
                && !shutdown.load(Ordering::Acquire)
            {
                std::thread::sleep(Duration::from_millis(2));
            }
        }

        let _ = reply_tx.send(ForwardedReply {
            worker_id: req.worker_id,
            reply: WriteReply {
                handle: req.handle,
                meta: req.meta,
                conn_tx: None,
                tx_still_pending: false,
                result: res,
            },
        });
        writer_wake.notify_always();
    }
}

#[allow(clippy::too_many_arguments)]
fn forward_with_retries(
    local_node: NodeId,
    auth: &AuthMode,
    watch: &TopologyWatch,
    view: &LocalRaftView,
    pool: &ZenonPoolManager<NativeForwardConn>,
    key_tracker: &mut LeaderKeyTracker,
    preferred_leader: Option<(NodeId, SocketAddr)>,
    sql: &str,
    params: &[Value],
) -> Result<ExecResult> {
    let deadline_ns = CoreClock::coarse_ns().saturating_add(FORWARD_LEADER_WAIT_MS * 1_000_000);
    let mut last_err = ZenonError::TxConflict("no raft leader available for forwarding".into());

    for attempt in 0..4usize {
        let _ = pool.sync_topology(watch);
        let target = if attempt == 0 {
            preferred_leader
                .filter(|(id, _)| *id != local_node)
                .or_else(|| resolve_leader_target(local_node, watch, view))
        } else {
            resolve_leader_target(local_node, watch, view)
        };

        let Some((leader_id, addr)) = target else {
            if CoreClock::coarse_ns() >= deadline_ns {
                return Err(last_err);
            }
            std::thread::sleep(Duration::from_millis(25));
            continue;
        };

        let snap_epoch = watch.current().epoch.0;
        let key = key_tracker.key_for(pool, leader_id, snap_epoch);
        let now_ms = CoreClock::wall_ms();

        let acquired = match pool.acquire_tx(FORWARD_POOL_LANE, &key, now_ms)? {
            Some(lease) if lease.addr == addr => Some(lease),
            Some(mut stale) => {
                stale.healthy = false;
                stale.mark_poisoned();
                drop(stale);
                None
            }
            None => None,
        };

        let mut lease = match acquired {
            Some(l) => l,
            None => match connect_native_leader(addr, auth) {
                Ok(stream) => {
                    let conn = NativeForwardConn {
                        addr,
                        stream,
                        next_stream_id: 1,
                        healthy: true,
                        tx_clean: true,
                        created_ms: now_ms,
                        last_used_ms: now_ms,
                    };
                    pool.wrap_tx(FORWARD_POOL_LANE, key, conn, now_ms)?
                }
                Err(e) => {
                    last_err = e;
                    if CoreClock::coarse_ns() >= deadline_ns {
                        return Err(last_err);
                    }
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }
            },
        };

        lease.mark_in_tx();
        let sid = lease.next_stream_id;
        lease.next_stream_id = if sid == u32::MAX { 1 } else { sid + 1 };
        match execute_forwarded_native(&mut lease.stream, sid, sql, params) {
            Ok(exec) => {
                lease.mark_tx_clean();
                lease.set_release_time_ms(CoreClock::wall_ms());
                return Ok(exec);
            }
            Err(e @ (ZenonError::Io(_) | ZenonError::WireProtocol(_))) => {
                lease.healthy = false;
                lease.mark_poisoned();
                drop(lease);
                last_err = e;
                if CoreClock::coarse_ns() >= deadline_ns {
                    return Err(last_err);
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                lease.mark_tx_clean();
                lease.set_release_time_ms(CoreClock::wall_ms());
                return Err(e);
            }
        }
    }

    Err(last_err)
}

fn resolve_leader_target(
    local_node: NodeId,
    watch: &TopologyWatch,
    view: &LocalRaftView,
) -> Option<(NodeId, SocketAddr)> {
    let snap = watch.current();
    let leader = view
        .leader_id()
        .or_else(|| snap.tablet(DATA_TABLET_ID).and_then(|t| t.leader))?;
    if leader == local_node {
        return None;
    }
    let addr = snap
        .node(leader)
        .and_then(|n| n.client_addr.parse::<SocketAddr>().ok())?;
    Some((leader, addr))
}

fn write_znw1_fwd(
    stream: &mut TcpStream,
    stream_id: u32,
    op: NativeOp,
    payload: &[u8],
) -> Result<()> {
    let hdr = NativeFrameHeader {
        magic: ZNW1_MAGIC,
        stream_id,
        ns_id: FORWARD_POOL_TENANT_ID,
        op: op as u8,
        flags: NativeFlags::EOS | NativeFlags::CRC32C,
        bucket_id: 0,
        tx_id: 0,
        payload_len: payload.len() as u32,
        crc32c: 0,
    };
    let mut frame = vec![0u8; ZNW1_HEADER_SIZE + payload.len()];
    let n = encode_znw1_frame(&hdr, payload, &mut frame)?;
    stream.write_all(&frame[..n])?;
    stream.flush()?;
    Ok(())
}

fn read_znw1_fwd(stream: &mut TcpStream) -> Result<(NativeFrameHeader, Vec<u8>)> {
    loop {
        let mut hdr_buf = [0u8; ZNW1_HEADER_SIZE];
        stream.read_exact(&mut hdr_buf)?;
        let hdr = decode_znw1_header_asm(&hdr_buf)
            .ok_or_else(|| ZenonError::WireProtocol("invalid ZNW1 forward header".into()))?;
        let frame_len = ZNW1_HEADER_SIZE + (hdr.payload_len as usize);
        if frame_len > ZNW1_MAX_FRAME_BYTES {
            return Err(ZenonError::WireProtocol(
                "ZNW1 forward frame exceeds limit".into(),
            ));
        }
        let mut frame = vec![0u8; frame_len];
        frame[..ZNW1_HEADER_SIZE].copy_from_slice(&hdr_buf);
        if hdr.payload_len > 0 {
            stream.read_exact(&mut frame[ZNW1_HEADER_SIZE..])?;
        }
        let (validated, payload) = decode_znw1_frame(&frame)?;
        if validated.op == NativeOp::TopologyHint as u8 && validated.stream_id == 0 {
            continue;
        }
        return Ok((validated, payload.to_vec()));
    }
}

fn map_fwd_error(payload: &[u8]) -> ZenonError {
    match ErrorRespPayload::decode(payload) {
        Ok(err) => {
            let code = std::str::from_utf8(&err.sqlstate).unwrap_or("XX000");
            error_from_sqlstate(code, err.message)
        }
        Err(e) => e,
    }
}

fn connect_native_leader(addr: SocketAddr, auth: &AuthMode) -> Result<TcpStream> {
    let mut stream = TcpStream::connect_timeout(&addr, FORWARD_CONNECT_TIMEOUT)?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(FORWARD_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(FORWARD_IO_TIMEOUT))?;

    let (user, cleartext_pw, scram_pw) = match auth {
        AuthMode::Trust => ("zenon", None, None),
        AuthMode::Cleartext { user, password } => (user.as_str(), Some(password.as_str()), None),
        AuthMode::ScramSha256 { user, .. } => (user.as_str(), None, None),
        AuthMode::Identity { root_password } => ("root", None, Some(root_password.as_str())),
    };

    let hello = HelloReq {
        client_version: 1,
        capabilities: 0x0000_0007,
        user: user.to_owned(),
        ns_name: String::new(),
    };
    let mut hello_buf = Vec::with_capacity(64);
    hello.encode(&mut hello_buf)?;
    write_znw1_fwd(&mut stream, 0, NativeOp::Hello, &hello_buf)?;

    let (hdr, payload) = read_znw1_fwd(&mut stream)?;
    if hdr.op == NativeOp::ErrorResp as u8 {
        return Err(map_fwd_error(&payload));
    }
    let ack = HelloAck::decode(&payload)?;

    match ack.auth_required {
        AUTH_REQUIRED_NONE | AUTH_REQUIRED_CERT_IDENTITY => Ok(stream),
        AUTH_REQUIRED_PASSWORD => {
            let pw = cleartext_pw.unwrap_or("");
            write_znw1_fwd(&mut stream, 0, NativeOp::AuthPassword, pw.as_bytes())?;
            let (ahdr, apayload) = read_znw1_fwd(&mut stream)?;
            if ahdr.op == NativeOp::ErrorResp as u8 {
                return Err(map_fwd_error(&apayload));
            }
            Ok(stream)
        }
        AUTH_REQUIRED_SCRAM => {
            let pw = scram_pw.ok_or_else(|| {
                ZenonError::AuthFailed(
                    "missing SCRAM password for internal leader forwarding".into(),
                )
            })?;
            let (mut scram, init_payload) = ScramClient::start(pw)?;
            write_znw1_fwd(&mut stream, 0, NativeOp::AuthScramStart, &init_payload)?;

            let (h1, p1) = read_znw1_fwd(&mut stream)?;
            if h1.op == NativeOp::ErrorResp as u8 {
                return Err(map_fwd_error(&p1));
            }
            let srv_first = std::str::from_utf8(&p1).map_err(|_| {
                ZenonError::AuthFailed("invalid UTF-8 in SCRAM server-first".into())
            })?;
            let client_final = scram.handle_server_first(srv_first)?;
            write_znw1_fwd(&mut stream, 0, NativeOp::AuthScramContinue, &client_final)?;

            let (h2, p2) = read_znw1_fwd(&mut stream)?;
            if h2.op == NativeOp::ErrorResp as u8 {
                return Err(map_fwd_error(&p2));
            }
            if h2.op == NativeOp::OkAck as u8
                && let Ok(ok_ack) = OkAckPayload::decode(&p2)
                && ok_ack.tag.starts_with("v=")
            {
                scram.verify_server_final(&ok_ack.tag)?;
            }
            Ok(stream)
        }
        _ => Err(ZenonError::AuthFailed(
            "unsupported auth mode for internal leader forwarding".into(),
        )),
    }
}

fn value_to_wire(val: &Value) -> WireValue {
    match val {
        Value::Null => WireValue::Null,
        Value::Bool(b) => WireValue::Bool(*b),
        Value::Int32(v) => WireValue::Int64(i64::from(*v)),
        Value::Int64(v) => WireValue::Int64(*v),
        Value::Float64(v) => WireValue::Float64(*v),
        Value::Text(s) => WireValue::Text(s.clone()),
        Value::Bytes(b) => WireValue::Bytes(b.clone()),
        Value::Timestamp(t) => WireValue::Timestamp(*t),
        Value::Uuid(u) => WireValue::Uuid(*u),
        Value::Ulid(u) => WireValue::Ulid(*u),
        Value::Jsonb(j) => WireValue::Bytes(j.clone()),
    }
}

fn wire_to_value(val: WireValue) -> Value {
    match val {
        WireValue::Null => Value::Null,
        WireValue::Bool(b) => Value::Bool(b),
        WireValue::Int64(v) => Value::Int64(v),
        WireValue::Float64(v) => Value::Float64(v),
        WireValue::Text(s) => Value::Text(s),
        WireValue::Bytes(b) => Value::Bytes(b),
        WireValue::Timestamp(t) => Value::Timestamp(t),
        WireValue::Uuid(u) => Value::Uuid(u),
        WireValue::Ulid(u) => Value::Ulid(u),
    }
}

fn wire_col_type_to_core(t: WireColType) -> ColType {
    match t {
        WireColType::Bool => ColType::Bool,
        WireColType::Int64 => ColType::Int64,
        WireColType::Float64 => ColType::Float64,
        WireColType::Text | WireColType::Null => ColType::Text,
        WireColType::Bytes => ColType::Bytes,
        WireColType::Timestamp => ColType::Timestamp,
        WireColType::Uuid => ColType::Uuid,
        WireColType::Ulid => ColType::Ulid,
    }
}

fn execute_forwarded_native(
    stream: &mut TcpStream,
    stream_id: u32,
    sql: &str,
    params: &[Value],
) -> Result<ExecResult> {
    if params.is_empty() {
        write_znw1_fwd(stream, stream_id, NativeOp::Query, sql.as_bytes())?;
    } else {
        let req = PrepareReq {
            sql: sql.to_owned(),
        };
        let mut pbuf = Vec::with_capacity(sql.len() + 8);
        req.encode(&mut pbuf)?;
        write_znw1_fwd(stream, stream_id, NativeOp::Prepare, &pbuf)?;
        let (phdr, ppayload) = read_znw1_fwd(stream)?;
        if phdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_fwd_error(&ppayload));
        }
        let prep_ack = PrepareAck::decode(&ppayload)?;

        let wire_params: Vec<WireValue> = params.iter().map(value_to_wire).collect();
        let mut ebuf = Vec::with_capacity(64);
        ebuf.extend_from_slice(&prep_ack.stmt_id.to_le_bytes());
        encode_params(&wire_params, &mut ebuf)?;
        write_znw1_fwd(stream, stream_id, NativeOp::ExecPrepared, &ebuf)?;
    }

    let mut wire_cols: Vec<WireColDesc> = Vec::new();
    let mut rows: Vec<Vec<Value>> = Vec::new();
    let mut rows_affected = 0u64;
    let mut command_tag = String::new();

    loop {
        let (hdr, payload) = read_znw1_fwd(stream)?;
        if hdr.op == NativeOp::ErrorResp as u8 {
            return Err(map_fwd_error(&payload));
        }
        if hdr.op == NativeOp::OkAck as u8 {
            if !payload.is_empty() {
                let ack = OkAckPayload::decode(&payload)?;
                rows_affected = ack.rows_affected;
                command_tag = ack.tag;
            }
            break;
        }
        if hdr.op == NativeOp::ChunkData as u8 {
            let hint = if wire_cols.is_empty() {
                None
            } else {
                Some(wire_cols.as_slice())
            };
            let (cols, chunk_rows) = if (hdr.flags & NativeFlags::COLUMNAR) != 0 {
                decode_columnar_chunk(&payload, hint)?
            } else {
                decode_row_chunk(&payload, hint)?
            };
            if wire_cols.is_empty() && !cols.is_empty() {
                wire_cols = cols;
            }
            for r in chunk_rows {
                rows.push(r.into_iter().map(wire_to_value).collect());
            }
            if (hdr.flags & NativeFlags::EOS) != 0 {
                rows_affected = rows.len() as u64;
                command_tag = format!("SELECT {rows_affected}");
                break;
            }
            continue;
        }
        return Err(ZenonError::WireProtocol(format!(
            "unexpected op {} in forwarded ZNW1 reply",
            hdr.op
        )));
    }

    let columns: Vec<OutputCol> = wire_cols
        .into_iter()
        .map(|c| OutputCol {
            name: c.name,
            col_type: wire_col_type_to_core(c.col_type),
        })
        .collect();

    Ok(ExecResult {
        columns,
        rows,
        rows_affected,
        command_tag,
        batches_yielded: 0,
    })
}

fn error_from_sqlstate(code: &str, msg: String) -> ZenonError {
    match code {
        "23505" => ZenonError::DuplicateKey(msg),
        "40001" => ZenonError::TxConflict(msg),
        "42P01" => ZenonError::NotFound(msg),
        "28P01" | "42501" => ZenonError::AuthFailed(msg),
        "57014" => ZenonError::Timeout(msg),
        _ => ZenonError::InvalidSql(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_peers_and_mode() {
        assert_eq!(
            parse_topology_mode("standalone").unwrap(),
            TopologyMode::Standalone
        );
        assert_eq!(parse_topology_mode("quorum").unwrap(), TopologyMode::Quorum);
        assert_eq!(
            parse_topology_mode("local_async").unwrap(),
            TopologyMode::LocalAsync
        );
        assert!(parse_topology_mode("bad").is_err());

        let specs = parse_peer_specs(
            "1=127.0.0.1:7432:127.0.0.1:5432:voter,2=127.0.0.1:7433:127.0.0.1:5433:hot_standby,3=127.0.0.1:7434:127.0.0.1:5434:learner",
        )
        .unwrap();
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].node_id, NodeId(1));
        assert_eq!(specs[0].role, ReplicaRole::Voter);
        assert_eq!(specs[1].node_id, NodeId(2));
        assert_eq!(specs[1].role, ReplicaRole::HotStandby);
        assert_eq!(specs[2].node_id, NodeId(3));
        assert_eq!(specs[2].role, ReplicaRole::Learner);
    }
}
