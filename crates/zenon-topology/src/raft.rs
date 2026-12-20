use hashbrown::HashMap;
use serde::{Deserialize, Serialize};
use zenon_core::StorageEnv;
use zenon_core::{Lsn, PAGE_SIZE, RaftTerm, Result, TabletId, TxId, ZenonError};
use zenon_storage::ColdPaxPage;
use zenon_wal::{CoreWal, WalRecord, WalRecordKind};

use crate::mode::{NodeId, ReplicaDesc, ReplicaRole, TopologyMode};

const WAL_TAG_DATA: u8 = 1;
const WAL_TAG_CONF: u8 = 2;
const WAL_TAG_NOOP: u8 = 3;
const WAL_TAG_HARD_STATE: u8 = 4;
const HARD_STATE_TABLET_BIT: u64 = 1u64 << 63;
const HARD_STATE_PAYLOAD_LEN: usize = 22;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaftConfig {
    pub heartbeat_interval_ns: u64,
    pub election_timeout_ns: u64,
    pub standby_election_timeout_ns: u64,
    pub lease_duration_ns: u64,
    pub max_clock_skew_ns: u64,
    pub quiescent_idle_ticks: u32,
    pub max_inflight_msgs: usize,
}

impl Default for RaftConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval_ns: 50_000_000,
            election_timeout_ns: 300_000_000,
            standby_election_timeout_ns: 150_000_000,
            lease_duration_ns: 120_000_000,
            max_clock_skew_ns: 10_000_000,
            quiescent_idle_ticks: 10,
            max_inflight_msgs: 64,
        }
    }
}

impl RaftConfig {
    pub fn validate(&self) -> Result<()> {
        if self.heartbeat_interval_ns == 0 {
            return Err(ZenonError::InvalidArg(
                "heartbeat_interval_ns must be > 0".into(),
            ));
        }
        if self.standby_election_timeout_ns <= self.heartbeat_interval_ns {
            return Err(ZenonError::InvalidArg(
                "standby_election_timeout_ns must be > heartbeat_interval_ns".into(),
            ));
        }
        if self.election_timeout_ns <= self.standby_election_timeout_ns {
            return Err(ZenonError::InvalidArg(
                "election_timeout_ns must be > standby_election_timeout_ns".into(),
            ));
        }
        if self.lease_duration_ns <= self.max_clock_skew_ns {
            return Err(ZenonError::InvalidArg(
                "lease_duration_ns must be > max_clock_skew_ns".into(),
            ));
        }
        if self.max_inflight_msgs == 0 {
            return Err(ZenonError::InvalidArg(
                "max_inflight_msgs must be > 0".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RaftRole {
    Follower,
    PreCandidate,
    Candidate,
    Leader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActivityState {
    Active,
    Quiescent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfChangeOp {
    AddLearner(ReplicaDesc),
    PromoteVoter(NodeId),
    DemoteLearner(NodeId),
    RemoveReplica(NodeId),
    SetHotStandby(Option<NodeId>),
    TransferLeader(NodeId),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryPayload {
    Data(Vec<u8>),
    ConfChange(ConfChangeOp),
    Noop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub term: RaftTerm,
    pub index: Lsn,
    pub payload: EntryPayload,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatEntry {
    pub tablet_id: TabletId,
    pub term: RaftTerm,
    pub leader_commit: Lsn,
    pub read_seq: u64,
    pub quiescent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoalescedHeartbeat {
    pub from_node: NodeId,
    pub entries: Vec<HeartbeatEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatAckEntry {
    pub tablet_id: TabletId,
    pub term: RaftTerm,
    pub match_index: Lsn,
    pub read_seq: u64,
    pub success: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoalescedHeartbeatAck {
    pub from_node: NodeId,
    pub entries: Vec<HeartbeatAckEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RaftMessage {
    PreVoteReq {
        tablet_id: TabletId,
        next_term: RaftTerm,
        candidate_id: NodeId,
        last_log_index: Lsn,
        last_log_term: RaftTerm,
    },
    PreVoteResp {
        tablet_id: TabletId,
        term: RaftTerm,
        voter_id: NodeId,
        granted: bool,
    },
    VoteReq {
        tablet_id: TabletId,
        term: RaftTerm,
        candidate_id: NodeId,
        last_log_index: Lsn,
        last_log_term: RaftTerm,
        from_transfer: bool,
    },
    VoteResp {
        tablet_id: TabletId,
        term: RaftTerm,
        voter_id: NodeId,
        granted: bool,
    },
    AppendEntries {
        tablet_id: TabletId,
        term: RaftTerm,
        leader_id: NodeId,
        prev_log_index: Lsn,
        prev_log_term: RaftTerm,
        entries: Vec<LogEntry>,
        leader_commit: Lsn,
        read_seq: u64,
    },
    AppendResp {
        tablet_id: TabletId,
        term: RaftTerm,
        follower_id: NodeId,
        match_index: Lsn,
        success: bool,
        reject_hint: Lsn,
        read_seq: u64,
    },
    CoalescedHeartbeat(CoalescedHeartbeat),
    CoalescedHeartbeatAck(CoalescedHeartbeatAck),
    TimeoutNow {
        tablet_id: TabletId,
        term: RaftTerm,
    },
    InstallSnapshot {
        tablet_id: TabletId,
        term: RaftTerm,
        leader_id: NodeId,
        last_included_index: Lsn,
        last_included_term: RaftTerm,
        pax_pages_bytes: Vec<u8>,
        hot_delta_bytes: Vec<u8>,
    },
    InstallSnapshotResp {
        tablet_id: TabletId,
        term: RaftTerm,
        follower_id: NodeId,
        last_included_index: Lsn,
        success: bool,
    },
    ReadIndexReq {
        tablet_id: TabletId,
        from_node: NodeId,
        req_id: u64,
    },
    ReadIndexResp {
        tablet_id: TabletId,
        req_id: u64,
        read_index: Lsn,
        valid_until_ns: u64,
        ok: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundMsg {
    pub to: NodeId,
    pub msg: RaftMessage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadIndexResult {
    pub tablet_id: TabletId,
    pub req_id: u64,
    pub read_index: Lsn,
    pub valid_until_ns: u64,
    pub ok: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct InstalledSnapshot {
    pub tablet_id: TabletId,
    pub last_included_index: Lsn,
    pub last_included_term: RaftTerm,
    pub pax_pages: Vec<ColdPaxPage>,
    pub hot_delta_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
struct PeerProgress {
    node_id: NodeId,
    next_index: Lsn,
    match_index: Lsn,
    inflight_msgs: usize,
    last_probe_seq: u64,
    last_probe_sent_ns: u64,
    acked_sent_ns: u64,
    acked_read_seq: u64,
}

#[derive(Debug, Clone, Copy)]
struct PendingReadIndex {
    req_id: u64,
    from_node: NodeId,
    read_index: Lsn,
    required_seq: u64,
}

pub struct TabletRaftGroup {
    pub tablet_id: TabletId,
    pub mode: TopologyMode,
    pub role: RaftRole,
    pub activity: ActivityState,
    pub current_term: RaftTerm,
    pub voted_for: Option<NodeId>,
    pub leader_id: Option<NodeId>,
    pub commit_index: Lsn,
    pub last_applied: Lsn,
    pub persisted_index: Lsn,
    pub persisted_term: RaftTerm,
    pub persisted_voted_for: Option<NodeId>,
    persisted_log_end: Lsn,
    log_truncated: bool,
    pub snapshot_index: Lsn,
    pub snapshot_term: RaftTerm,
    pub lease_deadline_ns: u64,
    pub committed_in_current_term: bool,
    pub last_leader_contact_ns: u64,
    pub last_heartbeat_ns: u64,
    pub recovered_at_ns: Option<u64>,
    pub idle_ticks: u32,
    pub voters: Vec<ReplicaDesc>,
    pub learners: Vec<ReplicaDesc>,
    pub joint_old_voters: Option<Vec<NodeId>>,
    pub joint_conf_index: Option<Lsn>,
    pub lead_transferee: Option<NodeId>,
    log: Vec<LogEntry>,
    peers: Vec<PeerProgress>,
    votes_granted: Vec<NodeId>,
    pre_votes_granted: Vec<NodeId>,
    next_read_seq: u64,
    pending_reads: Vec<PendingReadIndex>,
}

impl TabletRaftGroup {
    #[inline]
    pub fn last_log_index(&self) -> Lsn {
        self.log
            .last()
            .map(|e| e.index)
            .unwrap_or(self.snapshot_index)
    }

    #[inline]
    pub fn last_log_term(&self) -> RaftTerm {
        self.log
            .last()
            .map(|e| e.term)
            .unwrap_or(self.snapshot_term)
    }

    #[inline]
    pub fn term_at(&self, index: Lsn) -> Option<RaftTerm> {
        if index == self.snapshot_index {
            return Some(self.snapshot_term);
        }
        if index < self.snapshot_index {
            return None;
        }
        let offset = (index.0 - self.snapshot_index.0) as usize;
        if offset == 0 || offset > self.log.len() {
            return None;
        }
        Some(self.log[offset - 1].term)
    }

    #[inline]
    pub fn local_replica_role(&self, local_node: NodeId) -> Option<ReplicaRole> {
        if let Some(r) = self.voters.iter().find(|r| r.node_id == local_node) {
            return Some(r.role);
        }
        if let Some(r) = self.learners.iter().find(|r| r.node_id == local_node) {
            return Some(r.role);
        }
        None
    }

    #[inline]
    pub fn hot_standby(&self) -> Option<NodeId> {
        self.voters
            .iter()
            .find(|r| r.role == ReplicaRole::HotStandby)
            .map(|r| r.node_id)
    }

    #[inline]
    pub fn peer_match_index(&self, node_id: NodeId) -> Option<Lsn> {
        self.peers
            .iter()
            .find(|p| p.node_id == node_id)
            .map(|p| p.match_index)
    }

    fn election_timeout_for(&self, local_node: NodeId, cfg: &RaftConfig) -> u64 {
        match self.local_replica_role(local_node) {
            Some(ReplicaRole::HotStandby) => cfg.standby_election_timeout_ns,
            _ => {
                let hash = (local_node.0 as u64)
                    .wrapping_mul(2_654_435_761)
                    .wrapping_add(self.tablet_id.0.wrapping_mul(2_246_822_519));
                let jitter = hash % cfg.heartbeat_interval_ns.max(1);
                cfg.election_timeout_ns.saturating_add(jitter)
            }
        }
    }

    fn rebuild_peers(&mut self, local_node: NodeId) {
        let next_default = Lsn(self.last_log_index().0 + 1);
        let mut updated = Vec::with_capacity(self.voters.len() + self.learners.len());
        for r in self.voters.iter().chain(self.learners.iter()) {
            if r.node_id == local_node {
                continue;
            }
            if let Some(existing) = self.peers.iter().find(|p| p.node_id == r.node_id) {
                updated.push(*existing);
            } else {
                updated.push(PeerProgress {
                    node_id: r.node_id,
                    next_index: next_default,
                    match_index: Lsn(0),
                    inflight_msgs: 0,
                    last_probe_seq: 0,
                    last_probe_sent_ns: 0,
                    acked_sent_ns: 0,
                    acked_read_seq: 0,
                });
            }
        }
        if let Some(old_voters) = &self.joint_old_voters {
            for &id in old_voters {
                if id == local_node || updated.iter().any(|p| p.node_id == id) {
                    continue;
                }
                if let Some(existing) = self.peers.iter().find(|p| p.node_id == id) {
                    updated.push(*existing);
                } else {
                    updated.push(PeerProgress {
                        node_id: id,
                        next_index: next_default,
                        match_index: Lsn(0),
                        inflight_msgs: 0,
                        last_probe_seq: 0,
                        last_probe_sent_ns: 0,
                        acked_sent_ns: 0,
                        acked_read_seq: 0,
                    });
                }
            }
        }
        self.peers = updated;
    }

    fn apply_conf_change_membership(
        &mut self,
        op: &ConfChangeOp,
        entry_index: Lsn,
        local_node: NodeId,
    ) {
        match op {
            ConfChangeOp::AddLearner(desc) => {
                if !self.voters.iter().any(|r| r.node_id == desc.node_id)
                    && !self.learners.iter().any(|r| r.node_id == desc.node_id)
                {
                    let mut learner = *desc;
                    learner.role = ReplicaRole::Learner;
                    self.learners.push(learner);
                }
            }
            ConfChangeOp::PromoteVoter(node_id) => {
                if let Some(pos) = self.learners.iter().position(|r| r.node_id == *node_id) {
                    let old_ids: Vec<NodeId> = self.voters.iter().map(|r| r.node_id).collect();
                    let mut promoted = self.learners.remove(pos);
                    promoted.role = ReplicaRole::Voter;
                    self.voters.push(promoted);
                    self.joint_old_voters = Some(old_ids);
                    self.joint_conf_index = Some(entry_index);
                }
            }
            ConfChangeOp::DemoteLearner(node_id) => {
                if let Some(pos) = self.voters.iter().position(|r| r.node_id == *node_id) {
                    let old_ids: Vec<NodeId> = self.voters.iter().map(|r| r.node_id).collect();
                    let mut demoted = self.voters.remove(pos);
                    demoted.role = ReplicaRole::Learner;
                    self.learners.push(demoted);
                    self.joint_old_voters = Some(old_ids);
                    self.joint_conf_index = Some(entry_index);
                }
            }
            ConfChangeOp::RemoveReplica(node_id) => {
                if let Some(pos) = self.learners.iter().position(|r| r.node_id == *node_id) {
                    self.learners.remove(pos);
                } else if let Some(pos) = self.voters.iter().position(|r| r.node_id == *node_id) {
                    let old_ids: Vec<NodeId> = self.voters.iter().map(|r| r.node_id).collect();
                    self.voters.remove(pos);
                    self.joint_old_voters = Some(old_ids);
                    self.joint_conf_index = Some(entry_index);
                }
            }
            ConfChangeOp::SetHotStandby(target) => {
                for r in &mut self.voters {
                    r.role = if Some(r.node_id) == *target {
                        ReplicaRole::HotStandby
                    } else {
                        ReplicaRole::Voter
                    };
                }
            }
            ConfChangeOp::TransferLeader(_) => {}
        }
        self.rebuild_peers(local_node);
    }

    fn maybe_finalize_joint_config(&mut self) -> bool {
        if let Some(conf_idx) = self.joint_conf_index
            && self.commit_index >= conf_idx
        {
            self.joint_old_voters = None;
            self.joint_conf_index = None;
            return true;
        }
        false
    }

    fn has_voter_quorum(&self, granted: &[NodeId]) -> bool {
        let new_quorum = (self.voters.len() / 2) + 1;
        let new_count = self
            .voters
            .iter()
            .filter(|r| granted.contains(&r.node_id))
            .count();
        if new_count < new_quorum {
            return false;
        }
        if let Some(old) = &self.joint_old_voters {
            let old_quorum = (old.len() / 2) + 1;
            let old_count = old.iter().filter(|id| granted.contains(id)).count();
            return old_count >= old_quorum;
        }
        true
    }

    fn quorum_value<F>(&self, local_node: NodeId, local_val: u64, peer_val: F) -> u64
    where
        F: Fn(&PeerProgress) -> u64,
    {
        let eval_set = |ids: &[NodeId]| -> u64 {
            if ids.is_empty() {
                return local_val;
            }
            let mut vals = Vec::with_capacity(ids.len());
            for &id in ids {
                if id == local_node {
                    vals.push(local_val);
                } else if let Some(p) = self.peers.iter().find(|p| p.node_id == id) {
                    vals.push(peer_val(p));
                } else {
                    vals.push(0);
                }
            }
            vals.sort_unstable_by(|a, b| b.cmp(a));
            vals[vals.len() / 2]
        };

        let new_ids: Vec<NodeId> = self.voters.iter().map(|r| r.node_id).collect();
        let new_q = eval_set(&new_ids);
        if let Some(old_ids) = &self.joint_old_voters {
            new_q.min(eval_set(old_ids))
        } else {
            new_q
        }
    }

    fn is_all_synced(&self) -> bool {
        let last = self.last_log_index();
        self.commit_index == last
            && self.pending_reads.is_empty()
            && self.joint_old_voters.is_none()
            && self.lead_transferee.is_none()
            && self.peers.iter().all(|p| p.match_index == last)
    }

    fn wake(&mut self, now_ns: u64) {
        if self.activity == ActivityState::Quiescent {
            self.activity = ActivityState::Active;
            self.last_leader_contact_ns = now_ns;
        }
        self.idle_ticks = 0;
    }

    fn become_follower(&mut self, term: RaftTerm, leader_id: Option<NodeId>, now_ns: u64) {
        if term > self.current_term {
            self.current_term = term;
            self.voted_for = None;
        }
        self.role = RaftRole::Follower;
        self.leader_id = leader_id;
        self.lease_deadline_ns = 0;
        self.committed_in_current_term = false;
        self.lead_transferee = None;
        self.votes_granted.clear();
        self.pre_votes_granted.clear();
        self.pending_reads.clear();
        if leader_id.is_some() {
            self.last_leader_contact_ns = now_ns;
        }
    }
}

pub struct MultiRaftCore {
    pub local_node: NodeId,
    pub config: RaftConfig,
    tablets: HashMap<TabletId, TabletRaftGroup>,
    outbox: Vec<OutboundMsg>,
    completed_reads: Vec<ReadIndexResult>,
    installed_snapshots: Vec<InstalledSnapshot>,
    hb_scratch: HashMap<NodeId, Vec<HeartbeatEntry>>,
}

impl MultiRaftCore {
    pub fn new(local_node: NodeId, config: RaftConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            local_node,
            config,
            tablets: HashMap::new(),
            outbox: Vec::with_capacity(64),
            completed_reads: Vec::new(),
            installed_snapshots: Vec::new(),
            hb_scratch: HashMap::new(),
        })
    }

    pub fn register_tablet(
        &mut self,
        tablet_id: TabletId,
        mode: TopologyMode,
        replicas: Vec<ReplicaDesc>,
        initial_leader: Option<NodeId>,
        now_ns: u64,
    ) -> Result<()> {
        if self.tablets.contains_key(&tablet_id) {
            return Err(ZenonError::DuplicateKey(format!(
                "tablet {:?} already registered",
                tablet_id
            )));
        }
        let mut voters = Vec::new();
        let mut learners = Vec::new();
        for r in replicas {
            if r.role.is_voter() {
                voters.push(r);
            } else {
                learners.push(r);
            }
        }
        let auto_leader = match mode {
            TopologyMode::Standalone => true,
            TopologyMode::LocalAsync => voters.iter().any(|r| r.node_id == self.local_node),
            TopologyMode::Quorum => initial_leader == Some(self.local_node),
        };
        let (role, current_term, leader_id, lease_deadline_ns) = if auto_leader {
            let lease = if mode == TopologyMode::Quorum && voters.len() > 1 {
                now_ns.saturating_add(
                    self.config
                        .lease_duration_ns
                        .saturating_sub(self.config.max_clock_skew_ns),
                )
            } else {
                u64::MAX
            };
            (RaftRole::Leader, RaftTerm(1), Some(self.local_node), lease)
        } else {
            (RaftRole::Follower, RaftTerm(0), initial_leader, 0)
        };

        let mut group = TabletRaftGroup {
            tablet_id,
            mode,
            role,
            activity: ActivityState::Active,
            current_term,
            voted_for: if auto_leader {
                Some(self.local_node)
            } else {
                None
            },
            leader_id,
            commit_index: Lsn(0),
            last_applied: Lsn(0),
            persisted_index: Lsn(0),
            persisted_term: RaftTerm(0),
            persisted_voted_for: None,
            persisted_log_end: Lsn(0),
            log_truncated: false,
            snapshot_index: Lsn(0),
            snapshot_term: RaftTerm(0),
            lease_deadline_ns,
            committed_in_current_term: auto_leader
                && (mode != TopologyMode::Quorum || voters.len() <= 1),
            last_leader_contact_ns: now_ns,
            last_heartbeat_ns: now_ns,
            recovered_at_ns: None,
            idle_ticks: 0,
            voters,
            learners,
            joint_old_voters: None,
            joint_conf_index: None,
            lead_transferee: None,
            log: Vec::new(),
            peers: Vec::new(),
            votes_granted: Vec::new(),
            pre_votes_granted: Vec::new(),
            next_read_seq: 0,
            pending_reads: Vec::new(),
        };
        group.rebuild_peers(self.local_node);
        self.tablets.insert(tablet_id, group);
        Ok(())
    }

    #[inline]
    pub fn tablet(&self, tablet_id: TabletId) -> Option<&TabletRaftGroup> {
        self.tablets.get(&tablet_id)
    }

    #[inline]
    pub fn tablet_mut(&mut self, tablet_id: TabletId) -> Option<&mut TabletRaftGroup> {
        self.tablets.get_mut(&tablet_id)
    }

    #[inline]
    pub fn drain_outbox(&mut self) -> Vec<OutboundMsg> {
        std::mem::take(&mut self.outbox)
    }

    #[inline]
    pub fn drain_completed_reads(&mut self) -> Vec<ReadIndexResult> {
        std::mem::take(&mut self.completed_reads)
    }

    #[inline]
    pub fn drain_installed_snapshots(&mut self) -> Vec<InstalledSnapshot> {
        std::mem::take(&mut self.installed_snapshots)
    }

    pub fn drain_committed(&mut self, tablet_id: TabletId) -> Vec<LogEntry> {
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return Vec::new();
        };
        if g.commit_index <= g.last_applied {
            return Vec::new();
        }
        let start_lsn = g.last_applied.0.max(g.snapshot_index.0) + 1;
        let end_lsn = g.commit_index.0;
        let mut out = Vec::new();
        for lsn in start_lsn..=end_lsn {
            let offset = (lsn - g.snapshot_index.0) as usize;
            if offset >= 1 && offset <= g.log.len() {
                out.push(g.log[offset - 1].clone());
            }
        }
        g.last_applied = g.commit_index;
        out
    }

    pub fn wake_tablet(&mut self, tablet_id: TabletId, now_ns: u64) {
        if let Some(g) = self.tablets.get_mut(&tablet_id) {
            g.wake(now_ns);
        }
    }

    pub fn mark_recovered(&mut self, tablet_id: TabletId, now_ns: u64) {
        if let Some(g) = self.tablets.get_mut(&tablet_id) {
            g.recovered_at_ns = Some(now_ns);
            g.last_leader_contact_ns = g.last_leader_contact_ns.max(now_ns);
        }
    }

    #[inline(never)]
    pub fn is_lease_valid(&self, tablet_id: TabletId, now_ns: u64) -> bool {
        let Some(g) = self.tablets.get(&tablet_id) else {
            return false;
        };
        if g.role != RaftRole::Leader || g.lead_transferee.is_some() {
            return false;
        }
        if g.mode != TopologyMode::Quorum || g.voters.len() <= 1 {
            return true;
        }
        g.committed_in_current_term && now_ns <= g.lease_deadline_ns
    }

    #[inline]
    pub fn is_within_staleness(
        &self,
        tablet_id: TabletId,
        now_ns: u64,
        max_staleness_ns: u64,
    ) -> bool {
        let Some(g) = self.tablets.get(&tablet_id) else {
            return false;
        };
        if g.role == RaftRole::Leader {
            return self.is_lease_valid(tablet_id, now_ns);
        }
        g.last_leader_contact_ns > 0
            && now_ns.saturating_sub(g.last_leader_contact_ns) <= max_staleness_ns
    }

    pub fn propose(
        &mut self,
        tablet_id: TabletId,
        payload: Vec<u8>,
        now_ns: u64,
    ) -> Result<(RaftTerm, Lsn)> {
        self.propose_entry(tablet_id, EntryPayload::Data(payload), now_ns)
    }

    pub fn propose_conf_change(
        &mut self,
        tablet_id: TabletId,
        op: ConfChangeOp,
        now_ns: u64,
    ) -> Result<(RaftTerm, Lsn)> {
        if let ConfChangeOp::TransferLeader(target) = op {
            self.initiate_transfer_leader(tablet_id, target, now_ns)?;
            let g = self
                .tablets
                .get(&tablet_id)
                .ok_or_else(|| ZenonError::NotFound("tablet not found".into()))?;
            return Ok((g.current_term, g.last_log_index()));
        }
        let local_node = self.local_node;
        let (term, idx, should_replicate) = {
            let g = self
                .tablets
                .get_mut(&tablet_id)
                .ok_or_else(|| ZenonError::NotFound("tablet not found".into()))?;
            if g.role != RaftRole::Leader {
                return Err(ZenonError::TxConflict("not raft leader".into()));
            }
            if g.lead_transferee.is_some() {
                return Err(ZenonError::TxConflict("leader transfer in progress".into()));
            }
            let changes_voters = matches!(
                op,
                ConfChangeOp::PromoteVoter(_)
                    | ConfChangeOp::DemoteLearner(_)
                    | ConfChangeOp::RemoveReplica(_)
            );
            if changes_voters && g.joint_old_voters.is_some() {
                return Err(ZenonError::TxConflict(
                    "joint consensus change already in progress".into(),
                ));
            }
            g.wake(now_ns);
            let term = g.current_term;
            let idx = Lsn(g.last_log_index().0 + 1);
            g.log.push(LogEntry {
                term,
                index: idx,
                payload: EntryPayload::ConfChange(op.clone()),
            });
            g.apply_conf_change_membership(&op, idx, local_node);

            let instant_commit = match g.mode {
                TopologyMode::Standalone | TopologyMode::LocalAsync => true,
                TopologyMode::Quorum => g.voters.len() <= 1 && g.joint_old_voters.is_none(),
            };
            if instant_commit {
                g.commit_index = idx;
                g.maybe_finalize_joint_config();
            }
            let should_replicate = g.mode != TopologyMode::Standalone && !g.peers.is_empty();
            (term, idx, should_replicate)
        };
        if should_replicate {
            self.replicate_all_peers(tablet_id, now_ns);
        }
        Ok((term, idx))
    }

    pub fn initiate_transfer_leader(
        &mut self,
        tablet_id: TabletId,
        target: NodeId,
        now_ns: u64,
    ) -> Result<()> {
        let g = self
            .tablets
            .get_mut(&tablet_id)
            .ok_or_else(|| ZenonError::NotFound("tablet not found".into()))?;
        if g.role != RaftRole::Leader {
            return Err(ZenonError::TxConflict("not raft leader".into()));
        }
        if !g.voters.iter().any(|r| r.node_id == target) {
            return Err(ZenonError::InvalidArg(
                "transfer target must be a voter".into(),
            ));
        }
        if target == self.local_node {
            return Ok(());
        }
        g.wake(now_ns);
        g.lease_deadline_ns = 0;
        g.lead_transferee = Some(target);
        let caught_up = g
            .peers
            .iter()
            .find(|p| p.node_id == target)
            .is_some_and(|p| p.match_index == g.last_log_index());
        let term = g.current_term;
        if caught_up {
            g.become_follower(term, None, now_ns);
            self.outbox.push(OutboundMsg {
                to: target,
                msg: RaftMessage::TimeoutNow { tablet_id, term },
            });
        } else {
            self.replicate_all_peers(tablet_id, now_ns);
        }
        Ok(())
    }

    pub fn request_read_index(
        &mut self,
        tablet_id: TabletId,
        req_id: u64,
        now_ns: u64,
    ) -> Result<Option<Lsn>> {
        if self.is_lease_valid(tablet_id, now_ns) {
            let commit = self.tablets[&tablet_id].commit_index;
            return Ok(Some(commit));
        }
        let local_node = self.local_node;
        let g = self
            .tablets
            .get_mut(&tablet_id)
            .ok_or_else(|| ZenonError::NotFound("tablet not found".into()))?;
        g.wake(now_ns);
        if g.role == RaftRole::Leader {
            g.next_read_seq += 1;
            let seq = g.next_read_seq;
            g.pending_reads.push(PendingReadIndex {
                req_id,
                from_node: local_node,
                read_index: g.commit_index,
                required_seq: seq,
            });
            let hb_entry = HeartbeatEntry {
                tablet_id,
                term: g.current_term,
                leader_commit: g.commit_index,
                read_seq: seq,
                quiescent: false,
            };
            let peer_ids: Vec<NodeId> = g.peers.iter().map(|p| p.node_id).collect();
            for p in &mut g.peers {
                p.last_probe_seq = seq;
                p.last_probe_sent_ns = now_ns;
            }
            for peer in peer_ids {
                self.outbox.push(OutboundMsg {
                    to: peer,
                    msg: RaftMessage::CoalescedHeartbeat(CoalescedHeartbeat {
                        from_node: local_node,
                        entries: vec![hb_entry.clone()],
                    }),
                });
            }
            return Ok(None);
        }
        let Some(leader) = g.leader_id else {
            return Err(ZenonError::TxConflict("no known raft leader".into()));
        };
        self.outbox.push(OutboundMsg {
            to: leader,
            msg: RaftMessage::ReadIndexReq {
                tablet_id,
                from_node: local_node,
                req_id,
            },
        });
        Ok(None)
    }

    pub fn send_cold_pax_snapshot(
        &mut self,
        tablet_id: TabletId,
        target: NodeId,
        last_included_index: Lsn,
        last_included_term: RaftTerm,
        pax_pages: &[ColdPaxPage],
        hot_delta_bytes: Vec<u8>,
    ) -> Result<()> {
        let g = self
            .tablets
            .get(&tablet_id)
            .ok_or_else(|| ZenonError::NotFound("tablet not found".into()))?;
        if g.role != RaftRole::Leader {
            return Err(ZenonError::TxConflict("not raft leader".into()));
        }
        let pax_pages_bytes = pack_cold_pax_pages(tablet_id, last_included_index, pax_pages)?;
        let term = g.current_term;
        self.outbox.push(OutboundMsg {
            to: target,
            msg: RaftMessage::InstallSnapshot {
                tablet_id,
                term,
                leader_id: self.local_node,
                last_included_index,
                last_included_term,
                pax_pages_bytes,
                hot_delta_bytes,
            },
        });
        Ok(())
    }

    pub fn tick(&mut self, now_ns: u64) {
        self.hb_scratch.clear();
        let tablet_ids: Vec<TabletId> = self.tablets.keys().copied().collect();
        let cfg = self.config;
        let local_node = self.local_node;

        for tablet_id in tablet_ids {
            let Some(g) = self.tablets.get_mut(&tablet_id) else {
                continue;
            };
            if g.mode == TopologyMode::Standalone {
                continue;
            }
            if g.activity == ActivityState::Quiescent {
                continue;
            }

            match g.role {
                RaftRole::Leader => {
                    if now_ns.saturating_sub(g.last_heartbeat_ns) < cfg.heartbeat_interval_ns {
                        continue;
                    }
                    g.last_heartbeat_ns = now_ns;
                    let enter_quiescent = if g.is_all_synced() && cfg.quiescent_idle_ticks > 0 {
                        g.idle_ticks = g.idle_ticks.saturating_add(1);
                        g.idle_ticks >= cfg.quiescent_idle_ticks
                    } else {
                        g.idle_ticks = 0;
                        false
                    };
                    g.next_read_seq += 1;
                    let seq = g.next_read_seq;
                    let entry = HeartbeatEntry {
                        tablet_id,
                        term: g.current_term,
                        leader_commit: g.commit_index,
                        read_seq: seq,
                        quiescent: enter_quiescent,
                    };
                    for p in &mut g.peers {
                        p.last_probe_seq = seq;
                        p.last_probe_sent_ns = now_ns;
                        self.hb_scratch
                            .entry(p.node_id)
                            .or_default()
                            .push(entry.clone());
                    }
                    if enter_quiescent {
                        g.activity = ActivityState::Quiescent;
                    }
                }
                RaftRole::Follower | RaftRole::PreCandidate | RaftRole::Candidate => {
                    if g.mode != TopologyMode::Quorum {
                        continue;
                    }
                    let is_voter = g
                        .local_replica_role(local_node)
                        .is_some_and(ReplicaRole::is_voter);
                    if !is_voter {
                        continue;
                    }
                    let timeout = g.election_timeout_for(local_node, &cfg);
                    if now_ns.saturating_sub(g.last_leader_contact_ns) >= timeout {
                        self.start_pre_vote(tablet_id, now_ns);
                    }
                }
            }
        }

        let mut peers_sorted: Vec<(NodeId, Vec<HeartbeatEntry>)> =
            self.hb_scratch.drain().collect();
        peers_sorted.sort_unstable_by_key(|(id, _)| *id);
        for (peer, entries) in peers_sorted {
            if !entries.is_empty() {
                self.outbox.push(OutboundMsg {
                    to: peer,
                    msg: RaftMessage::CoalescedHeartbeat(CoalescedHeartbeat {
                        from_node: local_node,
                        entries,
                    }),
                });
            }
        }
    }

    pub fn step(&mut self, now_ns: u64, from: NodeId, msg: RaftMessage) {
        match msg {
            RaftMessage::PreVoteReq {
                tablet_id,
                next_term,
                candidate_id,
                last_log_index,
                last_log_term,
            } => self.on_pre_vote_req(
                tablet_id,
                next_term,
                candidate_id,
                last_log_index,
                last_log_term,
                now_ns,
            ),
            RaftMessage::PreVoteResp {
                tablet_id,
                term,
                voter_id,
                granted,
            } => self.on_pre_vote_resp(tablet_id, term, voter_id, granted, now_ns),
            RaftMessage::VoteReq {
                tablet_id,
                term,
                candidate_id,
                last_log_index,
                last_log_term,
                from_transfer,
            } => self.on_vote_req(
                tablet_id,
                term,
                candidate_id,
                last_log_index,
                last_log_term,
                from_transfer,
                now_ns,
            ),
            RaftMessage::VoteResp {
                tablet_id,
                term,
                voter_id,
                granted,
            } => self.on_vote_resp(tablet_id, term, voter_id, granted, now_ns),
            RaftMessage::AppendEntries {
                tablet_id,
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
                read_seq,
            } => self.on_append_entries(
                tablet_id,
                term,
                leader_id,
                prev_log_index,
                prev_log_term,
                entries,
                leader_commit,
                read_seq,
                now_ns,
            ),
            RaftMessage::AppendResp {
                tablet_id,
                term,
                follower_id,
                match_index,
                success,
                reject_hint,
                read_seq,
            } => self.on_append_resp(
                tablet_id,
                term,
                follower_id,
                match_index,
                success,
                reject_hint,
                read_seq,
                now_ns,
            ),
            RaftMessage::CoalescedHeartbeat(hb) => self.on_coalesced_heartbeat(hb, now_ns),
            RaftMessage::CoalescedHeartbeatAck(ack) => self.on_coalesced_heartbeat_ack(ack, now_ns),
            RaftMessage::TimeoutNow { tablet_id, term } => {
                self.on_timeout_now(tablet_id, term, from, now_ns)
            }
            RaftMessage::InstallSnapshot {
                tablet_id,
                term,
                leader_id,
                last_included_index,
                last_included_term,
                pax_pages_bytes,
                hot_delta_bytes,
            } => self.on_install_snapshot(
                tablet_id,
                term,
                leader_id,
                last_included_index,
                last_included_term,
                pax_pages_bytes,
                hot_delta_bytes,
                now_ns,
            ),
            RaftMessage::InstallSnapshotResp {
                tablet_id,
                term,
                follower_id,
                last_included_index,
                success,
            } => self.on_install_snapshot_resp(
                tablet_id,
                term,
                follower_id,
                last_included_index,
                success,
                now_ns,
            ),
            RaftMessage::ReadIndexReq {
                tablet_id,
                from_node,
                req_id,
            } => self.on_read_index_req(tablet_id, from_node, req_id, now_ns),
            RaftMessage::ReadIndexResp {
                tablet_id,
                req_id,
                read_index,
                valid_until_ns,
                ok,
            } => {
                self.completed_reads.push(ReadIndexResult {
                    tablet_id,
                    req_id,
                    read_index,
                    valid_until_ns,
                    ok,
                });
            }
        }
    }

    pub fn persist_ready_entries<E: StorageEnv>(
        &mut self,
        wal: &mut CoreWal<E>,
        sync: bool,
    ) -> Result<usize> {
        let mut count = 0usize;
        for g in self.tablets.values_mut() {
            let start_lsn = g.persisted_index.0.max(g.snapshot_index.0) + 1;
            let last_lsn = g.last_log_index().0;
            let voted_tx = TxId(g.voted_for.map_or(0, |n| (n.0 as u64) + 1));

            if start_lsn <= last_lsn {
                for lsn in start_lsn..=last_lsn {
                    let offset = (lsn - g.snapshot_index.0) as usize;
                    let entry = &g.log[offset - 1];
                    let (kind, payload) = encode_wal_entry(&entry.payload)?;
                    let rec = WalRecord {
                        kind,
                        tablet_id: g.tablet_id,
                        raft_term: entry.term,
                        tablet_lsn: entry.index,
                        tx_id: voted_tx,
                        payload,
                    };
                    wal.append_record(&rec);
                    count += 1;
                }
                g.persisted_index = Lsn(last_lsn);
            }

            let hard_state_dirty = g.current_term != g.persisted_term
                || g.voted_for != g.persisted_voted_for
                || g.log_truncated
                || Lsn(last_lsn) != g.persisted_log_end;
            if hard_state_dirty {
                let hs_rec = WalRecord {
                    kind: WalRecordKind::Checkpoint,
                    tablet_id: hard_state_tablet_id(g.tablet_id),
                    raft_term: g.current_term,
                    tablet_lsn: Lsn(1),
                    tx_id: voted_tx,
                    payload: encode_hard_state(g.current_term, g.voted_for, Lsn(last_lsn)),
                };
                wal.append_record(&hs_rec);
                g.persisted_term = g.current_term;
                g.persisted_voted_for = g.voted_for;
                g.persisted_log_end = Lsn(last_lsn);
                g.log_truncated = false;
                count += 1;
            }
        }
        if count > 0 {
            wal.flush_group_commit(sync)?;
        }
        Ok(count)
    }

    pub fn recover_raft_state<E: StorageEnv>(&mut self, wal: &mut CoreWal<E>) -> Result<usize> {
        let mut recovered = 0usize;
        let local_node = self.local_node;
        let env_now_ns = wal.env().now_ns();
        for g in self.tablets.values_mut() {
            let hs_records =
                wal.read_tablet_range(hard_state_tablet_id(g.tablet_id), Lsn(1), Lsn(1))?;
            let mut max_log_lsn = Lsn(u64::MAX);
            let mut had_persisted_state = false;

            if let Some(hs_rec) = hs_records.last() {
                let (term, voted_for, durable_log_end) = decode_hard_state(&hs_rec.payload)?;
                g.current_term = term;
                g.voted_for = voted_for;
                g.persisted_term = term;
                g.persisted_voted_for = voted_for;
                g.persisted_log_end = durable_log_end;
                max_log_lsn = durable_log_end;
                had_persisted_state = true;
            }

            let records = if max_log_lsn.0 == 0 {
                Vec::new()
            } else {
                wal.read_tablet_range(g.tablet_id, Lsn(1), max_log_lsn)?
            };

            if !records.is_empty() {
                had_persisted_state = true;
                g.log.clear();
                let mut prev_term = RaftTerm(0);
                for rec in records {
                    let payload = decode_wal_entry(&rec.payload)?;
                    if rec.raft_term < prev_term {
                        break;
                    }
                    prev_term = rec.raft_term;
                    if rec.raft_term > g.current_term {
                        g.current_term = rec.raft_term;
                        g.voted_for = None;
                    }
                    if hs_records.is_empty() && rec.tx_id.0 > 0 {
                        g.voted_for = Some(NodeId((rec.tx_id.0 - 1) as u32));
                    }
                    if let EntryPayload::ConfChange(op) = &payload {
                        g.apply_conf_change_membership(op, rec.tablet_lsn, local_node);
                    }
                    g.persisted_index = g.persisted_index.max(rec.tablet_lsn);
                    g.log.push(LogEntry {
                        term: rec.raft_term,
                        index: rec.tablet_lsn,
                        payload,
                    });
                    recovered += 1;
                }
                g.persisted_term = g.current_term;
                g.persisted_voted_for = g.voted_for;
                g.persisted_log_end = g.last_log_index();
            }

            if had_persisted_state {
                let now_ns = g.last_leader_contact_ns.max(env_now_ns);
                g.recovered_at_ns = Some(now_ns);
                g.last_leader_contact_ns = now_ns;
                g.log_truncated = false;
                g.joint_old_voters = None;
                g.joint_conf_index = None;
            }
        }
        Ok(recovered)
    }

    fn propose_entry(
        &mut self,
        tablet_id: TabletId,
        payload: EntryPayload,
        now_ns: u64,
    ) -> Result<(RaftTerm, Lsn)> {
        let g = self
            .tablets
            .get_mut(&tablet_id)
            .ok_or_else(|| ZenonError::NotFound("tablet not found".into()))?;
        if g.role != RaftRole::Leader {
            return Err(ZenonError::TxConflict("not raft leader".into()));
        }
        if g.lead_transferee.is_some() {
            return Err(ZenonError::TxConflict("leader transfer in progress".into()));
        }
        g.wake(now_ns);
        let term = g.current_term;
        let index = Lsn(g.last_log_index().0 + 1);
        g.log.push(LogEntry {
            term,
            index,
            payload,
        });

        let instant_commit = match g.mode {
            TopologyMode::Standalone | TopologyMode::LocalAsync => true,
            TopologyMode::Quorum => g.voters.len() <= 1 && g.joint_old_voters.is_none(),
        };
        if instant_commit {
            g.commit_index = index;
        }
        let should_replicate = g.mode != TopologyMode::Standalone && !g.peers.is_empty();
        if should_replicate {
            self.replicate_all_peers(tablet_id, now_ns);
        }
        Ok((term, index))
    }

    fn start_pre_vote(&mut self, tablet_id: TabletId, now_ns: u64) {
        let local_node = self.local_node;
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        g.wake(now_ns);
        g.role = RaftRole::PreCandidate;
        g.last_leader_contact_ns = now_ns;
        g.pre_votes_granted.clear();
        g.pre_votes_granted.push(local_node);

        if g.has_voter_quorum(&g.pre_votes_granted) {
            self.start_real_election(tablet_id, false, now_ns);
            return;
        }

        let next_term = RaftTerm(g.current_term.0 + 1);
        let last_log_index = g.last_log_index();
        let last_log_term = g.last_log_term();
        let mut targets: Vec<NodeId> = g
            .voters
            .iter()
            .map(|r| r.node_id)
            .filter(|&id| id != local_node)
            .collect();
        if let Some(old) = &g.joint_old_voters {
            for &id in old {
                if id != local_node && !targets.contains(&id) {
                    targets.push(id);
                }
            }
        }
        for peer in targets {
            self.outbox.push(OutboundMsg {
                to: peer,
                msg: RaftMessage::PreVoteReq {
                    tablet_id,
                    next_term,
                    candidate_id: local_node,
                    last_log_index,
                    last_log_term,
                },
            });
        }
    }

    fn start_real_election(&mut self, tablet_id: TabletId, from_transfer: bool, now_ns: u64) {
        let local_node = self.local_node;
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        g.wake(now_ns);
        g.current_term = RaftTerm(g.current_term.0 + 1);
        g.role = RaftRole::Candidate;
        g.voted_for = Some(local_node);
        g.leader_id = None;
        g.last_leader_contact_ns = now_ns;
        g.votes_granted.clear();
        g.votes_granted.push(local_node);

        if g.has_voter_quorum(&g.votes_granted) {
            self.become_leader(tablet_id, now_ns);
            return;
        }

        let term = g.current_term;
        let last_log_index = g.last_log_index();
        let last_log_term = g.last_log_term();
        let mut targets: Vec<NodeId> = g
            .voters
            .iter()
            .map(|r| r.node_id)
            .filter(|&id| id != local_node)
            .collect();
        if let Some(old) = &g.joint_old_voters {
            for &id in old {
                if id != local_node && !targets.contains(&id) {
                    targets.push(id);
                }
            }
        }
        for peer in targets {
            self.outbox.push(OutboundMsg {
                to: peer,
                msg: RaftMessage::VoteReq {
                    tablet_id,
                    term,
                    candidate_id: local_node,
                    last_log_index,
                    last_log_term,
                    from_transfer,
                },
            });
        }
    }

    fn become_leader(&mut self, tablet_id: TabletId, now_ns: u64) {
        let local_node = self.local_node;
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        g.role = RaftRole::Leader;
        g.leader_id = Some(local_node);
        g.last_heartbeat_ns = now_ns;
        g.last_leader_contact_ns = now_ns;
        g.lead_transferee = None;
        g.idle_ticks = 0;
        g.activity = ActivityState::Active;
        let single_voter = g.voters.len() <= 1 && g.joint_old_voters.is_none();
        g.committed_in_current_term = single_voter;
        g.lease_deadline_ns = if g.mode != TopologyMode::Quorum || g.voters.len() <= 1 {
            u64::MAX
        } else {
            0
        };

        let next_idx = Lsn(g.last_log_index().0 + 1);
        g.rebuild_peers(local_node);
        for p in &mut g.peers {
            p.next_index = next_idx;
            p.match_index = Lsn(0);
            p.inflight_msgs = 0;
            p.acked_sent_ns = 0;
            p.acked_read_seq = 0;
        }

        let noop_idx = next_idx;
        let term = g.current_term;
        g.log.push(LogEntry {
            term,
            index: noop_idx,
            payload: EntryPayload::Noop,
        });
        if g.voters.len() <= 1 && g.joint_old_voters.is_none() {
            g.commit_index = noop_idx;
        }
        self.replicate_all_peers(tablet_id, now_ns);
    }

    fn replicate_all_peers(&mut self, tablet_id: TabletId, now_ns: u64) {
        let local_node = self.local_node;
        let max_inflight = self.config.max_inflight_msgs;
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        if g.role != RaftRole::Leader {
            return;
        }
        let last_idx = g.last_log_index();
        let snap_idx = g.snapshot_index;
        let term = g.current_term;
        let leader_commit = g.commit_index;
        g.next_read_seq += 1;
        let seq = g.next_read_seq;

        for i in 0..g.peers.len() {
            if g.peers[i].inflight_msgs >= max_inflight {
                continue;
            }
            let next_idx = g.peers[i].next_index;
            if next_idx <= snap_idx {
                continue;
            }
            let prev_idx = Lsn(next_idx.0.saturating_sub(1));
            let Some(prev_term) = g.term_at(prev_idx) else {
                continue;
            };
            let entries = if next_idx <= last_idx {
                let start = (next_idx.0 - snap_idx.0 - 1) as usize;
                g.log[start..].to_vec()
            } else {
                Vec::new()
            };
            let peer_id = g.peers[i].node_id;
            if !entries.is_empty() {
                g.peers[i].next_index = Lsn(last_idx.0 + 1);
                g.peers[i].inflight_msgs += 1;
            }
            g.peers[i].last_probe_seq = seq;
            g.peers[i].last_probe_sent_ns = now_ns;
            self.outbox.push(OutboundMsg {
                to: peer_id,
                msg: RaftMessage::AppendEntries {
                    tablet_id,
                    term,
                    leader_id: local_node,
                    prev_log_index: prev_idx,
                    prev_log_term: prev_term,
                    entries,
                    leader_commit,
                    read_seq: seq,
                },
            });
        }
    }

    fn on_pre_vote_req(
        &mut self,
        tablet_id: TabletId,
        next_term: RaftTerm,
        candidate_id: NodeId,
        last_log_index: Lsn,
        last_log_term: RaftTerm,
        now_ns: u64,
    ) {
        let local_node = self.local_node;
        let min_timeout = self.config.standby_election_timeout_ns;
        let lease_guard = self
            .config
            .lease_duration_ns
            .saturating_add(self.config.max_clock_skew_ns);
        let Some(g) = self.tablets.get(&tablet_id) else {
            return;
        };
        let recovery_protected = g
            .recovered_at_ns
            .is_some_and(|t| now_ns.saturating_sub(t) < lease_guard);
        let is_fresh_uninitialized =
            g.current_term.0 == 0 && g.last_log_index().0 == 0 && g.voted_for.is_none();
        let leader_alive = g.leader_id != Some(candidate_id)
            && (g.leader_id.is_some() || !is_fresh_uninitialized)
            && now_ns.saturating_sub(g.last_leader_contact_ns) < min_timeout;
        let log_ok = (last_log_term, last_log_index) >= (g.last_log_term(), g.last_log_index());
        let granted = !recovery_protected && !leader_alive && next_term > g.current_term && log_ok;
        self.outbox.push(OutboundMsg {
            to: candidate_id,
            msg: RaftMessage::PreVoteResp {
                tablet_id,
                term: g.current_term,
                voter_id: local_node,
                granted,
            },
        });
    }

    fn on_pre_vote_resp(
        &mut self,
        tablet_id: TabletId,
        term: RaftTerm,
        voter_id: NodeId,
        granted: bool,
        now_ns: u64,
    ) {
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        if term > g.current_term {
            g.become_follower(term, None, now_ns);
            return;
        }
        if g.role != RaftRole::PreCandidate || !granted {
            return;
        }
        if !g.pre_votes_granted.contains(&voter_id) {
            g.pre_votes_granted.push(voter_id);
        }
        if g.has_voter_quorum(&g.pre_votes_granted) {
            self.start_real_election(tablet_id, false, now_ns);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_vote_req(
        &mut self,
        tablet_id: TabletId,
        term: RaftTerm,
        candidate_id: NodeId,
        last_log_index: Lsn,
        last_log_term: RaftTerm,
        from_transfer: bool,
        now_ns: u64,
    ) {
        let local_node = self.local_node;
        let min_timeout = self.config.standby_election_timeout_ns;
        let lease_guard = self
            .config
            .lease_duration_ns
            .saturating_add(self.config.max_clock_skew_ns);
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        let recovery_protected = g
            .recovered_at_ns
            .is_some_and(|t| now_ns.saturating_sub(t) < lease_guard);
        let is_fresh_uninitialized =
            g.current_term.0 == 0 && g.last_log_index().0 == 0 && g.voted_for.is_none();
        let leader_lease_active = g.leader_id != Some(candidate_id)
            && (g.leader_id.is_some() || !is_fresh_uninitialized)
            && now_ns.saturating_sub(g.last_leader_contact_ns) < min_timeout;
        if !from_transfer && (recovery_protected || leader_lease_active) {
            self.outbox.push(OutboundMsg {
                to: candidate_id,
                msg: RaftMessage::VoteResp {
                    tablet_id,
                    term: g.current_term,
                    voter_id: local_node,
                    granted: false,
                },
            });
            return;
        }
        g.wake(now_ns);
        if term > g.current_term {
            g.become_follower(term, None, now_ns);
        }
        let log_ok = (last_log_term, last_log_index) >= (g.last_log_term(), g.last_log_index());
        let can_vote = term == g.current_term
            && (g.voted_for.is_none() || g.voted_for == Some(candidate_id))
            && log_ok;
        if can_vote {
            g.voted_for = Some(candidate_id);
            g.last_leader_contact_ns = now_ns;
        }
        self.outbox.push(OutboundMsg {
            to: candidate_id,
            msg: RaftMessage::VoteResp {
                tablet_id,
                term: g.current_term,
                voter_id: local_node,
                granted: can_vote,
            },
        });
    }

    fn on_vote_resp(
        &mut self,
        tablet_id: TabletId,
        term: RaftTerm,
        voter_id: NodeId,
        granted: bool,
        now_ns: u64,
    ) {
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        if term > g.current_term {
            g.become_follower(term, None, now_ns);
            return;
        }
        if g.role != RaftRole::Candidate || term != g.current_term || !granted {
            return;
        }
        if !g.votes_granted.contains(&voter_id) {
            g.votes_granted.push(voter_id);
        }
        if g.has_voter_quorum(&g.votes_granted) {
            self.become_leader(tablet_id, now_ns);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_append_entries(
        &mut self,
        tablet_id: TabletId,
        term: RaftTerm,
        leader_id: NodeId,
        prev_log_index: Lsn,
        prev_log_term: RaftTerm,
        entries: Vec<LogEntry>,
        leader_commit: Lsn,
        read_seq: u64,
        now_ns: u64,
    ) {
        let local_node = self.local_node;
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        if term < g.current_term {
            self.outbox.push(OutboundMsg {
                to: leader_id,
                msg: RaftMessage::AppendResp {
                    tablet_id,
                    term: g.current_term,
                    follower_id: local_node,
                    match_index: g.last_log_index(),
                    success: false,
                    reject_hint: Lsn(g.last_log_index().0 + 1),
                    read_seq,
                },
            });
            return;
        }
        g.wake(now_ns);
        g.become_follower(term, Some(leader_id), now_ns);

        if prev_log_index > g.snapshot_index {
            match g.term_at(prev_log_index) {
                Some(t) if t == prev_log_term => {}
                _ => {
                    let hint = g.last_log_index().min(prev_log_index);
                    self.outbox.push(OutboundMsg {
                        to: leader_id,
                        msg: RaftMessage::AppendResp {
                            tablet_id,
                            term: g.current_term,
                            follower_id: local_node,
                            match_index: g.last_log_index(),
                            success: false,
                            reject_hint: hint.max(Lsn(1)),
                            read_seq,
                        },
                    });
                    return;
                }
            }
        }

        let last_new_index = Lsn(prev_log_index.0 + entries.len() as u64);
        for entry in entries {
            if entry.index <= g.snapshot_index {
                continue;
            }
            let offset = (entry.index.0 - g.snapshot_index.0) as usize;
            if offset <= g.log.len() {
                if g.log[offset - 1].term != entry.term {
                    let conflict_lsn = entry.index.0;
                    g.log.truncate(offset - 1);
                    g.persisted_index = g.persisted_index.min(Lsn(conflict_lsn.saturating_sub(1)));
                    g.log_truncated = true;
                    if let EntryPayload::ConfChange(op) = &entry.payload {
                        g.apply_conf_change_membership(op, entry.index, local_node);
                    }
                    g.log.push(entry);
                }
            } else {
                if let EntryPayload::ConfChange(op) = &entry.payload {
                    g.apply_conf_change_membership(op, entry.index, local_node);
                }
                g.log.push(entry);
            }
        }

        if leader_commit > g.commit_index {
            let next_commit = leader_commit.min(last_new_index);
            if next_commit > g.commit_index {
                g.commit_index = next_commit;
                g.maybe_finalize_joint_config();
            }
        }
        self.outbox.push(OutboundMsg {
            to: leader_id,
            msg: RaftMessage::AppendResp {
                tablet_id,
                term: g.current_term,
                follower_id: local_node,
                match_index: last_new_index,
                success: true,
                reject_hint: Lsn(0),
                read_seq,
            },
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn on_append_resp(
        &mut self,
        tablet_id: TabletId,
        term: RaftTerm,
        follower_id: NodeId,
        match_index: Lsn,
        success: bool,
        reject_hint: Lsn,
        read_seq: u64,
        now_ns: u64,
    ) {
        let local_node = self.local_node;
        let lease_span = self
            .config
            .lease_duration_ns
            .saturating_sub(self.config.max_clock_skew_ns);
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        if term > g.current_term {
            g.become_follower(term, None, now_ns);
            return;
        }
        if g.role != RaftRole::Leader || term != g.current_term {
            return;
        }

        let mut need_retry = false;
        if let Some(p) = g.peers.iter_mut().find(|p| p.node_id == follower_id) {
            p.inflight_msgs = p.inflight_msgs.saturating_sub(1);
            if success {
                if match_index > p.match_index {
                    p.match_index = match_index;
                }
                if p.next_index <= match_index {
                    p.next_index = Lsn(match_index.0 + 1);
                }
                if read_seq > 0 && read_seq >= p.acked_read_seq {
                    p.acked_read_seq = read_seq;
                    if read_seq == p.last_probe_seq {
                        p.acked_sent_ns = p.acked_sent_ns.max(p.last_probe_sent_ns);
                    }
                }
            } else {
                p.next_index = reject_hint.max(Lsn(1));
                need_retry = true;
            }
        }

        if success {
            let last_idx = g.last_log_index();
            let q_match = g.quorum_value(local_node, last_idx.0, |p| p.match_index.0);
            if q_match > g.commit_index.0 && g.term_at(Lsn(q_match)) == Some(g.current_term) {
                g.commit_index = Lsn(q_match);
                g.committed_in_current_term = true;
                if g.maybe_finalize_joint_config()
                    && !g.voters.iter().any(|r| r.node_id == local_node)
                {
                    g.become_follower(g.current_term, None, now_ns);
                    return;
                }
            } else if !g.committed_in_current_term
                && g.term_at(g.commit_index) == Some(g.current_term)
            {
                g.committed_in_current_term = true;
            }

            if g.lead_transferee.is_none() {
                let q_ack_ns = g.quorum_value(local_node, now_ns, |p| p.acked_sent_ns);
                if q_ack_ns > 0 {
                    let next_deadline = q_ack_ns.saturating_add(lease_span);
                    g.lease_deadline_ns = g.lease_deadline_ns.max(next_deadline);
                }
            }

            if g.lead_transferee == Some(follower_id) && match_index == last_idx {
                let transfer_term = g.current_term;
                g.lease_deadline_ns = 0;
                g.become_follower(transfer_term, None, now_ns);
                self.outbox.push(OutboundMsg {
                    to: follower_id,
                    msg: RaftMessage::TimeoutNow {
                        tablet_id,
                        term: transfer_term,
                    },
                });
                return;
            }
            self.complete_pending_reads(tablet_id, now_ns);
        } else if need_retry {
            self.replicate_all_peers(tablet_id, now_ns);
        }
    }

    fn on_coalesced_heartbeat(&mut self, hb: CoalescedHeartbeat, now_ns: u64) {
        let local_node = self.local_node;
        let mut acks = Vec::with_capacity(hb.entries.len());
        for entry in hb.entries {
            let Some(g) = self.tablets.get_mut(&entry.tablet_id) else {
                continue;
            };
            if entry.term < g.current_term {
                acks.push(HeartbeatAckEntry {
                    tablet_id: entry.tablet_id,
                    term: g.current_term,
                    match_index: g.last_log_index(),
                    read_seq: entry.read_seq,
                    success: false,
                });
                continue;
            }
            g.become_follower(entry.term, Some(hb.from_node), now_ns);
            let candidate_commit = entry.leader_commit.min(g.last_log_index());
            if candidate_commit > g.commit_index && g.term_at(candidate_commit) == Some(entry.term)
            {
                g.commit_index = candidate_commit;
                g.maybe_finalize_joint_config();
            }
            if entry.quiescent {
                g.activity = ActivityState::Quiescent;
            } else {
                g.activity = ActivityState::Active;
            }
            acks.push(HeartbeatAckEntry {
                tablet_id: entry.tablet_id,
                term: g.current_term,
                match_index: g.last_log_index(),
                read_seq: entry.read_seq,
                success: true,
            });
        }
        if !acks.is_empty() {
            self.outbox.push(OutboundMsg {
                to: hb.from_node,
                msg: RaftMessage::CoalescedHeartbeatAck(CoalescedHeartbeatAck {
                    from_node: local_node,
                    entries: acks,
                }),
            });
        }
    }

    fn on_coalesced_heartbeat_ack(&mut self, ack: CoalescedHeartbeatAck, now_ns: u64) {
        let local_node = self.local_node;
        let lease_span = self
            .config
            .lease_duration_ns
            .saturating_sub(self.config.max_clock_skew_ns);

        for entry in ack.entries {
            let Some(g) = self.tablets.get_mut(&entry.tablet_id) else {
                continue;
            };
            if entry.term > g.current_term {
                g.become_follower(entry.term, None, now_ns);
                continue;
            }
            if g.role != RaftRole::Leader || entry.term != g.current_term || !entry.success {
                continue;
            }
            let mut needs_catchup = false;
            let last_idx = g.last_log_index();
            if let Some(p) = g.peers.iter_mut().find(|p| p.node_id == ack.from_node) {
                if entry.read_seq >= p.acked_read_seq {
                    p.acked_read_seq = entry.read_seq;
                    if entry.read_seq == p.last_probe_seq {
                        p.acked_sent_ns = p.acked_sent_ns.max(p.last_probe_sent_ns);
                    }
                }
                if p.match_index < last_idx || entry.match_index < last_idx {
                    needs_catchup = true;
                }
            }
            if g.lead_transferee.is_none() {
                let q_ack_ns = g.quorum_value(local_node, now_ns, |p| p.acked_sent_ns);
                if q_ack_ns > 0 {
                    let next_deadline = q_ack_ns.saturating_add(lease_span);
                    g.lease_deadline_ns = g.lease_deadline_ns.max(next_deadline);
                }
            }
            self.complete_pending_reads(entry.tablet_id, now_ns);
            if needs_catchup {
                self.replicate_all_peers(entry.tablet_id, now_ns);
            }
        }
    }

    fn on_timeout_now(&mut self, tablet_id: TabletId, term: RaftTerm, _from: NodeId, now_ns: u64) {
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        if term < g.current_term {
            return;
        }
        if !g
            .local_replica_role(self.local_node)
            .is_some_and(ReplicaRole::is_voter)
        {
            return;
        }
        self.start_real_election(tablet_id, true, now_ns);
    }

    #[allow(clippy::too_many_arguments)]
    fn on_install_snapshot(
        &mut self,
        tablet_id: TabletId,
        term: RaftTerm,
        leader_id: NodeId,
        last_included_index: Lsn,
        last_included_term: RaftTerm,
        pax_pages_bytes: Vec<u8>,
        hot_delta_bytes: Vec<u8>,
        now_ns: u64,
    ) {
        let local_node = self.local_node;
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        if term < g.current_term {
            self.outbox.push(OutboundMsg {
                to: leader_id,
                msg: RaftMessage::InstallSnapshotResp {
                    tablet_id,
                    term: g.current_term,
                    follower_id: local_node,
                    last_included_index: g.snapshot_index,
                    success: false,
                },
            });
            return;
        }
        g.wake(now_ns);
        g.become_follower(term, Some(leader_id), now_ns);

        let Ok(pax_pages) = unpack_cold_pax_pages(&pax_pages_bytes) else {
            self.outbox.push(OutboundMsg {
                to: leader_id,
                msg: RaftMessage::InstallSnapshotResp {
                    tablet_id,
                    term: g.current_term,
                    follower_id: local_node,
                    last_included_index: g.snapshot_index,
                    success: false,
                },
            });
            return;
        };

        if last_included_index > g.snapshot_index {
            if last_included_index >= g.last_log_index() {
                g.log.clear();
            } else {
                let drop_count = (last_included_index.0 - g.snapshot_index.0) as usize;
                if drop_count <= g.log.len() {
                    g.log.drain(..drop_count);
                } else {
                    g.log.clear();
                }
            }
            g.snapshot_index = last_included_index;
            g.snapshot_term = last_included_term;
            g.commit_index = g.commit_index.max(last_included_index);
            g.maybe_finalize_joint_config();
            g.last_applied = g.last_applied.max(last_included_index);
            g.persisted_index = g.persisted_index.max(last_included_index);
            self.installed_snapshots.push(InstalledSnapshot {
                tablet_id,
                last_included_index,
                last_included_term,
                pax_pages,
                hot_delta_bytes,
            });
        }

        self.outbox.push(OutboundMsg {
            to: leader_id,
            msg: RaftMessage::InstallSnapshotResp {
                tablet_id,
                term: g.current_term,
                follower_id: local_node,
                last_included_index,
                success: true,
            },
        });
    }

    fn on_install_snapshot_resp(
        &mut self,
        tablet_id: TabletId,
        term: RaftTerm,
        follower_id: NodeId,
        last_included_index: Lsn,
        success: bool,
        now_ns: u64,
    ) {
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        if term > g.current_term {
            g.become_follower(term, None, now_ns);
            return;
        }
        if g.role != RaftRole::Leader || !success {
            return;
        }
        if let Some(p) = g.peers.iter_mut().find(|p| p.node_id == follower_id) {
            p.match_index = p.match_index.max(last_included_index);
            p.next_index = p.next_index.max(Lsn(last_included_index.0 + 1));
            p.inflight_msgs = 0;
        }
    }

    fn on_read_index_req(
        &mut self,
        tablet_id: TabletId,
        from_node: NodeId,
        req_id: u64,
        now_ns: u64,
    ) {
        let local_node = self.local_node;
        if self.is_lease_valid(tablet_id, now_ns) {
            let g = &self.tablets[&tablet_id];
            self.outbox.push(OutboundMsg {
                to: from_node,
                msg: RaftMessage::ReadIndexResp {
                    tablet_id,
                    req_id,
                    read_index: g.commit_index,
                    valid_until_ns: g.lease_deadline_ns,
                    ok: true,
                },
            });
            return;
        }
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        if g.role != RaftRole::Leader {
            self.outbox.push(OutboundMsg {
                to: from_node,
                msg: RaftMessage::ReadIndexResp {
                    tablet_id,
                    req_id,
                    read_index: Lsn(0),
                    valid_until_ns: 0,
                    ok: false,
                },
            });
            return;
        }
        g.wake(now_ns);
        g.next_read_seq += 1;
        let seq = g.next_read_seq;
        g.pending_reads.push(PendingReadIndex {
            req_id,
            from_node,
            read_index: g.commit_index,
            required_seq: seq,
        });
        let entry = HeartbeatEntry {
            tablet_id,
            term: g.current_term,
            leader_commit: g.commit_index,
            read_seq: seq,
            quiescent: false,
        };
        let peer_ids: Vec<NodeId> = g.peers.iter().map(|p| p.node_id).collect();
        for p in &mut g.peers {
            p.last_probe_seq = seq;
            p.last_probe_sent_ns = now_ns;
        }
        for peer in peer_ids {
            self.outbox.push(OutboundMsg {
                to: peer,
                msg: RaftMessage::CoalescedHeartbeat(CoalescedHeartbeat {
                    from_node: local_node,
                    entries: vec![entry.clone()],
                }),
            });
        }
    }

    fn complete_pending_reads(&mut self, tablet_id: TabletId, _now_ns: u64) {
        let local_node = self.local_node;
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        if g.pending_reads.is_empty() || !g.committed_in_current_term {
            return;
        }
        let q_seq = g.quorum_value(local_node, g.next_read_seq, |p| p.acked_read_seq);
        let lease_deadline = g.lease_deadline_ns;
        let commit_index = g.commit_index;
        let mut remaining = Vec::new();
        for req in g.pending_reads.drain(..) {
            if q_seq >= req.required_seq {
                let read_index = req.read_index.max(commit_index);
                if req.from_node == local_node {
                    self.completed_reads.push(ReadIndexResult {
                        tablet_id,
                        req_id: req.req_id,
                        read_index,
                        valid_until_ns: lease_deadline,
                        ok: true,
                    });
                } else {
                    self.outbox.push(OutboundMsg {
                        to: req.from_node,
                        msg: RaftMessage::ReadIndexResp {
                            tablet_id,
                            req_id: req.req_id,
                            read_index,
                            valid_until_ns: lease_deadline,
                            ok: true,
                        },
                    });
                }
            } else {
                remaining.push(req);
            }
        }
        g.pending_reads = remaining;
    }
}

pub fn pack_cold_pax_pages(
    tablet_id: TabletId,
    lsn: Lsn,
    pages: &[ColdPaxPage],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(pages.len() * PAGE_SIZE);
    for page in pages {
        let encoded = page.encode_page(tablet_id, lsn)?;
        out.extend_from_slice(&encoded);
    }
    Ok(out)
}

pub fn unpack_cold_pax_pages(bytes: &[u8]) -> Result<Vec<ColdPaxPage>> {
    if !bytes.len().is_multiple_of(PAGE_SIZE) {
        return Err(ZenonError::Corruption(
            "cold pax snapshot length not page-aligned".into(),
        ));
    }
    let (chunks, _) = bytes.as_chunks::<PAGE_SIZE>();
    let mut pages = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let (_, page) = ColdPaxPage::decode_page(chunk)?;
        pages.push(page);
    }
    Ok(pages)
}

#[inline(always)]
fn hard_state_tablet_id(tablet_id: TabletId) -> TabletId {
    TabletId(tablet_id.0 | HARD_STATE_TABLET_BIT)
}

fn encode_hard_state(term: RaftTerm, voted_for: Option<NodeId>, last_log_index: Lsn) -> Vec<u8> {
    let mut out = Vec::with_capacity(HARD_STATE_PAYLOAD_LEN);
    out.push(WAL_TAG_HARD_STATE);
    out.extend_from_slice(&term.0.to_le_bytes());
    match voted_for {
        Some(node) => {
            out.push(1);
            out.extend_from_slice(&node.0.to_le_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&0u32.to_le_bytes());
        }
    }
    out.extend_from_slice(&last_log_index.0.to_le_bytes());
    out
}

fn decode_hard_state(bytes: &[u8]) -> Result<(RaftTerm, Option<NodeId>, Lsn)> {
    if bytes.len() != HARD_STATE_PAYLOAD_LEN || bytes[0] != WAL_TAG_HARD_STATE {
        return Err(ZenonError::Corruption(
            "invalid raft hard state record".into(),
        ));
    }
    let term = RaftTerm(u64::from_le_bytes(bytes[1..9].try_into().unwrap()));
    let voted_for = match bytes[9] {
        0 => None,
        1 => Some(NodeId(u32::from_le_bytes(
            bytes[10..14].try_into().unwrap(),
        ))),
        _ => {
            return Err(ZenonError::Corruption(
                "invalid voted_for flag in raft hard state".into(),
            ));
        }
    };
    let last_log_index = Lsn(u64::from_le_bytes(bytes[14..22].try_into().unwrap()));
    Ok((term, voted_for, last_log_index))
}

fn encode_wal_entry(payload: &EntryPayload) -> Result<(WalRecordKind, Vec<u8>)> {
    match payload {
        EntryPayload::Data(bytes) => {
            let mut out = Vec::with_capacity(1 + bytes.len());
            out.push(WAL_TAG_DATA);
            out.extend_from_slice(bytes);
            Ok((WalRecordKind::Put, out))
        }
        EntryPayload::ConfChange(op) => {
            let json = serde_json::to_vec(op)
                .map_err(|e| ZenonError::InvalidArg(format!("conf change encode: {e}")))?;
            let mut out = Vec::with_capacity(1 + json.len());
            out.push(WAL_TAG_CONF);
            out.extend_from_slice(&json);
            Ok((WalRecordKind::TabletSplit, out))
        }
        EntryPayload::Noop => Ok((WalRecordKind::Checkpoint, vec![WAL_TAG_NOOP])),
    }
}

fn decode_wal_entry(bytes: &[u8]) -> Result<EntryPayload> {
    let Some((&tag, rest)) = bytes.split_first() else {
        return Err(ZenonError::Corruption("empty raft wal payload".into()));
    };
    match tag {
        WAL_TAG_DATA => Ok(EntryPayload::Data(rest.to_vec())),
        WAL_TAG_CONF => {
            let op: ConfChangeOp = serde_json::from_slice(rest)
                .map_err(|e| ZenonError::Corruption(format!("conf change decode: {e}")))?;
            Ok(EntryPayload::ConfChange(op))
        }
        WAL_TAG_NOOP => Ok(EntryPayload::Noop),
        _ => Err(ZenonError::Corruption("unknown raft wal entry tag".into())),
    }
}
