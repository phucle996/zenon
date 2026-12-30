use serde::{Deserialize, Serialize};
use zenon_core::{Lsn, RaftTerm, Result, TabletId, ZenonError};
use zenon_storage::ColdPaxPage;

use crate::mode::{NodeId, ReplicaDesc, ReplicaRole, TopologyMode};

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
pub(super) struct PeerProgress {
    pub(super) node_id: NodeId,
    pub(super) next_index: Lsn,
    pub(super) match_index: Lsn,
    pub(super) inflight_msgs: usize,
    pub(super) last_probe_seq: u64,
    pub(super) last_probe_sent_ns: u64,
    pub(super) acked_sent_ns: u64,
    pub(super) acked_read_seq: u64,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct PendingReadIndex {
    pub(super) req_id: u64,
    pub(super) from_node: NodeId,
    pub(super) read_index: Lsn,
    pub(super) required_seq: u64,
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
    pub(super) persisted_log_end: Lsn,
    pub(super) persisted_snapshot_index: Lsn,
    pub(super) persisted_snapshot_term: RaftTerm,
    pub(super) log_truncated: bool,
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
    pub(super) committed_voters: Vec<ReplicaDesc>,
    pub(super) committed_learners: Vec<ReplicaDesc>,
    pub joint_old_voters: Option<Vec<NodeId>>,
    pub joint_conf_index: Option<Lsn>,
    pub lead_transferee: Option<NodeId>,
    pub(super) log: Vec<LogEntry>,
    pub(super) peers: Vec<PeerProgress>,
    pub(super) votes_granted: Vec<NodeId>,
    pub(super) pre_votes_granted: Vec<NodeId>,
    pub(super) next_read_seq: u64,
    pub(super) pending_reads: Vec<PendingReadIndex>,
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
        let offset = usize::try_from(index.0 - self.snapshot_index.0).ok()?;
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

    pub(super) fn election_timeout_for(&self, local_node: NodeId, cfg: &RaftConfig) -> u64 {
        match self.local_replica_role(local_node) {
            Some(ReplicaRole::HotStandby) => cfg.standby_election_timeout_ns,
            _ => {
                let mix = zenon_core::wyhash_u64(
                    ((local_node.0 as u64) << 32) ^ self.tablet_id.0,
                );
                let jitter = (((mix as u128) * (cfg.heartbeat_interval_ns as u128)) >> 64) as u64;
                cfg.election_timeout_ns.saturating_add(jitter)
            }
        }
    }

    pub(super) fn is_all_synced(&self) -> bool {
        let last = self.last_log_index();
        self.commit_index == last
            && self.pending_reads.is_empty()
            && self.joint_old_voters.is_none()
            && self.lead_transferee.is_none()
            && self.peers.iter().all(|p| p.match_index == last)
    }

    pub(super) fn wake(&mut self, now_ns: u64) {
        if self.activity == ActivityState::Quiescent {
            self.activity = ActivityState::Active;
            self.last_leader_contact_ns = now_ns;
        }
        self.idle_ticks = 0;
    }

    pub(super) fn become_follower(
        &mut self,
        term: RaftTerm,
        leader_id: Option<NodeId>,
        now_ns: u64,
    ) {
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
