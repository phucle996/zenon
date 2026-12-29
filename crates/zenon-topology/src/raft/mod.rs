mod election;
mod meta_tablet;
mod replication;
mod slab;
mod state;

use zenon_core::{Lsn, RaftTerm, Result, StorageEnv, TabletId, TxId, ZenonError};
use zenon_wal::{CoreWal, WalRecord, WalRecordKind};

use crate::mode::{NodeId, ReplicaDesc, ReplicaRole, TopologyMode};

use election::VoteReq;
use replication::{AppendEntriesReq, AppendRespArgs, InstallSnapshotReq};
pub use replication::{pack_cold_pax_pages, unpack_cold_pax_pages};
use slab::TabletSlab;
pub use state::{
    ActivityState, CoalescedHeartbeat, CoalescedHeartbeatAck, ConfChangeOp, EntryPayload,
    HeartbeatAckEntry, HeartbeatEntry, InstalledSnapshot, LogEntry, OutboundMsg, RaftConfig,
    RaftMessage, RaftRole, ReadIndexResult, TabletRaftGroup,
};

const WAL_TAG_DATA: u8 = 1;
const WAL_TAG_CONF: u8 = 2;
const WAL_TAG_NOOP: u8 = 3;
const WAL_TAG_HARD_STATE: u8 = 4;
const HARD_STATE_TABLET_BIT: u64 = 1u64 << 63;
const HARD_STATE_PAYLOAD_LEN: usize = 22;

pub struct SyncedReplicaSpec {
    pub tablet_id: TabletId,
    pub mode: TopologyMode,
    pub replicas: Vec<ReplicaDesc>,
    pub snapshot_index: Lsn,
    pub snapshot_term: RaftTerm,
    pub leader_id: NodeId,
}

pub struct MultiRaftCore {
    pub local_node: NodeId,
    pub config: RaftConfig,
    tablets: TabletSlab,
    pub(super) outbox: Vec<OutboundMsg>,
    pub(super) completed_reads: Vec<ReadIndexResult>,
    pub(super) installed_snapshots: Vec<InstalledSnapshot>,
    hb_peers: Vec<(NodeId, Vec<HeartbeatEntry>)>,
    timeout_scratch: Vec<TabletId>,
}

impl MultiRaftCore {
    pub fn new(local_node: NodeId, config: RaftConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            local_node,
            config,
            tablets: TabletSlab::new(),
            outbox: Vec::with_capacity(64),
            completed_reads: Vec::new(),
            installed_snapshots: Vec::new(),
            hb_peers: Vec::with_capacity(8),
            timeout_scratch: Vec::with_capacity(8),
        })
    }

    pub fn unregister_tablet(&mut self, tablet_id: TabletId) -> bool {
        self.tablets.remove(&tablet_id).is_some()
    }

    #[inline(always)]
    pub fn tablet_count(&self) -> usize {
        self.tablets.len()
    }

    #[inline(always)]
    pub fn active_tablet_count(&self) -> usize {
        self.tablets.active_count()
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

    pub fn register_synced_replica(&mut self, spec: SyncedReplicaSpec, now_ns: u64) {
        let SyncedReplicaSpec {
            tablet_id,
            mode,
            replicas,
            snapshot_index,
            snapshot_term,
            leader_id,
        } = spec;
        let mut voters = Vec::new();
        let mut learners = Vec::new();
        for r in replicas {
            if r.role.is_voter() {
                voters.push(r);
            } else if !r.role.is_spare() {
                learners.push(r);
            }
        }
        if !voters.iter().any(|r| r.node_id == self.local_node)
            && !learners.iter().any(|r| r.node_id == self.local_node)
        {
            learners.push(ReplicaDesc {
                node_id: self.local_node,
                core_id: zenon_core::CoreId(0),
                role: ReplicaRole::Learner,
            });
        }
        let mut group = TabletRaftGroup {
            tablet_id,
            mode,
            role: RaftRole::Follower,
            activity: ActivityState::Active,
            current_term: snapshot_term,
            voted_for: None,
            leader_id: Some(leader_id),
            commit_index: snapshot_index,
            last_applied: snapshot_index,
            persisted_index: snapshot_index,
            persisted_term: snapshot_term,
            persisted_voted_for: None,
            persisted_log_end: snapshot_index,
            log_truncated: false,
            snapshot_index,
            snapshot_term,
            lease_deadline_ns: 0,
            committed_in_current_term: false,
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
        let _ = self.tablets.remove(&tablet_id);
        self.tablets.insert(tablet_id, group);
    }

    pub fn set_peer_sync_progress(&mut self, tablet_id: TabletId, peer: NodeId, synced_lsn: Lsn) {
        if let Some(g) = self.tablets.get_mut(&tablet_id) {
            let min_next = Lsn(g.snapshot_index.0.saturating_add(1));
            let max_next = Lsn(g.last_log_index().0.saturating_add(1));
            let target_next = Lsn(synced_lsn.0.saturating_add(1)).clamp(min_next, max_next);
            if let Some(p) = g.peers.iter_mut().find(|p| p.node_id == peer) {
                p.next_index = target_next;
                p.match_index = synced_lsn;
            }
        }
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
    fn push_heartbeat_for_peer(&mut self, peer_id: NodeId, entry: &HeartbeatEntry) {
        match self.hb_peers.binary_search_by_key(&peer_id, |(id, _)| *id) {
            Ok(idx) => self.hb_peers[idx].1.push(entry.clone()),
            Err(pos) => {
                let mut list = Vec::with_capacity(8);
                list.push(entry.clone());
                self.hb_peers.insert(pos, (peer_id, list));
            }
        }
    }

    #[inline(never)]
    fn flush_coalesced_heartbeats(&mut self) {
        let local_node = self.local_node;
        for (peer, entries) in &mut self.hb_peers {
            if !entries.is_empty() {
                let out_entries = std::mem::take(entries);
                self.outbox.push(OutboundMsg {
                    to: *peer,
                    msg: RaftMessage::CoalescedHeartbeat(CoalescedHeartbeat {
                        from_node: local_node,
                        entries: out_entries,
                    }),
                });
            }
        }
    }

    pub fn tick(&mut self, now_ns: u64) {
        for (_, entries) in &mut self.hb_peers {
            entries.clear();
        }
        self.timeout_scratch.clear();
        let local_node = self.local_node;
        let hb_interval_ns = self.config.heartbeat_interval_ns;
        let quiescent_idle_ticks = self.config.quiescent_idle_ticks;
        let word_count = self.tablets.active_words().len();
        let mut any_hb = false;

        for word_idx in 0..word_count {
            let Some(&initial_word) = self.tablets.active_words().get(word_idx) else {
                break;
            };
            let mut word = initial_word;
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                word &= word - 1;
                let slot = (word_idx << 6) | bit;
                let mut clear_active = false;
                let mut leader_hb: Option<HeartbeatEntry> = None;
                if let Some(g) = self.tablets.get_slot_mut(slot) {
                    if g.mode == TopologyMode::Standalone || g.activity == ActivityState::Quiescent
                    {
                        clear_active = true;
                    } else {
                        let tablet_id = g.tablet_id;
                        match g.role {
                            RaftRole::Leader => {
                                if now_ns.saturating_sub(g.last_heartbeat_ns) >= hb_interval_ns {
                                    g.last_heartbeat_ns = now_ns;
                                    let enter_quiescent =
                                        if g.is_all_synced() && quiescent_idle_ticks > 0 {
                                            g.idle_ticks = g.idle_ticks.saturating_add(1);
                                            g.idle_ticks >= quiescent_idle_ticks
                                        } else {
                                            g.idle_ticks = 0;
                                            false
                                        };
                                    g.next_read_seq = g.next_read_seq.wrapping_add(1);
                                    let seq = g.next_read_seq;
                                    for p in &mut g.peers {
                                        p.last_probe_seq = seq;
                                        p.last_probe_sent_ns = now_ns;
                                    }
                                    if enter_quiescent {
                                        g.activity = ActivityState::Quiescent;
                                        clear_active = true;
                                    }
                                    leader_hb = Some(HeartbeatEntry {
                                        tablet_id,
                                        term: g.current_term,
                                        leader_commit: g.commit_index,
                                        read_seq: seq,
                                        quiescent: enter_quiescent,
                                    });
                                }
                            }
                            RaftRole::Follower | RaftRole::PreCandidate | RaftRole::Candidate => {
                                if g.mode == TopologyMode::Quorum
                                    && g.local_replica_role(local_node)
                                        .is_some_and(ReplicaRole::is_voter)
                                {
                                    let timeout = g.election_timeout_for(local_node, &self.config);
                                    if now_ns.saturating_sub(g.last_leader_contact_ns) >= timeout {
                                        self.timeout_scratch.push(tablet_id);
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(ref entry) = leader_hb {
                    let peer_count = self
                        .tablets
                        .get_slot_mut(slot)
                        .map_or(0, |g| g.peers.len());
                    for pi in 0..peer_count {
                        let peer_id = self
                            .tablets
                            .get_slot_mut(slot)
                            .and_then(|g| g.peers.get(pi))
                            .map(|p| p.node_id);
                        if let Some(pid) = peer_id {
                            self.push_heartbeat_for_peer(pid, entry);
                            any_hb = true;
                        }
                    }
                }
                if clear_active {
                    self.tablets.clear_active_bit(slot);
                }
            }
        }

        while let Some(tid) = self.timeout_scratch.pop() {
            self.start_pre_vote(tid, now_ns);
        }

        if any_hb {
            self.flush_coalesced_heartbeats();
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
                VoteReq {
                    tablet_id,
                    term,
                    candidate_id,
                    last_log_index,
                    last_log_term,
                    from_transfer,
                },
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
                AppendEntriesReq {
                    tablet_id,
                    term,
                    leader_id,
                    prev_log_index,
                    prev_log_term,
                    entries,
                    leader_commit,
                    read_seq,
                },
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
                AppendRespArgs {
                    tablet_id,
                    term,
                    follower_id,
                    match_index,
                    success,
                    reject_hint,
                    read_seq,
                },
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
                InstallSnapshotReq {
                    tablet_id,
                    term,
                    leader_id,
                    last_included_index,
                    last_included_term,
                    pax_pages_bytes,
                    hot_delta_bytes,
                },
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
        struct PendingPersistUpdate {
            tablet_id: TabletId,
            persisted_index: Option<Lsn>,
            hard_state: Option<(RaftTerm, Option<NodeId>, Lsn)>,
        }
        let mut count = 0usize;
        let mut updates: Vec<PendingPersistUpdate> = Vec::new();
        for g in self.tablets.values_mut() {
            let start_lsn = g.persisted_index.0.max(g.snapshot_index.0) + 1;
            let last_lsn = g.last_log_index().0;
            let voted_tx = TxId(g.voted_for.map_or(0, |n| (n.0 as u64) + 1));

            let mut persisted_index = None;
            if start_lsn <= last_lsn {
                for lsn in start_lsn..=last_lsn {
                    let offset = (lsn - g.snapshot_index.0) as usize;
                    let entry = &g.log[offset - 1];
                    let (kind, payload) = match encode_wal_entry(&entry.payload) {
                        Ok(v) => v,
                        Err(e) => {
                            wal.discard_pending();
                            return Err(e);
                        }
                    };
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
                persisted_index = Some(Lsn(last_lsn));
            }

            let hard_state_dirty = g.current_term != g.persisted_term
                || g.voted_for != g.persisted_voted_for
                || g.log_truncated
                || Lsn(last_lsn) != g.persisted_log_end;
            let mut hard_state = None;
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
                hard_state = Some((g.current_term, g.voted_for, Lsn(last_lsn)));
                count += 1;
            }

            if persisted_index.is_some() || hard_state.is_some() {
                updates.push(PendingPersistUpdate {
                    tablet_id: g.tablet_id,
                    persisted_index,
                    hard_state,
                });
            }
        }
        if count > 0
            && let Err(e) = wal.flush_group_commit(sync)
        {
            wal.discard_pending();
            return Err(e);
        }
        for u in updates {
            if let Some(g) = self.tablets.get_mut(&u.tablet_id) {
                if let Some(idx) = u.persisted_index {
                    g.persisted_index = idx;
                }
                if let Some((term, voted_for, log_end)) = u.hard_state {
                    g.persisted_term = term;
                    g.persisted_voted_for = voted_for;
                    g.persisted_log_end = log_end;
                    g.log_truncated = false;
                }
            }
        }
        Ok(count)
    }

    pub fn persist_and_drain_outbox<E: StorageEnv>(
        &mut self,
        wal: &mut CoreWal<E>,
        sync: bool,
    ) -> Result<Vec<OutboundMsg>> {
        self.persist_ready_entries(wal, sync)?;
        Ok(self.drain_outbox())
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
