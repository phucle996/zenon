use zenon_core::{Lsn, RaftTerm, Result, TabletId, ZenonError};

use crate::mode::{NodeId, ReplicaRole, TopologyMode};

use super::MultiRaftCore;
use super::state::{ActivityState, EntryPayload, LogEntry, OutboundMsg, RaftMessage, RaftRole};

pub(super) struct VoteReq {
    pub(super) tablet_id: TabletId,
    pub(super) term: RaftTerm,
    pub(super) candidate_id: NodeId,
    pub(super) last_log_index: Lsn,
    pub(super) last_log_term: RaftTerm,
    pub(super) from_transfer: bool,
}

impl MultiRaftCore {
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

    #[cold]
    #[inline(never)]
    pub(super) fn start_pre_vote(&mut self, tablet_id: TabletId, now_ns: u64) {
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

    pub(super) fn start_real_election(
        &mut self,
        tablet_id: TabletId,
        from_transfer: bool,
        now_ns: u64,
    ) {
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

    pub(super) fn become_leader(&mut self, tablet_id: TabletId, now_ns: u64) {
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

    pub(super) fn on_pre_vote_req(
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
        let lease_valid = self.is_lease_valid(tablet_id, now_ns);
        let Some(g) = self.tablets.get(&tablet_id) else {
            return;
        };
        let recovery_protected = g
            .recovered_at_ns
            .is_some_and(|t| now_ns.saturating_sub(t) < lease_guard);
        let is_fresh_uninitialized =
            g.current_term.0 == 0 && g.last_log_index().0 == 0 && g.voted_for.is_none();
        // `start_pre_vote()` and `start_real_election()` reuse `last_leader_contact_ns`
        // as an election retry timer, so only treat a leader as alive when we are a
        // Follower with recent leader contact or a Leader holding a valid lease.
        let leader_alive = match g.role {
            RaftRole::Leader => lease_valid,
            RaftRole::Follower => {
                g.leader_id != Some(candidate_id)
                    && (g.leader_id.is_some() || !is_fresh_uninitialized)
                    && now_ns.saturating_sub(g.last_leader_contact_ns) < min_timeout
            }
            RaftRole::PreCandidate | RaftRole::Candidate => false,
        };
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

    pub(super) fn on_pre_vote_resp(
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

    pub(super) fn on_vote_req(&mut self, req: VoteReq, now_ns: u64) {
        let VoteReq {
            tablet_id,
            term,
            candidate_id,
            last_log_index,
            last_log_term,
            from_transfer,
        } = req;
        let local_node = self.local_node;
        let min_timeout = self.config.standby_election_timeout_ns;
        let lease_guard = self
            .config
            .lease_duration_ns
            .saturating_add(self.config.max_clock_skew_ns);
        let lease_valid = self.is_lease_valid(tablet_id, now_ns);
        let Some(g) = self.tablets.get_mut(&tablet_id) else {
            return;
        };
        let recovery_protected = g
            .recovered_at_ns
            .is_some_and(|t| now_ns.saturating_sub(t) < lease_guard);
        let is_fresh_uninitialized =
            g.current_term.0 == 0 && g.last_log_index().0 == 0 && g.voted_for.is_none();
        let leader_lease_active = match g.role {
            RaftRole::Leader => lease_valid,
            RaftRole::Follower => {
                g.leader_id != Some(candidate_id)
                    && (g.leader_id.is_some() || !is_fresh_uninitialized)
                    && now_ns.saturating_sub(g.last_leader_contact_ns) < min_timeout
            }
            RaftRole::PreCandidate | RaftRole::Candidate => false,
        };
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

    pub(super) fn on_vote_resp(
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

    pub(super) fn on_timeout_now(
        &mut self,
        tablet_id: TabletId,
        term: RaftTerm,
        _from: NodeId,
        now_ns: u64,
    ) {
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
}
