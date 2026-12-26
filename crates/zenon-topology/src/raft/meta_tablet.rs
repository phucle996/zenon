use zenon_core::{Lsn, RaftTerm, Result, TabletId, ZenonError};

use crate::mode::{NodeId, ReplicaRole, TopologyMode};

use super::MultiRaftCore;
use super::state::{ConfChangeOp, EntryPayload, LogEntry, PeerProgress, RaftRole, TabletRaftGroup};

impl TabletRaftGroup {
    pub(super) fn rebuild_peers(&mut self, local_node: NodeId) {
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

    pub(super) fn apply_conf_change_membership(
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

    pub(super) fn maybe_finalize_joint_config(&mut self) -> bool {
        if let Some(conf_idx) = self.joint_conf_index
            && self.commit_index >= conf_idx
        {
            self.joint_old_voters = None;
            self.joint_conf_index = None;
            return true;
        }
        false
    }

    pub(super) fn has_voter_quorum(&self, granted: &[NodeId]) -> bool {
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

    pub(super) fn quorum_value<F>(&self, local_node: NodeId, local_val: u64, peer_val: F) -> u64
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
}

impl MultiRaftCore {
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

    pub fn propose_add_learner_synced(
        &mut self,
        tablet_id: TabletId,
        desc: crate::mode::ReplicaDesc,
        synced_lsn: Lsn,
        now_ns: u64,
    ) -> Result<(RaftTerm, Lsn)> {
        let local_node = self.local_node;
        let op = ConfChangeOp::AddLearner(desc);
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
            g.wake(now_ns);
            let term = g.current_term;
            let idx = Lsn(g.last_log_index().0 + 1);
            g.log.push(LogEntry {
                term,
                index: idx,
                payload: EntryPayload::ConfChange(op.clone()),
            });
            g.apply_conf_change_membership(&op, idx, local_node);
            let min_next = Lsn(g.snapshot_index.0.saturating_add(1));
            let max_next = Lsn(g.last_log_index().0.saturating_add(1));
            let target_next = Lsn(synced_lsn.0.saturating_add(1)).clamp(min_next, max_next);
            if let Some(p) = g.peers.iter_mut().find(|p| p.node_id == desc.node_id) {
                p.next_index = target_next;
                p.match_index = synced_lsn;
            }
            let instant_commit = match g.mode {
                TopologyMode::Standalone | TopologyMode::LocalAsync => true,
                TopologyMode::Quorum => g.voters.len() <= 1 && g.joint_old_voters.is_none(),
            };
            if instant_commit {
                g.commit_index = idx;
            }
            let should_replicate = g.mode != TopologyMode::Standalone && !g.peers.is_empty();
            (term, idx, should_replicate)
        };
        if should_replicate {
            self.replicate_all_peers(tablet_id, now_ns);
        }
        Ok((term, idx))
    }
}
