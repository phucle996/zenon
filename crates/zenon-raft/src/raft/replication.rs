use zenon_core::{Lsn, RaftTerm, Result, TabletId, ZenonError};

use crate::mode::{NodeId, TopologyMode};

use super::MultiRaftCore;
use super::state::{
    ActivityState, CoalescedHeartbeat, CoalescedHeartbeatAck, EntryPayload, HeartbeatAckEntry,
    LogEntry, OutboundMsg, RaftMessage, RaftRole,
};

pub(super) struct AppendEntriesReq {
    pub(super) tablet_id: TabletId,
    pub(super) term: RaftTerm,
    pub(super) leader_id: NodeId,
    pub(super) prev_log_index: Lsn,
    pub(super) prev_log_term: RaftTerm,
    pub(super) entries: Vec<LogEntry>,
    pub(super) leader_commit: Lsn,
    pub(super) read_seq: u64,
}

pub(super) struct AppendRespArgs {
    pub(super) tablet_id: TabletId,
    pub(super) term: RaftTerm,
    pub(super) follower_id: NodeId,
    pub(super) match_index: Lsn,
    pub(super) success: bool,
    pub(super) reject_hint: Lsn,
    pub(super) read_seq: u64,
}

impl MultiRaftCore {
    pub fn propose(
        &mut self,
        tablet_id: TabletId,
        payload: Vec<u8>,
        now_ns: u64,
    ) -> Result<(RaftTerm, Lsn)> {
        self.propose_entry_inner(tablet_id, EntryPayload::Data(payload), now_ns, true)
    }

    pub fn propose_deferred(
        &mut self,
        tablet_id: TabletId,
        payload: Vec<u8>,
        now_ns: u64,
    ) -> Result<(RaftTerm, Lsn)> {
        self.propose_entry_inner(tablet_id, EntryPayload::Data(payload), now_ns, false)
    }

    pub fn flush_replication(&mut self, tablet_id: TabletId, now_ns: u64) {
        let should_replicate = self
            .tablets
            .get(&tablet_id)
            .is_some_and(|g| g.mode != TopologyMode::Standalone && !g.peers.is_empty());
        if should_replicate {
            self.replicate_all_peers(tablet_id, now_ns);
        }
    }

    fn propose_entry_inner(
        &mut self,
        tablet_id: TabletId,
        payload: EntryPayload,
        now_ns: u64,
        replicate_now: bool,
    ) -> Result<(RaftTerm, Lsn)> {
        let g = self
            .tablets
            .get_mut_wake(&tablet_id, now_ns)
            .ok_or_else(|| ZenonError::NotFound("tablet not found".into()))?;
        if g.role != RaftRole::Leader {
            return Err(ZenonError::TxConflict("not raft leader".into()));
        }
        if g.lead_transferee.is_some() {
            return Err(ZenonError::TxConflict("leader transfer in progress".into()));
        }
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
            g.advance_commit(index);
        }
        let should_replicate =
            replicate_now && g.mode != TopologyMode::Standalone && !g.peers.is_empty();
        if should_replicate {
            self.replicate_all_peers(tablet_id, now_ns);
        }
        Ok((term, index))
    }

    pub(super) fn replicate_all_peers(&mut self, tablet_id: TabletId, now_ns: u64) {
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
        g.next_read_seq = g.next_read_seq.wrapping_add(1);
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
                g.peers[i].next_index = Lsn(last_idx.0.saturating_add(1));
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

    pub(super) fn on_append_entries(&mut self, req: AppendEntriesReq, now_ns: u64) {
        let AppendEntriesReq {
            tablet_id,
            term,
            leader_id,
            prev_log_index,
            prev_log_term,
            entries,
            leader_commit,
            read_seq,
        } = req;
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
                    reject_hint: Lsn(g.last_log_index().0.saturating_add(1)),
                    read_seq,
                },
            });
            return;
        }
        g.wake(now_ns);
        g.become_follower(term, Some(leader_id), now_ns);

        let reject = |outbox: &mut Vec<OutboundMsg>,
                      cur_term: RaftTerm,
                      last_idx: Lsn,
                      hint: Lsn| {
            outbox.push(OutboundMsg {
                to: leader_id,
                msg: RaftMessage::AppendResp {
                    tablet_id,
                    term: cur_term,
                    follower_id: local_node,
                    match_index: last_idx,
                    success: false,
                    reject_hint: hint.max(Lsn(1)),
                    read_seq,
                },
            });
        };

        let Some(raw_last_new) = prev_log_index.0.checked_add(entries.len() as u64) else {
            let cur_term = g.current_term;
            let last_idx = g.last_log_index();
            self.tablets.mark_active(tablet_id);
            reject(&mut self.outbox, cur_term, last_idx, last_idx);
            return;
        };

        if prev_log_index >= g.snapshot_index {
            match g.term_at(prev_log_index) {
                Some(t) if t == prev_log_term => {}
                _ => {
                    let cur_term = g.current_term;
                    let last_idx = g.last_log_index();
                    let hint = last_idx.min(prev_log_index);
                    self.tablets.mark_active(tablet_id);
                    reject(&mut self.outbox, cur_term, last_idx, hint);
                    return;
                }
            }
        }

        for (i, entry) in entries.iter().enumerate() {
            let expected = prev_log_index.0 + (i as u64) + 1;
            if entry.index.0 != expected {
                let cur_term = g.current_term;
                let last_idx = g.last_log_index();
                self.tablets.mark_active(tablet_id);
                reject(&mut self.outbox, cur_term, last_idx, last_idx);
                return;
            }
            if entry.index == g.snapshot_index && entry.term != g.snapshot_term {
                let cur_term = g.current_term;
                let last_idx = g.last_log_index();
                let hint = g.snapshot_index;
                self.tablets.mark_active(tablet_id);
                reject(&mut self.outbox, cur_term, last_idx, hint);
                return;
            }
        }

        let last_new_index = Lsn(raw_last_new).max(g.snapshot_index);
        for entry in entries {
            if entry.index <= g.snapshot_index {
                continue;
            }
            let offset = (entry.index.0 - g.snapshot_index.0) as usize;
            if offset <= g.log.len() {
                if g.log[offset - 1].term != entry.term {
                    let conflict_lsn = entry.index.0;
                    let truncated_conf = g.log[offset - 1..]
                        .iter()
                        .any(|e| matches!(e.payload, EntryPayload::ConfChange(_)));
                    g.log.truncate(offset - 1);
                    g.persisted_index = g.persisted_index.min(Lsn(conflict_lsn.saturating_sub(1)));
                    g.log_truncated = true;
                    if truncated_conf {
                        g.rollback_uncommitted_conf_changes(local_node);
                    }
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
                g.advance_commit(next_commit);
            }
        }
        let current_term = g.current_term;
        self.tablets.mark_active(tablet_id);
        self.outbox.push(OutboundMsg {
            to: leader_id,
            msg: RaftMessage::AppendResp {
                tablet_id,
                term: current_term,
                follower_id: local_node,
                match_index: last_new_index,
                success: true,
                reject_hint: Lsn(0),
                read_seq,
            },
        });
    }

    pub(super) fn on_append_resp(&mut self, resp: AppendRespArgs, now_ns: u64) {
        let AppendRespArgs {
            tablet_id,
            term,
            follower_id,
            match_index,
            success,
            reject_hint,
            read_seq,
        } = resp;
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
                    p.next_index = Lsn(match_index.0.saturating_add(1));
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
                let finalized = g.advance_commit(Lsn(q_match));
                g.committed_in_current_term = true;
                if finalized && !g.voters.iter().any(|r| r.node_id == local_node) {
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

    pub(super) fn on_coalesced_heartbeat(&mut self, hb: CoalescedHeartbeat, now_ns: u64) {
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
                g.advance_commit(candidate_commit);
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
            if entry.quiescent {
                self.tablets.mark_quiescent(entry.tablet_id);
            } else {
                self.tablets.mark_active(entry.tablet_id);
            }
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

    pub(super) fn on_coalesced_heartbeat_ack(&mut self, ack: CoalescedHeartbeatAck, now_ns: u64) {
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
                    let expected_next = Lsn(entry.match_index.0.saturating_add(1))
                        .max(Lsn(g.snapshot_index.0.saturating_add(1)));
                    if p.next_index > expected_next {
                        p.next_index = expected_next;
                    }
                    p.inflight_msgs = 0;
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
}
