use zenon_core::{Lsn, Result, TabletId, ZenonError};

use crate::mode::NodeId;

use super::MultiRaftCore;
use super::state::{
    CoalescedHeartbeat, HeartbeatEntry, OutboundMsg, PendingReadIndex, RaftMessage, RaftRole,
    ReadIndexResult,
};

impl MultiRaftCore {
    pub fn request_read_index(
        &mut self,
        tablet_id: TabletId,
        req_id: u64,
        now_ns: u64,
    ) -> Result<Option<Lsn>> {
        if self.is_lease_valid(tablet_id, now_ns)
            && let Some(g) = self.tablets.get(&tablet_id)
        {
            return Ok(Some(g.commit_index));
        }
        let local_node = self.local_node;
        let g = self
            .tablets
            .get_mut_wake(&tablet_id, now_ns)
            .ok_or_else(|| ZenonError::NotFound("tablet not found".into()))?;
        if g.role == RaftRole::Leader {
            g.next_read_seq = g.next_read_seq.wrapping_add(1);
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
            for p in &mut g.peers {
                p.last_probe_seq = seq;
                p.last_probe_sent_ns = now_ns;
                self.outbox.push(OutboundMsg {
                    to: p.node_id,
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

    pub(super) fn on_read_index_req(
        &mut self,
        tablet_id: TabletId,
        from_node: NodeId,
        req_id: u64,
        now_ns: u64,
    ) {
        let local_node = self.local_node;
        if self.is_lease_valid(tablet_id, now_ns)
            && let Some(g) = self.tablets.get(&tablet_id)
        {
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
        g.next_read_seq = g.next_read_seq.wrapping_add(1);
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
        for p in &mut g.peers {
            p.last_probe_seq = seq;
            p.last_probe_sent_ns = now_ns;
            self.outbox.push(OutboundMsg {
                to: p.node_id,
                msg: RaftMessage::CoalescedHeartbeat(CoalescedHeartbeat {
                    from_node: local_node,
                    entries: vec![entry.clone()],
                }),
            });
        }
        self.tablets.mark_active(tablet_id);
    }

    pub(super) fn complete_pending_reads(&mut self, tablet_id: TabletId, _now_ns: u64) {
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
        let completed_reads = &mut self.completed_reads;
        let outbox = &mut self.outbox;
        g.pending_reads.retain(|req| {
            if q_seq >= req.required_seq {
                let read_index = req.read_index.max(commit_index);
                if req.from_node == local_node {
                    completed_reads.push(ReadIndexResult {
                        tablet_id,
                        req_id: req.req_id,
                        read_index,
                        valid_until_ns: lease_deadline,
                        ok: true,
                    });
                } else {
                    outbox.push(OutboundMsg {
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
                false
            } else {
                true
            }
        });
    }
}
