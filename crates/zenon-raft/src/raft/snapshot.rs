use zenon_core::{Lsn, PAGE_SIZE, RaftTerm, Result, TabletId, ZenonError};
use zenon_storage::ColdPaxPage;

use crate::mode::NodeId;

use super::MultiRaftCore;
use super::state::{InstalledSnapshot, OutboundMsg, RaftMessage, RaftRole};

pub(super) struct InstallSnapshotReq {
    pub(super) tablet_id: TabletId,
    pub(super) term: RaftTerm,
    pub(super) leader_id: NodeId,
    pub(super) last_included_index: Lsn,
    pub(super) last_included_term: RaftTerm,
    pub(super) pax_pages_bytes: Vec<u8>,
    pub(super) hot_delta_bytes: Vec<u8>,
}

impl MultiRaftCore {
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

    pub(super) fn on_install_snapshot(&mut self, req: InstallSnapshotReq, now_ns: u64) {
        let InstallSnapshotReq {
            tablet_id,
            term,
            leader_id,
            last_included_index,
            last_included_term,
            pax_pages_bytes,
            hot_delta_bytes,
        } = req;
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
            self.tablets.mark_active(tablet_id);
            return;
        };

        if last_included_index > g.snapshot_index {
            let prefix_matches = g.term_at(last_included_index) == Some(last_included_term);
            if prefix_matches {
                g.advance_commit(g.commit_index.max(last_included_index));
            }
            if !prefix_matches || last_included_index >= g.last_log_index() {
                g.log.clear();
                g.committed_voters = g.voters.clone();
                g.committed_learners = g.learners.clone();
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

        let current_term = g.current_term;
        self.tablets.mark_active(tablet_id);
        self.outbox.push(OutboundMsg {
            to: leader_id,
            msg: RaftMessage::InstallSnapshotResp {
                tablet_id,
                term: current_term,
                follower_id: local_node,
                last_included_index,
                success: true,
            },
        });
    }

    pub(super) fn on_install_snapshot_resp(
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
            p.next_index = p.next_index.max(Lsn(last_included_index.0.saturating_add(1)));
            p.inflight_msgs = 0;
        }
    }
}

pub fn pack_cold_pax_pages(
    tablet_id: TabletId,
    lsn: Lsn,
    pages: &[ColdPaxPage],
) -> Result<Vec<u8>> {
    let total_bytes = pages
        .len()
        .checked_mul(PAGE_SIZE)
        .ok_or_else(|| ZenonError::InvalidArg("cold pax snapshot size overflow".into()))?;
    let mut out = Vec::with_capacity(total_bytes);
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
