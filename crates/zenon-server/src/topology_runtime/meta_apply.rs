use std::sync::Arc;

use zenon_core::{BucketId, Lsn, RaftTerm, Result, StorageEnv, TableId, ZenonError};
use zenon_topology::{
    ConfChangeOp, META_TABLET_ID, MetaCommand, MetaState, NodeId, PeerMsgType, PlacementDriver,
    RaftRole, ReplicaDesc, TabletTopology, TopologyEpoch, TopologyMode, TopologySnapshot,
    encode_peer_frame,
};

use super::DATA_TABLET_ID;
use super::raft_loop::ClusterRuntime;

pub(super) const IDENTITY_OP_FWD_TAG: u8 = 0x5A;

impl<E: StorageEnv> ClusterRuntime<E> {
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

    pub(super) fn maybe_assign_hot_standby(&mut self, now_ns: u64) {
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

    pub(super) fn sync_meta_and_watch(&mut self, now_ns: u64) {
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
}
