use zenon_core::{
    BucketId, Lsn, NamespaceId, RaftTerm, Result, StorageEnv, TableId, TabletId, ZenonError,
};
use zenon_topology::{
    ConfChangeOp, META_TABLET_ID, MetaCommand, MetaState, NodeId, PeerMsgType, PlacementDriver,
    RaftRole, ReplicaDesc, TabletTopology, TopologyEpoch, TopologyMode, encode_peer_frame,
};

use crate::runtime::writer::lanes::IntraLaneMsg;

use super::DATA_TABLET_ID;
use super::raft_loop::ClusterRuntime;

pub(super) const IDENTITY_OP_FWD_TAG: u8 = 0x5A;
pub(super) const META_CMD_FWD_TAG: u8 = 0x5B;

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

    fn replicate_meta_cmd(&mut self, cmd: &MetaCommand, now_ns: u64) -> Result<()> {
        if self.is_meta_leader() {
            let _ = MetaState::propose_command(&mut self.raft, cmd, now_ns)?;
            self.persist_and_flush();
        } else if let Some(meta_leader) = self.raft.tablet(META_TABLET_ID).and_then(|g| g.leader_id)
            && meta_leader != self.local_node
            && let Ok(encoded) = serde_json::to_vec(cmd)
        {
            let mut payload = Vec::with_capacity(1 + encoded.len());
            payload.push(META_CMD_FWD_TAG);
            payload.extend_from_slice(&encoded);
            if encode_peer_frame(
                PeerMsgType::TopologyPush,
                self.local_node,
                &payload,
                &mut self.frame_scratch,
            )
            .is_ok()
            {
                let _ = self.transport.send_to(meta_leader, &self.frame_scratch);
            }
        }
        Ok(())
    }

    pub(crate) fn register_namespace_topology(
        &mut self,
        ns_id: NamespaceId,
        name: String,
        requested_shards: Option<u16>,
        requested_replicas: Option<u16>,
        now_ns: u64,
    ) -> Result<()> {
        let shards = self.effective_ns_shards(requested_shards);
        let replicas = self.effective_ns_replicas(requested_replicas);
        let planned = PlacementDriver::plan_namespace_shards(
            ns_id,
            shards,
            replicas,
            self.mode,
            &self.meta.nodes,
            &self.shard_lane_lut,
        )?;
        let cmd = MetaCommand::CreateNamespaceTopology {
            ns_id,
            name,
            shards,
            replicas,
            shard_tablets: planned,
        };
        let snap = self.meta.apply(cmd.clone())?;
        self.watch.publish(snap);
        self.sync_namespace_tablets_from_meta(now_ns);
        let _ = self.replicate_meta_cmd(&cmd, now_ns);
        Ok(())
    }

    pub(crate) fn alter_namespace_replicas(
        &mut self,
        ns_id: NamespaceId,
        new_replicas: u16,
        now_ns: u64,
    ) -> Result<()> {
        let ns = self
            .meta
            .namespaces
            .get(&ns_id)
            .cloned()
            .ok_or_else(|| ZenonError::NotFound(format!("namespace {} topology not found", ns_id.0)))?;
        let updated = PlacementDriver::plan_alter_namespace_replicas(
            &ns,
            new_replicas,
            &self.meta.nodes,
            &self.shard_lane_lut,
        )?;
        let cmd = MetaCommand::AlterNamespaceReplicas {
            ns_id,
            replicas: new_replicas,
            updated_tablets: updated,
        };
        let snap = self.meta.apply(cmd.clone())?;
        self.watch.publish(snap);
        self.sync_namespace_tablets_from_meta(now_ns);
        let _ = self.replicate_meta_cmd(&cmd, now_ns);
        Ok(())
    }

    pub(crate) fn drop_namespace_topology(&mut self, ns_id: NamespaceId, now_ns: u64) {
        let cmd = MetaCommand::DropNamespaceTopology { ns_id };
        if let Ok(snap) = self.meta.apply(cmd.clone()) {
            self.watch.publish(snap);
        }
        self.sync_namespace_tablets_from_meta(now_ns);
        let _ = self.replicate_meta_cmd(&cmd, now_ns);
    }

    pub(crate) fn sync_namespace_tablets_from_meta(&mut self, now_ns: u64) {
        let mut active_local: Vec<TabletId> = Vec::new();
        for ns in self.meta.namespaces.values() {
            for &tid in &ns.shard_tablets {
                let Some(topo) = self.meta.tablets.get(&tid) else {
                    continue;
                };
                if topo.replicas.iter().any(|r| r.node_id == self.local_node) {
                    active_local.push(tid);
                    let lane = zenon_core::decode_shard_tablet_id(tid)
                        .map_or(0, |(_, s)| self.shard_lane_lut.lane_for_shard(s));
                    if lane == 0 {
                        if self.raft.tablet(tid).is_none() {
                            let _ = self.raft.register_tablet(
                                tid,
                                topo.mode,
                                topo.replicas.clone(),
                                topo.leader,
                                now_ns,
                            );
                        }
                    } else {
                        let _ = self.intra_lane_mesh.send(
                            0,
                            lane,
                            IntraLaneMsg::RegisterShard {
                                tablet_id: tid,
                                mode: topo.mode,
                                replicas: topo.replicas.clone(),
                                leader: topo.leader,
                            },
                        );
                    }
                } else {
                    self.raft.unregister_tablet(tid);
                    if let Some((_, s)) = zenon_core::decode_shard_tablet_id(tid) {
                        let lane = self.shard_lane_lut.lane_for_shard(s);
                        if lane != 0 {
                            let _ = self
                                .intra_lane_mesh
                                .send(0, lane, IntraLaneMsg::UnregisterShard { tablet_id: tid });
                        }
                    }
                }
            }
        }
        let mut stale: Vec<TabletId> = Vec::new();
        for &tid in self.meta.tablets.keys() {
            if zenon_core::decode_shard_tablet_id(tid).is_some() && !active_local.contains(&tid) {
                stale.push(tid);
            }
        }
        for tid in stale {
            self.raft.unregister_tablet(tid);
            if let Some((_, s)) = zenon_core::decode_shard_tablet_id(tid) {
                let lane = self.shard_lane_lut.lane_for_shard(s);
                if lane != 0 {
                    let _ = self
                        .intra_lane_mesh
                        .send(0, lane, IntraLaneMsg::UnregisterShard { tablet_id: tid });
                }
            }
        }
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
        if let Ok(applied) = self
            .meta
            .apply_committed_meta_raft(&mut self.raft, &self.watch)
            && applied > 0
        {
            self.sync_namespace_tablets_from_meta(now_ns);
        }

        let (leader, hot_standby, lease_deadline_ns, replicas, voter_ids) = {
            let Some(g) = self.raft.tablet(DATA_TABLET_ID) else {
                return;
            };
            let reps: Vec<ReplicaDesc> =
                g.voters.iter().chain(g.learners.iter()).copied().collect();
            let vids: Vec<NodeId> = g.voters.iter().map(|v| v.node_id).collect();
            (
                g.leader_id,
                g.hot_standby(),
                g.lease_deadline_ns,
                reps,
                vids,
            )
        };

        let voters_changed = self.last_reported_voters != voter_ids;
        if self.mode == TopologyMode::Quorum
            && leader.is_some()
            && self
                .raft
                .tablet(META_TABLET_ID)
                .is_some_and(|g| g.role == RaftRole::Leader)
        {
            if self.last_meta_reported != Some((leader, hot_standby)) {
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
            if voters_changed {
                let cmd = MetaCommand::UpdateReplicas {
                    tablet_id: DATA_TABLET_ID,
                    replicas: replicas.clone(),
                    hot_standby,
                };
                let _ = MetaState::propose_command(&mut self.raft, &cmd, now_ns);
            }
        }

        if self.last_watch_reported != Some((leader, hot_standby)) || voters_changed {
            self.last_watch_reported = Some((leader, hot_standby));
            self.last_reported_voters = voter_ids;
            let next_epoch = TopologyEpoch(self.watch.current().epoch.0.max(self.meta.epoch.0) + 1);
            self.meta.epoch = next_epoch;
            if let Some(t) = self.meta.tablets.get_mut(&DATA_TABLET_ID) {
                t.leader = leader;
                t.hot_standby = hot_standby;
                t.lease_deadline_ns = lease_deadline_ns;
                t.replicas = replicas;
                t.epoch = next_epoch;
            }
            for t in self.meta.tablets.values_mut() {
                if zenon_core::decode_shard_tablet_id(t.tablet_id).is_some()
                    && let Some(g) = self.raft.tablet(t.tablet_id)
                    && g.leader_id.is_some()
                {
                    t.leader = g.leader_id;
                    t.hot_standby = g.hot_standby();
                    t.lease_deadline_ns = g.lease_deadline_ns;
                    t.epoch = next_epoch;
                }
            }
            self.watch.publish(self.meta.compile_snapshot());
        }
    }
}
