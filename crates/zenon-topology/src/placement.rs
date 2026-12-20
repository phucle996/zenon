use std::sync::Arc;

use hashbrown::{HashMap, HashSet};
use serde::{Deserialize, Serialize};
use zenon_core::{BucketId, CoreId, Lsn, RaftTerm, Result, TableId, TabletId, ZenonError};

use crate::mode::{
    META_TABLET_ID, NodeId, NodeInfo, ReplicaDesc, ReplicaRole, TabletTopology, TopologyEpoch,
    TopologyMode,
};
use crate::raft::{EntryPayload, MultiRaftCore};
use crate::snapshot::{TopologySnapshot, TopologyWatch};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MetaCommand {
    RegisterNode(NodeInfo),
    MarkNodeDown(NodeId),
    CreateTablet {
        tablet_id: TabletId,
        table_id: TableId,
        bucket_id: BucketId,
        min_key: Vec<u8>,
        max_key: Vec<u8>,
        mode: TopologyMode,
        replicas: Vec<ReplicaDesc>,
        leader: Option<NodeId>,
        hot_standby: Option<NodeId>,
    },
    SplitTablet {
        source_tablet: TabletId,
        new_tablet: TabletId,
        split_key: Vec<u8>,
        new_replicas: Vec<ReplicaDesc>,
        new_leader: Option<NodeId>,
        new_hot_standby: Option<NodeId>,
    },
    CoalesceTablets {
        left_tablet: TabletId,
        right_tablet: TabletId,
    },
    UpdateReplicas {
        tablet_id: TabletId,
        replicas: Vec<ReplicaDesc>,
        hot_standby: Option<NodeId>,
    },
    AdvanceLeader {
        tablet_id: TabletId,
        leader: Option<NodeId>,
        hot_standby: Option<NodeId>,
        lease_deadline_ns: u64,
    },
    IdentityOp(Vec<u8>),
}

pub struct MetaState {
    pub epoch: TopologyEpoch,
    pub mode: TopologyMode,
    pub local_node: NodeId,
    pub nodes: Vec<NodeInfo>,
    pub tablets: HashMap<TabletId, TabletTopology>,
    pub last_applied: Lsn,
    pub pending_identity_ops: Vec<Vec<u8>>,
}

impl MetaState {
    pub fn new(local_node: NodeId, mode: TopologyMode) -> Self {
        Self {
            epoch: TopologyEpoch(0),
            mode,
            local_node,
            nodes: Vec::new(),
            tablets: HashMap::new(),
            last_applied: Lsn(0),
            pending_identity_ops: Vec::new(),
        }
    }

    pub fn drain_identity_ops(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.pending_identity_ops)
    }

    pub fn compile_snapshot(&self) -> Arc<TopologySnapshot> {
        let tablet_list: Vec<TabletTopology> = self.tablets.values().cloned().collect();
        Arc::new(TopologySnapshot::build(
            self.epoch,
            self.mode,
            self.local_node,
            self.nodes.clone(),
            tablet_list,
        ))
    }

    pub fn apply(&mut self, cmd: MetaCommand) -> Result<Arc<TopologySnapshot>> {
        let next_epoch = TopologyEpoch(self.epoch.0 + 1);
        match cmd {
            MetaCommand::RegisterNode(info) => {
                if let Some(existing) = self.nodes.iter_mut().find(|n| n.id == info.id) {
                    *existing = info;
                } else {
                    self.nodes.push(info);
                }
            }
            MetaCommand::MarkNodeDown(node_id) => {
                if let Some(node) = self.nodes.iter_mut().find(|n| n.id == node_id) {
                    node.alive = false;
                } else {
                    return Err(ZenonError::NotFound(format!(
                        "node {:?} not found",
                        node_id
                    )));
                }
            }
            MetaCommand::CreateTablet {
                tablet_id,
                table_id,
                bucket_id,
                min_key,
                max_key,
                mode,
                replicas,
                leader,
                hot_standby,
            } => {
                if self.tablets.contains_key(&tablet_id) {
                    return Err(ZenonError::DuplicateKey(format!(
                        "tablet {:?} already exists",
                        tablet_id
                    )));
                }
                self.tablets.insert(
                    tablet_id,
                    TabletTopology {
                        tablet_id,
                        table_id,
                        bucket_id,
                        min_key,
                        max_key,
                        mode,
                        leader,
                        hot_standby,
                        replicas,
                        lease_deadline_ns: 0,
                        epoch: next_epoch,
                    },
                );
            }
            MetaCommand::SplitTablet {
                source_tablet,
                new_tablet,
                split_key,
                new_replicas,
                new_leader,
                new_hot_standby,
            } => {
                if self.tablets.contains_key(&new_tablet) {
                    return Err(ZenonError::DuplicateKey(format!(
                        "split target tablet {:?} already exists",
                        new_tablet
                    )));
                }
                let Some(src) = self.tablets.get_mut(&source_tablet) else {
                    return Err(ZenonError::NotFound(format!(
                        "source tablet {:?} not found",
                        source_tablet
                    )));
                };
                if split_key <= src.min_key || (!src.max_key.is_empty() && split_key >= src.max_key)
                {
                    return Err(ZenonError::InvalidArg("invalid tablet split_key".into()));
                }
                let old_max = std::mem::replace(&mut src.max_key, split_key.clone());
                src.epoch = next_epoch;
                let right = TabletTopology {
                    tablet_id: new_tablet,
                    table_id: src.table_id,
                    bucket_id: src.bucket_id,
                    min_key: split_key,
                    max_key: old_max,
                    mode: src.mode,
                    leader: new_leader,
                    hot_standby: new_hot_standby,
                    replicas: new_replicas,
                    lease_deadline_ns: 0,
                    epoch: next_epoch,
                };
                self.tablets.insert(new_tablet, right);
            }
            MetaCommand::CoalesceTablets {
                left_tablet,
                right_tablet,
            } => {
                let Some(right) = self.tablets.get(&right_tablet).cloned() else {
                    return Err(ZenonError::NotFound(format!(
                        "right tablet {:?} not found",
                        right_tablet
                    )));
                };
                let Some(left) = self.tablets.get_mut(&left_tablet) else {
                    return Err(ZenonError::NotFound(format!(
                        "left tablet {:?} not found",
                        left_tablet
                    )));
                };
                if left.table_id != right.table_id
                    || left.bucket_id != right.bucket_id
                    || left.max_key != right.min_key
                {
                    return Err(ZenonError::InvalidArg(
                        "tablets are not adjacent in the same bucket".into(),
                    ));
                }
                left.max_key = right.max_key;
                left.epoch = next_epoch;
                self.tablets.remove(&right_tablet);
            }
            MetaCommand::UpdateReplicas {
                tablet_id,
                replicas,
                hot_standby,
            } => {
                let Some(t) = self.tablets.get_mut(&tablet_id) else {
                    return Err(ZenonError::NotFound(format!(
                        "tablet {:?} not found",
                        tablet_id
                    )));
                };
                t.replicas = replicas;
                t.hot_standby = hot_standby;
                t.epoch = next_epoch;
            }
            MetaCommand::AdvanceLeader {
                tablet_id,
                leader,
                hot_standby,
                lease_deadline_ns,
            } => {
                let Some(t) = self.tablets.get_mut(&tablet_id) else {
                    return Err(ZenonError::NotFound(format!(
                        "tablet {:?} not found",
                        tablet_id
                    )));
                };
                t.leader = leader;
                t.hot_standby = hot_standby;
                t.lease_deadline_ns = lease_deadline_ns;
                t.epoch = next_epoch;
            }
            MetaCommand::IdentityOp(bytes) => {
                self.pending_identity_ops.push(bytes);
            }
        }
        self.epoch = next_epoch;
        Ok(self.compile_snapshot())
    }

    pub fn propose_command(
        raft: &mut MultiRaftCore,
        cmd: &MetaCommand,
        now_ns: u64,
    ) -> Result<(RaftTerm, Lsn)> {
        let bytes = serde_json::to_vec(cmd)
            .map_err(|e| ZenonError::InvalidArg(format!("meta command encode: {e}")))?;
        raft.propose(META_TABLET_ID, bytes, now_ns)
    }

    pub fn apply_committed_meta_raft(
        &mut self,
        raft: &mut MultiRaftCore,
        watch: &TopologyWatch,
    ) -> Result<usize> {
        let entries = raft.drain_committed(META_TABLET_ID);
        let mut applied = 0usize;
        let mut latest_snap = None;
        for entry in entries {
            self.last_applied = entry.index;
            if let EntryPayload::Data(bytes) = entry.payload {
                let cmd: MetaCommand = serde_json::from_slice(&bytes)
                    .map_err(|e| ZenonError::Corruption(format!("meta command decode: {e}")))?;
                latest_snap = Some(self.apply(cmd)?);
                applied += 1;
            }
        }
        if let Some(snap) = latest_snap {
            watch.publish(snap);
        }
        Ok(applied)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RebalanceStep {
    AddLearner {
        tablet_id: TabletId,
        replica: ReplicaDesc,
    },
    WaitSnapshot {
        tablet_id: TabletId,
        target: NodeId,
    },
    PromoteVoter {
        tablet_id: TabletId,
        target: NodeId,
    },
    TransferLeader {
        tablet_id: TabletId,
        target: NodeId,
    },
    RemoveVoter {
        tablet_id: TabletId,
        target: NodeId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebalancePlan {
    pub tablet_id: TabletId,
    pub steps: Vec<RebalanceStep>,
}

pub struct PlacementDriver;

impl PlacementDriver {
    pub fn select_replicas(
        nodes: &[NodeInfo],
        desired_voters: usize,
        core_id: CoreId,
        tablet_counts: &HashMap<NodeId, usize>,
    ) -> Result<Vec<ReplicaDesc>> {
        if desired_voters == 0 {
            return Err(ZenonError::InvalidArg("desired_voters must be > 0".into()));
        }
        let alive: Vec<&NodeInfo> = nodes.iter().filter(|n| n.alive).collect();
        if alive.len() < desired_voters {
            return Err(ZenonError::Full(format!(
                "need {} alive nodes, only {} available",
                desired_voters,
                alive.len()
            )));
        }

        let mut chosen: Vec<&NodeInfo> = Vec::with_capacity(desired_voters);
        let mut used_ids: HashSet<NodeId> = HashSet::with_capacity(desired_voters);
        let mut used_zones: HashSet<(&str, &str)> = HashSet::with_capacity(desired_voters);
        let mut used_racks: HashSet<(&str, &str, &str)> = HashSet::with_capacity(desired_voters);

        for _ in 0..desired_voters {
            let best = alive
                .iter()
                .copied()
                .filter(|n| !used_ids.contains(&n.id))
                .min_by_key(|n| {
                    let zone_dup = usize::from(
                        used_zones.contains(&(n.domain.region.as_str(), n.domain.zone.as_str())),
                    );
                    let rack_dup = usize::from(used_racks.contains(&(
                        n.domain.region.as_str(),
                        n.domain.zone.as_str(),
                        n.domain.rack.as_str(),
                    )));
                    let load = tablet_counts.get(&n.id).copied().unwrap_or(0);
                    (zone_dup, rack_dup, load, n.id)
                })
                .ok_or_else(|| ZenonError::Full("no candidate node available".into()))?;

            used_ids.insert(best.id);
            used_zones.insert((best.domain.region.as_str(), best.domain.zone.as_str()));
            used_racks.insert((
                best.domain.region.as_str(),
                best.domain.zone.as_str(),
                best.domain.rack.as_str(),
            ));
            chosen.push(best);
        }

        let mut replicas = Vec::with_capacity(chosen.len());
        for (idx, node) in chosen.into_iter().enumerate() {
            let role = if idx == 1 {
                ReplicaRole::HotStandby
            } else {
                ReplicaRole::Voter
            };
            replicas.push(ReplicaDesc {
                node_id: node.id,
                core_id,
                role,
            });
        }
        Ok(replicas)
    }

    pub fn elect_hot_standby(
        tablet: &TabletTopology,
        nodes: &[NodeInfo],
        replica_lsns: &[(NodeId, Lsn)],
    ) -> Option<NodeId> {
        let leader_zone = tablet
            .leader
            .and_then(|lid| nodes.iter().find(|n| n.id == lid))
            .map(|n| (n.domain.region.as_str(), n.domain.zone.as_str()));

        let mut best: Option<(Lsn, bool, NodeId)> = None;
        for r in &tablet.replicas {
            if !r.role.is_voter() || Some(r.node_id) == tablet.leader {
                continue;
            }
            let Some(info) = nodes.iter().find(|n| n.id == r.node_id && n.alive) else {
                continue;
            };
            let lsn = replica_lsns
                .iter()
                .find(|&&(id, _)| id == r.node_id)
                .map(|&(_, l)| l)
                .unwrap_or(Lsn(0));
            let distinct_zone = leader_zone
                .is_none_or(|lz| (info.domain.region.as_str(), info.domain.zone.as_str()) != lz);

            let replace = match best {
                None => true,
                Some((best_lsn, best_distinct, best_id)) => {
                    lsn > best_lsn
                        || (lsn == best_lsn && distinct_zone && !best_distinct)
                        || (lsn == best_lsn
                            && distinct_zone == best_distinct
                            && r.node_id < best_id)
                }
            };
            if replace {
                best = Some((lsn, distinct_zone, r.node_id));
            }
        }
        best.map(|(_, _, id)| id)
    }

    pub fn plan_move_replica(
        tablet: &TabletTopology,
        from_node: NodeId,
        to_replica: ReplicaDesc,
    ) -> Result<RebalancePlan> {
        if !tablet
            .replicas
            .iter()
            .any(|r| r.node_id == from_node && r.role.is_voter())
        {
            return Err(ZenonError::NotFound(format!(
                "source voter {:?} not found in tablet {:?}",
                from_node, tablet.tablet_id
            )));
        }
        if tablet
            .replicas
            .iter()
            .any(|r| r.node_id == to_replica.node_id)
        {
            return Err(ZenonError::DuplicateKey(format!(
                "target node {:?} already hosts tablet {:?}",
                to_replica.node_id, tablet.tablet_id
            )));
        }

        let mut learner = to_replica;
        learner.role = ReplicaRole::Learner;
        let mut steps = Vec::with_capacity(5);
        steps.push(RebalanceStep::AddLearner {
            tablet_id: tablet.tablet_id,
            replica: learner,
        });
        steps.push(RebalanceStep::WaitSnapshot {
            tablet_id: tablet.tablet_id,
            target: to_replica.node_id,
        });
        steps.push(RebalanceStep::PromoteVoter {
            tablet_id: tablet.tablet_id,
            target: to_replica.node_id,
        });
        if tablet.leader == Some(from_node) {
            let target = tablet
                .hot_standby
                .filter(|&hs| hs != from_node)
                .unwrap_or(to_replica.node_id);
            steps.push(RebalanceStep::TransferLeader {
                tablet_id: tablet.tablet_id,
                target,
            });
        }
        steps.push(RebalanceStep::RemoveVoter {
            tablet_id: tablet.tablet_id,
            target: from_node,
        });

        Ok(RebalancePlan {
            tablet_id: tablet.tablet_id,
            steps,
        })
    }

    pub fn plan_rebalance(snapshot: &TopologySnapshot, core_id: CoreId) -> Vec<RebalancePlan> {
        let mut counts: HashMap<NodeId, usize> = HashMap::new();
        for t in snapshot.tablets.values() {
            for r in &t.replicas {
                if r.role.is_voter() {
                    *counts.entry(r.node_id).or_insert(0) += 1;
                }
            }
        }

        let mut tablet_ids: Vec<TabletId> = snapshot.tablets.keys().copied().collect();
        tablet_ids.sort_unstable();
        let mut plans = Vec::new();

        for tid in tablet_ids {
            let tablet = &snapshot.tablets[&tid];
            if tablet.mode != TopologyMode::Quorum {
                continue;
            }
            let dead_voter = tablet
                .replicas
                .iter()
                .find(|r| r.role.is_voter() && snapshot.node(r.node_id).is_some_and(|n| !n.alive));
            let Some(dead) = dead_voter else {
                continue;
            };

            let existing_zones: HashSet<(&str, &str)> = tablet
                .replicas
                .iter()
                .filter(|r| r.node_id != dead.node_id && r.role.is_voter())
                .filter_map(|r| snapshot.node(r.node_id))
                .map(|n| (n.domain.region.as_str(), n.domain.zone.as_str()))
                .collect();

            let replacement = snapshot
                .nodes
                .iter()
                .filter(|n| n.alive && !tablet.replicas.iter().any(|r| r.node_id == n.id))
                .min_by_key(|n| {
                    let dup_zone = usize::from(
                        existing_zones
                            .contains(&(n.domain.region.as_str(), n.domain.zone.as_str())),
                    );
                    let load = counts.get(&n.id).copied().unwrap_or(0);
                    (dup_zone, load, n.id)
                });

            if let Some(target_node) = replacement
                && let Ok(plan) = Self::plan_move_replica(
                    tablet,
                    dead.node_id,
                    ReplicaDesc {
                        node_id: target_node.id,
                        core_id,
                        role: ReplicaRole::Learner,
                    },
                )
            {
                *counts.entry(target_node.id).or_insert(0) += 1;
                plans.push(plan);
            }
        }
        plans
    }
}
