use hashbrown::{HashMap, HashSet};
use serde::{Deserialize, Serialize};
use zenon_core::{
    BucketId, CoreId, Lsn, MAX_NAMESPACE_SHARDS, NamespaceId, Result, ShardLaneLut, TableId,
    TabletId, ZenonError, encode_shard_tablet_id,
};

use crate::mode::{
    NamespaceTopology, NodeId, NodeInfo, ReplicaDesc, ReplicaRole, TabletTopology, TopologyEpoch,
    TopologyMode,
};
use crate::snapshot::TopologySnapshot;

use super::meta_state::ShardReplicaUpdate;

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

    pub fn plan_namespace_shards(
        ns_id: NamespaceId,
        shards: u16,
        replicas: u16,
        mode: TopologyMode,
        nodes: &[NodeInfo],
        shard_lane_lut: &ShardLaneLut,
    ) -> Result<Vec<TabletTopology>> {
        if shards == 0 || shards > MAX_NAMESPACE_SHARDS {
            return Err(ZenonError::InvalidArg(format!(
                "SHARDS must be in 1..={MAX_NAMESPACE_SHARDS}"
            )));
        }
        if replicas == 0 || (replicas & 1) == 0 {
            return Err(ZenonError::InvalidArg(
                "REPLICAS must be an odd integer >= 1".into(),
            ));
        }
        let mut alive: Vec<&NodeInfo> = nodes.iter().filter(|n| n.alive).collect();
        alive.sort_unstable_by_key(|n| n.id);
        if alive.is_empty() {
            return Err(ZenonError::Full("no alive voter nodes available".into()));
        }
        let rf = replicas as usize;
        if rf > alive.len() {
            return Err(ZenonError::InvalidArg(format!(
                "REPLICAS ({rf}) exceeds available voter nodes ({})",
                alive.len()
            )));
        }

        let mut out = Vec::with_capacity(shards as usize);
        let voter_count = alive.len();
        let mut leader_idx = (ns_id.0 as usize) % voter_count;
        for s in 0..shards {
            let leader_node = alive[leader_idx].id;
            let core_id = CoreId(shard_lane_lut.lane_for_shard(s) as u16);

            let mut selected_ids = Vec::with_capacity(rf);
            selected_ids.push(leader_node);
            let mut used_zones: HashSet<(&str, &str)> = HashSet::with_capacity(rf);
            used_zones.insert((
                alive[leader_idx].domain.region.as_str(),
                alive[leader_idx].domain.zone.as_str(),
            ));

            while selected_ids.len() < rf {
                let mut best_cand: Option<(usize, usize, NodeId)> = None;
                for offset in 1..voter_count {
                    let mut cand_idx = leader_idx + offset;
                    if cand_idx >= voter_count {
                        cand_idx -= voter_count;
                    }
                    let cand = alive[cand_idx];
                    if selected_ids.contains(&cand.id) {
                        continue;
                    }
                    let dup_zone = usize::from(used_zones.contains(&(
                        cand.domain.region.as_str(),
                        cand.domain.zone.as_str(),
                    )));
                    let score = (dup_zone, offset, cand.id);
                    if best_cand.is_none_or(|cur| score < cur) {
                        best_cand = Some(score);
                    }
                }
                let (_, chosen_offset, chosen_id) = best_cand
                    .ok_or_else(|| ZenonError::Full("insufficient nodes for replicas".into()))?;
                let mut chosen_idx = leader_idx + chosen_offset;
                if chosen_idx >= voter_count {
                    chosen_idx -= voter_count;
                }
                let cand = alive[chosen_idx];
                used_zones.insert((cand.domain.region.as_str(), cand.domain.zone.as_str()));
                selected_ids.push(chosen_id);
            }

            let hot_standby = selected_ids.get(1).copied();
            let rep_descs: Vec<ReplicaDesc> = selected_ids
                .iter()
                .enumerate()
                .map(|(idx, &node_id)| ReplicaDesc {
                    node_id,
                    core_id,
                    role: if idx == 1 {
                        ReplicaRole::HotStandby
                    } else {
                        ReplicaRole::Voter
                    },
                })
                .collect();

            out.push(TabletTopology {
                tablet_id: encode_shard_tablet_id(ns_id, s),
                table_id: TableId(ns_id.0),
                bucket_id: BucketId(s),
                min_key: Vec::new(),
                max_key: Vec::new(),
                mode,
                leader: Some(leader_node),
                hot_standby,
                replicas: rep_descs,
                lease_deadline_ns: 0,
                epoch: TopologyEpoch(0),
            });

            leader_idx += 1;
            if leader_idx == voter_count {
                leader_idx = 0;
            }
        }
        Ok(out)
    }

    pub fn plan_alter_namespace_replicas(
        ns: &NamespaceTopology,
        new_replicas: u16,
        nodes: &[NodeInfo],
        shard_lane_lut: &ShardLaneLut,
    ) -> Result<Vec<ShardReplicaUpdate>> {
        let planned = Self::plan_namespace_shards(
            ns.ns_id,
            ns.shards,
            new_replicas,
            TopologyMode::Quorum,
            nodes,
            shard_lane_lut,
        )?;
        Ok(planned
            .into_iter()
            .map(|t| ShardReplicaUpdate {
                tablet_id: t.tablet_id,
                replicas: t.replicas,
                hot_standby: t.hot_standby,
            })
            .collect())
    }
}
