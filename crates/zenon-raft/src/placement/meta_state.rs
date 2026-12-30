use std::sync::Arc;

use hashbrown::{HashMap, HashSet};
use serde::{Deserialize, Serialize};
use zenon_core::{
    BucketId, Lsn, MAX_NAMESPACE_SHARDS, NamespaceId, RaftTerm, Result, TableId, TabletId,
    ZenonError,
};

use crate::mode::{
    META_TABLET_ID, NamespaceTopology, NodeId, NodeInfo, ReplicaDesc, TabletTopology,
    TopologyEpoch, TopologyMode,
};
use crate::raft::{EntryPayload, MultiRaftCore};
use crate::snapshot::{TopologySnapshot, TopologyWatch};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardReplicaUpdate {
    pub tablet_id: TabletId,
    pub replicas: Vec<ReplicaDesc>,
    pub hot_standby: Option<NodeId>,
}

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
    CreateNamespaceTopology {
        ns_id: NamespaceId,
        name: String,
        shards: u16,
        replicas: u16,
        shard_tablets: Vec<TabletTopology>,
    },
    AlterNamespaceReplicas {
        ns_id: NamespaceId,
        replicas: u16,
        updated_tablets: Vec<ShardReplicaUpdate>,
    },
    DropNamespaceTopology {
        ns_id: NamespaceId,
    },
    LeaseSequenceBlock {
        table_id: TableId,
        col_idx: u16,
        shard_idx: u16,
        block_len: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantedSequenceLease {
    pub table_id: TableId,
    pub col_idx: u16,
    pub shard_idx: u16,
    pub start_inclusive: i64,
    pub block_len: u32,
}

pub struct MetaState {
    pub epoch: TopologyEpoch,
    pub mode: TopologyMode,
    pub local_node: NodeId,
    pub nodes: Vec<NodeInfo>,
    pub tablets: HashMap<TabletId, TabletTopology>,
    pub namespaces: HashMap<NamespaceId, NamespaceTopology>,
    pub seq_high_water: HashMap<(TableId, u16), i64>,
    pub last_applied: Lsn,
    pub pending_identity_ops: Vec<Vec<u8>>,
    pub pending_sequence_leases: Vec<GrantedSequenceLease>,
}

impl MetaState {
    pub fn new(local_node: NodeId, mode: TopologyMode) -> Self {
        Self {
            epoch: TopologyEpoch(0),
            mode,
            local_node,
            nodes: Vec::new(),
            tablets: HashMap::new(),
            namespaces: HashMap::new(),
            seq_high_water: HashMap::new(),
            last_applied: Lsn(0),
            pending_identity_ops: Vec::new(),
            pending_sequence_leases: Vec::new(),
        }
    }

    pub fn drain_identity_ops(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.pending_identity_ops)
    }

    pub fn drain_sequence_leases(&mut self) -> Vec<GrantedSequenceLease> {
        std::mem::take(&mut self.pending_sequence_leases)
    }

    pub fn compile_snapshot(&self) -> Arc<TopologySnapshot> {
        let tablet_list: Vec<TabletTopology> = self.tablets.values().cloned().collect();
        let ns_list: Vec<NamespaceTopology> = self.namespaces.values().cloned().collect();
        Arc::new(TopologySnapshot::build_with_namespaces(
            self.epoch,
            self.mode,
            self.local_node,
            self.nodes.clone(),
            tablet_list,
            ns_list,
        ))
    }

    pub fn apply_in_place(&mut self, cmd: MetaCommand) -> Result<()> {
        let next_epoch = TopologyEpoch(self.epoch.0.saturating_add(1));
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
            MetaCommand::CreateNamespaceTopology {
                ns_id,
                name,
                shards,
                replicas,
                shard_tablets,
            } => {
                if shards == 0 || shards > MAX_NAMESPACE_SHARDS {
                    return Err(ZenonError::InvalidArg(
                        "invalid namespace shard count".into(),
                    ));
                }
                if replicas == 0 || (replicas & 1) == 0 {
                    return Err(ZenonError::InvalidArg(
                        "namespace replicas must be an odd integer >= 1".into(),
                    ));
                }
                if shard_tablets.len() != shards as usize {
                    return Err(ZenonError::InvalidArg(
                        "namespace shard_tablets count does not match shards".into(),
                    ));
                }
                if self.namespaces.contains_key(&ns_id) {
                    return Err(ZenonError::DuplicateKey(format!(
                        "namespace {:?} topology already exists",
                        ns_id
                    )));
                }
                let mut seen = HashSet::with_capacity(shard_tablets.len());
                for topo in &shard_tablets {
                    if self.tablets.contains_key(&topo.tablet_id) || !seen.insert(topo.tablet_id) {
                        return Err(ZenonError::DuplicateKey(format!(
                            "tablet {:?} already exists",
                            topo.tablet_id
                        )));
                    }
                }
                let mut tids = Vec::with_capacity(shard_tablets.len());
                for mut topo in shard_tablets {
                    topo.epoch = next_epoch;
                    tids.push(topo.tablet_id);
                    self.tablets.insert(topo.tablet_id, topo);
                }
                self.namespaces.insert(
                    ns_id,
                    NamespaceTopology {
                        ns_id,
                        name,
                        shards,
                        replicas,
                        shard_tablets: tids,
                    },
                );
            }
            MetaCommand::AlterNamespaceReplicas {
                ns_id,
                replicas,
                updated_tablets,
            } => {
                if replicas == 0 || (replicas & 1) == 0 {
                    return Err(ZenonError::InvalidArg(
                        "namespace replicas must be an odd integer >= 1".into(),
                    ));
                }
                let Some(ns) = self.namespaces.get_mut(&ns_id) else {
                    return Err(ZenonError::NotFound(format!(
                        "namespace {:?} topology not found",
                        ns_id
                    )));
                };
                ns.replicas = replicas;
                for upd in updated_tablets {
                    if let Some(t) = self.tablets.get_mut(&upd.tablet_id) {
                        t.replicas = upd.replicas;
                        t.hot_standby = upd.hot_standby;
                        t.epoch = next_epoch;
                    }
                }
            }
            MetaCommand::DropNamespaceTopology { ns_id } => {
                if let Some(ns) = self.namespaces.remove(&ns_id) {
                    for tid in ns.shard_tablets {
                        self.tablets.remove(&tid);
                    }
                }
            }
            MetaCommand::LeaseSequenceBlock {
                table_id,
                col_idx,
                shard_idx,
                block_len,
            } => {
                let len = i64::from(block_len.max(1));
                let entry = self.seq_high_water.entry((table_id, col_idx)).or_insert(0);
                let start = entry
                    .checked_add(1)
                    .ok_or_else(|| ZenonError::InvalidArg("sequence high-water overflow".into()))?;
                let next_hw = entry
                    .checked_add(len)
                    .ok_or_else(|| ZenonError::InvalidArg("sequence block overflow".into()))?;
                *entry = next_hw;
                self.pending_sequence_leases.push(GrantedSequenceLease {
                    table_id,
                    col_idx,
                    shard_idx,
                    start_inclusive: start,
                    block_len: block_len.max(1),
                });
            }
        }
        self.epoch = next_epoch;
        Ok(())
    }

    pub fn apply(&mut self, cmd: MetaCommand) -> Result<Arc<TopologySnapshot>> {
        self.apply_in_place(cmd)?;
        Ok(self.compile_snapshot())
    }

    pub fn propose_command(
        raft: &mut MultiRaftCore,
        cmd: &MetaCommand,
        now_ns: u64,
    ) -> Result<(RaftTerm, Lsn)> {
        let mut bytes = Vec::with_capacity(64);
        super::codec::encode_meta_cmd_into(cmd, &mut bytes)?;
        raft.propose(META_TABLET_ID, bytes, now_ns)
    }

    pub fn apply_committed_meta_raft(
        &mut self,
        raft: &mut MultiRaftCore,
        watch: &TopologyWatch,
    ) -> Result<usize> {
        let entries = raft.drain_committed(META_TABLET_ID);
        let mut applied = 0usize;
        for entry in entries {
            if let EntryPayload::Data(bytes) = entry.payload {
                let cmd = super::codec::decode_meta_cmd(&bytes)?;
                match self.apply_in_place(cmd) {
                    Ok(()) => applied += 1,
                    Err(ZenonError::DuplicateKey(_) | ZenonError::NotFound(_)) => {}
                    Err(e) => {
                        if applied > 0 {
                            watch.publish(self.compile_snapshot());
                        }
                        return Err(e);
                    }
                }
            }
            self.last_applied = entry.index;
        }
        if applied > 0 {
            watch.publish(self.compile_snapshot());
        }
        Ok(applied)
    }
}
