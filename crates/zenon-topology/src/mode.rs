use serde::{Deserialize, Serialize};
use zenon_core::{BucketId, CoreId, NamespaceId, TableId, TabletId};

pub const META_TABLET_ID: TabletId = TabletId(0);

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct NodeId(pub u32);

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct TopologyEpoch(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum TopologyMode {
    #[default]
    Standalone,
    Quorum,
    LocalAsync,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReplicaRole {
    Voter,
    HotStandby,
    Learner,
    Spare,
}

impl ReplicaRole {
    #[inline(always)]
    pub const fn is_voter(self) -> bool {
        matches!(self, Self::Voter | Self::HotStandby)
    }

    #[inline(always)]
    pub const fn is_spare(self) -> bool {
        matches!(self, Self::Spare)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FailureDomain {
    pub region: String,
    pub zone: String,
    pub rack: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeInfo {
    pub id: NodeId,
    pub client_addr: String,
    pub peer_addr: String,
    pub domain: FailureDomain,
    pub alive: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaDesc {
    pub node_id: NodeId,
    pub core_id: CoreId,
    pub role: ReplicaRole,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabletTopology {
    pub tablet_id: TabletId,
    pub table_id: TableId,
    pub bucket_id: BucketId,
    pub min_key: Vec<u8>,
    pub max_key: Vec<u8>,
    pub mode: TopologyMode,
    pub leader: Option<NodeId>,
    pub hot_standby: Option<NodeId>,
    pub replicas: Vec<ReplicaDesc>,
    pub lease_deadline_ns: u64,
    pub epoch: TopologyEpoch,
}

impl TabletTopology {
    #[inline]
    pub fn voter_count(&self) -> usize {
        self.replicas.iter().filter(|r| r.role.is_voter()).count()
    }

    #[inline]
    pub fn replica(&self, node_id: NodeId) -> Option<ReplicaDesc> {
        self.replicas.iter().copied().find(|r| r.node_id == node_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceTopology {
    pub ns_id: NamespaceId,
    pub name: String,
    pub shards: u16,
    pub replicas: u16,
    pub shard_tablets: Vec<TabletId>,
}
