use zenon_core::{BucketId, CoreId, NamespaceId, NodeId, Result, TableId, TabletId, ZenonError};

use crate::mode::{
    FailureDomain, NodeInfo, ReplicaDesc, ReplicaRole, TabletTopology, TopologyEpoch, TopologyMode,
};

use super::meta_state::{MetaCommand, ShardReplicaUpdate};

const META_WIRE_MAGIC: u8 = 0x4D;
const META_WIRE_VERSION: u8 = 1;
const MAX_META_ITEMS: usize = 4096;
const MAX_META_BYTES: usize = 16 * 1024 * 1024;

const TAG_REGISTER_NODE: u8 = 1;
const TAG_MARK_NODE_DOWN: u8 = 2;
const TAG_CREATE_TABLET: u8 = 3;
const TAG_SPLIT_TABLET: u8 = 4;
const TAG_COALESCE_TABLETS: u8 = 5;
const TAG_UPDATE_REPLICAS: u8 = 6;
const TAG_ADVANCE_LEADER: u8 = 7;
const TAG_IDENTITY_OP: u8 = 8;
const TAG_CREATE_NS_TOPO: u8 = 9;
const TAG_ALTER_NS_REPLICAS: u8 = 10;
const TAG_DROP_NS_TOPO: u8 = 11;
const TAG_LEASE_SEQ_BLOCK: u8 = 12;

#[cold]
#[inline(never)]
fn err_meta(msg: &'static str) -> ZenonError {
    ZenonError::Corruption(msg.into())
}

#[inline(always)]
fn mode_to_u8(m: TopologyMode) -> u8 {
    match m {
        TopologyMode::Standalone => 0,
        TopologyMode::Quorum => 1,
        TopologyMode::LocalAsync => 2,
    }
}

#[inline(always)]
fn mode_from_u8(v: u8) -> Result<TopologyMode> {
    match v {
        0 => Ok(TopologyMode::Standalone),
        1 => Ok(TopologyMode::Quorum),
        2 => Ok(TopologyMode::LocalAsync),
        _ => Err(err_meta("invalid topology mode")),
    }
}

#[inline(always)]
fn role_to_u8(r: ReplicaRole) -> u8 {
    match r {
        ReplicaRole::Voter => 0,
        ReplicaRole::HotStandby => 1,
        ReplicaRole::Learner => 2,
        ReplicaRole::Spare => 3,
    }
}

#[inline(always)]
fn role_from_u8(v: u8) -> Result<ReplicaRole> {
    match v {
        0 => Ok(ReplicaRole::Voter),
        1 => Ok(ReplicaRole::HotStandby),
        2 => Ok(ReplicaRole::Learner),
        3 => Ok(ReplicaRole::Spare),
        _ => Err(err_meta("invalid replica role")),
    }
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<()> {
    let len = u16::try_from(s.len())
        .map_err(|_| ZenonError::InvalidArg("meta string exceeds u16::MAX".into()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<()> {
    if b.len() > MAX_META_BYTES {
        return Err(ZenonError::InvalidArg("meta bytes exceed limit".into()));
    }
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn put_opt_node(out: &mut Vec<u8>, opt: Option<NodeId>) {
    match opt {
        Some(n) => {
            out.push(1);
            out.extend_from_slice(&n.0.to_le_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&0u32.to_le_bytes());
        }
    }
}

fn put_replicas(out: &mut Vec<u8>, reps: &[ReplicaDesc]) -> Result<()> {
    if reps.len() > MAX_META_ITEMS {
        return Err(ZenonError::InvalidArg("meta replica count exceeds limit".into()));
    }
    out.extend_from_slice(&(reps.len() as u16).to_le_bytes());
    for r in reps {
        out.extend_from_slice(&r.node_id.0.to_le_bytes());
        out.extend_from_slice(&r.core_id.0.to_le_bytes());
        out.push(role_to_u8(r.role));
    }
    Ok(())
}

fn put_tablet_topo(out: &mut Vec<u8>, t: &TabletTopology) -> Result<()> {
    out.extend_from_slice(&t.tablet_id.0.to_le_bytes());
    out.extend_from_slice(&t.table_id.0.to_le_bytes());
    out.extend_from_slice(&t.bucket_id.0.to_le_bytes());
    put_bytes(out, &t.min_key)?;
    put_bytes(out, &t.max_key)?;
    out.push(mode_to_u8(t.mode));
    put_opt_node(out, t.leader);
    put_opt_node(out, t.hot_standby);
    put_replicas(out, &t.replicas)?;
    out.extend_from_slice(&t.lease_deadline_ns.to_le_bytes());
    out.extend_from_slice(&t.epoch.0.to_le_bytes());
    Ok(())
}

struct MetaReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> MetaReader<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take_u8(&mut self) -> Result<u8> {
        let Some(&b) = self.buf.get(self.pos) else {
            return Err(err_meta("truncated meta command"));
        };
        self.pos += 1;
        Ok(b)
    }

    fn take_bool(&mut self) -> Result<bool> {
        match self.take_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(err_meta("invalid meta bool")),
        }
    }

    fn take_u16(&mut self) -> Result<u16> {
        let end = self.pos.checked_add(2).ok_or_else(|| err_meta("meta overflow"))?;
        let s = self.buf.get(self.pos..end).ok_or_else(|| err_meta("truncated meta u16"))?;
        self.pos = end;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn take_u32(&mut self) -> Result<u32> {
        let end = self.pos.checked_add(4).ok_or_else(|| err_meta("meta overflow"))?;
        let s = self.buf.get(self.pos..end).ok_or_else(|| err_meta("truncated meta u32"))?;
        self.pos = end;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn take_u64(&mut self) -> Result<u64> {
        let end = self.pos.checked_add(8).ok_or_else(|| err_meta("meta overflow"))?;
        let s = self.buf.get(self.pos..end).ok_or_else(|| err_meta("truncated meta u64"))?;
        self.pos = end;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn take_str(&mut self) -> Result<String> {
        let len = self.take_u16()? as usize;
        let end = self.pos.checked_add(len).ok_or_else(|| err_meta("meta overflow"))?;
        let s = self.buf.get(self.pos..end).ok_or_else(|| err_meta("truncated meta string"))?;
        self.pos = end;
        std::str::from_utf8(s)
            .map(str::to_owned)
            .map_err(|_| err_meta("invalid utf8 in meta string"))
    }

    fn take_bytes(&mut self) -> Result<Vec<u8>> {
        let len = self.take_u32()? as usize;
        if len > MAX_META_BYTES {
            return Err(err_meta("meta bytes exceed limit"));
        }
        let end = self.pos.checked_add(len).ok_or_else(|| err_meta("meta overflow"))?;
        let s = self.buf.get(self.pos..end).ok_or_else(|| err_meta("truncated meta bytes"))?;
        self.pos = end;
        Ok(s.to_vec())
    }

    fn take_opt_node(&mut self) -> Result<Option<NodeId>> {
        let has = self.take_bool()?;
        let id = self.take_u32()?;
        Ok(has.then_some(NodeId(id)))
    }

    fn take_replicas(&mut self) -> Result<Vec<ReplicaDesc>> {
        let count = self.take_u16()? as usize;
        if count > MAX_META_ITEMS
            || count.checked_mul(7).is_none_or(|min_b| min_b > self.remaining())
        {
            return Err(err_meta("meta replicas count exceeds payload"));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let node_id = NodeId(self.take_u32()?);
            let core_id = CoreId(self.take_u16()?);
            let role = role_from_u8(self.take_u8()?)?;
            out.push(ReplicaDesc {
                node_id,
                core_id,
                role,
            });
        }
        Ok(out)
    }

    fn take_tablet_topo(&mut self) -> Result<TabletTopology> {
        Ok(TabletTopology {
            tablet_id: TabletId(self.take_u64()?),
            table_id: TableId(self.take_u32()?),
            bucket_id: BucketId(self.take_u16()?),
            min_key: self.take_bytes()?,
            max_key: self.take_bytes()?,
            mode: mode_from_u8(self.take_u8()?)?,
            leader: self.take_opt_node()?,
            hot_standby: self.take_opt_node()?,
            replicas: self.take_replicas()?,
            lease_deadline_ns: self.take_u64()?,
            epoch: TopologyEpoch(self.take_u64()?),
        })
    }
}

pub fn encode_meta_cmd_into(cmd: &MetaCommand, out: &mut Vec<u8>) -> Result<()> {
    out.push(META_WIRE_MAGIC);
    out.push(META_WIRE_VERSION);
    match cmd {
        MetaCommand::RegisterNode(info) => {
            out.push(TAG_REGISTER_NODE);
            out.extend_from_slice(&info.id.0.to_le_bytes());
            put_str(out, &info.client_addr)?;
            put_str(out, &info.peer_addr)?;
            put_str(out, &info.domain.region)?;
            put_str(out, &info.domain.zone)?;
            put_str(out, &info.domain.rack)?;
            out.push(u8::from(info.alive));
        }
        MetaCommand::MarkNodeDown(id) => {
            out.push(TAG_MARK_NODE_DOWN);
            out.extend_from_slice(&id.0.to_le_bytes());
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
            out.push(TAG_CREATE_TABLET);
            out.extend_from_slice(&tablet_id.0.to_le_bytes());
            out.extend_from_slice(&table_id.0.to_le_bytes());
            out.extend_from_slice(&bucket_id.0.to_le_bytes());
            put_bytes(out, min_key)?;
            put_bytes(out, max_key)?;
            out.push(mode_to_u8(*mode));
            put_replicas(out, replicas)?;
            put_opt_node(out, *leader);
            put_opt_node(out, *hot_standby);
        }
        MetaCommand::SplitTablet {
            source_tablet,
            new_tablet,
            split_key,
            new_replicas,
            new_leader,
            new_hot_standby,
        } => {
            out.push(TAG_SPLIT_TABLET);
            out.extend_from_slice(&source_tablet.0.to_le_bytes());
            out.extend_from_slice(&new_tablet.0.to_le_bytes());
            put_bytes(out, split_key)?;
            put_replicas(out, new_replicas)?;
            put_opt_node(out, *new_leader);
            put_opt_node(out, *new_hot_standby);
        }
        MetaCommand::CoalesceTablets {
            left_tablet,
            right_tablet,
        } => {
            out.push(TAG_COALESCE_TABLETS);
            out.extend_from_slice(&left_tablet.0.to_le_bytes());
            out.extend_from_slice(&right_tablet.0.to_le_bytes());
        }
        MetaCommand::UpdateReplicas {
            tablet_id,
            replicas,
            hot_standby,
        } => {
            out.push(TAG_UPDATE_REPLICAS);
            out.extend_from_slice(&tablet_id.0.to_le_bytes());
            put_replicas(out, replicas)?;
            put_opt_node(out, *hot_standby);
        }
        MetaCommand::AdvanceLeader {
            tablet_id,
            leader,
            hot_standby,
            lease_deadline_ns,
        } => {
            out.push(TAG_ADVANCE_LEADER);
            out.extend_from_slice(&tablet_id.0.to_le_bytes());
            put_opt_node(out, *leader);
            put_opt_node(out, *hot_standby);
            out.extend_from_slice(&lease_deadline_ns.to_le_bytes());
        }
        MetaCommand::IdentityOp(bytes) => {
            out.push(TAG_IDENTITY_OP);
            put_bytes(out, bytes)?;
        }
        MetaCommand::CreateNamespaceTopology {
            ns_id,
            name,
            shards,
            replicas,
            shard_tablets,
        } => {
            if shard_tablets.len() > MAX_META_ITEMS {
                return Err(ZenonError::InvalidArg("shard_tablets exceeds limit".into()));
            }
            out.push(TAG_CREATE_NS_TOPO);
            out.extend_from_slice(&ns_id.0.to_le_bytes());
            put_str(out, name)?;
            out.extend_from_slice(&shards.to_le_bytes());
            out.extend_from_slice(&replicas.to_le_bytes());
            out.extend_from_slice(&(shard_tablets.len() as u16).to_le_bytes());
            for t in shard_tablets {
                put_tablet_topo(out, t)?;
            }
        }
        MetaCommand::AlterNamespaceReplicas {
            ns_id,
            replicas,
            updated_tablets,
        } => {
            if updated_tablets.len() > MAX_META_ITEMS {
                return Err(ZenonError::InvalidArg("updated_tablets exceeds limit".into()));
            }
            out.push(TAG_ALTER_NS_REPLICAS);
            out.extend_from_slice(&ns_id.0.to_le_bytes());
            out.extend_from_slice(&replicas.to_le_bytes());
            out.extend_from_slice(&(updated_tablets.len() as u16).to_le_bytes());
            for u in updated_tablets {
                out.extend_from_slice(&u.tablet_id.0.to_le_bytes());
                put_replicas(out, &u.replicas)?;
                put_opt_node(out, u.hot_standby);
            }
        }
        MetaCommand::DropNamespaceTopology { ns_id } => {
            out.push(TAG_DROP_NS_TOPO);
            out.extend_from_slice(&ns_id.0.to_le_bytes());
        }
        MetaCommand::LeaseSequenceBlock {
            table_id,
            col_idx,
            shard_idx,
            block_len,
        } => {
            out.push(TAG_LEASE_SEQ_BLOCK);
            out.extend_from_slice(&table_id.0.to_le_bytes());
            out.extend_from_slice(&col_idx.to_le_bytes());
            out.extend_from_slice(&shard_idx.to_le_bytes());
            out.extend_from_slice(&block_len.to_le_bytes());
        }
    }
    Ok(())
}

pub fn decode_meta_cmd(buf: &[u8]) -> Result<MetaCommand> {
    let mut r = MetaReader::new(buf);
    if r.take_u8()? != META_WIRE_MAGIC || r.take_u8()? != META_WIRE_VERSION {
        return Err(err_meta("invalid meta command header"));
    }
    let cmd = match r.take_u8()? {
        TAG_REGISTER_NODE => MetaCommand::RegisterNode(NodeInfo {
            id: NodeId(r.take_u32()?),
            client_addr: r.take_str()?,
            peer_addr: r.take_str()?,
            domain: FailureDomain {
                region: r.take_str()?,
                zone: r.take_str()?,
                rack: r.take_str()?,
            },
            alive: r.take_bool()?,
        }),
        TAG_MARK_NODE_DOWN => MetaCommand::MarkNodeDown(NodeId(r.take_u32()?)),
        TAG_CREATE_TABLET => MetaCommand::CreateTablet {
            tablet_id: TabletId(r.take_u64()?),
            table_id: TableId(r.take_u32()?),
            bucket_id: BucketId(r.take_u16()?),
            min_key: r.take_bytes()?,
            max_key: r.take_bytes()?,
            mode: mode_from_u8(r.take_u8()?)?,
            replicas: r.take_replicas()?,
            leader: r.take_opt_node()?,
            hot_standby: r.take_opt_node()?,
        },
        TAG_SPLIT_TABLET => MetaCommand::SplitTablet {
            source_tablet: TabletId(r.take_u64()?),
            new_tablet: TabletId(r.take_u64()?),
            split_key: r.take_bytes()?,
            new_replicas: r.take_replicas()?,
            new_leader: r.take_opt_node()?,
            new_hot_standby: r.take_opt_node()?,
        },
        TAG_COALESCE_TABLETS => MetaCommand::CoalesceTablets {
            left_tablet: TabletId(r.take_u64()?),
            right_tablet: TabletId(r.take_u64()?),
        },
        TAG_UPDATE_REPLICAS => MetaCommand::UpdateReplicas {
            tablet_id: TabletId(r.take_u64()?),
            replicas: r.take_replicas()?,
            hot_standby: r.take_opt_node()?,
        },
        TAG_ADVANCE_LEADER => MetaCommand::AdvanceLeader {
            tablet_id: TabletId(r.take_u64()?),
            leader: r.take_opt_node()?,
            hot_standby: r.take_opt_node()?,
            lease_deadline_ns: r.take_u64()?,
        },
        TAG_IDENTITY_OP => MetaCommand::IdentityOp(r.take_bytes()?),
        TAG_CREATE_NS_TOPO => {
            let ns_id = NamespaceId(r.take_u32()?);
            let name = r.take_str()?;
            let shards = r.take_u16()?;
            let replicas = r.take_u16()?;
            let count = r.take_u16()? as usize;
            if count > MAX_META_ITEMS
                || count.checked_mul(48).is_none_or(|min_b| min_b > r.remaining())
            {
                return Err(err_meta("meta shard_tablets count exceeds payload"));
            }
            let mut shard_tablets = Vec::with_capacity(count);
            for _ in 0..count {
                shard_tablets.push(r.take_tablet_topo()?);
            }
            MetaCommand::CreateNamespaceTopology {
                ns_id,
                name,
                shards,
                replicas,
                shard_tablets,
            }
        }
        TAG_ALTER_NS_REPLICAS => {
            let ns_id = NamespaceId(r.take_u32()?);
            let replicas = r.take_u16()?;
            let count = r.take_u16()? as usize;
            if count > MAX_META_ITEMS
                || count.checked_mul(15).is_none_or(|min_b| min_b > r.remaining())
            {
                return Err(err_meta("meta updated_tablets count exceeds payload"));
            }
            let mut updated_tablets = Vec::with_capacity(count);
            for _ in 0..count {
                updated_tablets.push(ShardReplicaUpdate {
                    tablet_id: TabletId(r.take_u64()?),
                    replicas: r.take_replicas()?,
                    hot_standby: r.take_opt_node()?,
                });
            }
            MetaCommand::AlterNamespaceReplicas {
                ns_id,
                replicas,
                updated_tablets,
            }
        }
        TAG_DROP_NS_TOPO => MetaCommand::DropNamespaceTopology {
            ns_id: NamespaceId(r.take_u32()?),
        },
        TAG_LEASE_SEQ_BLOCK => MetaCommand::LeaseSequenceBlock {
            table_id: TableId(r.take_u32()?),
            col_idx: r.take_u16()?,
            shard_idx: r.take_u16()?,
            block_len: r.take_u32()?,
        },
        _ => return Err(err_meta("unknown meta command tag")),
    };
    if r.remaining() != 0 {
        return Err(err_meta("trailing bytes in meta command"));
    }
    Ok(cmd)
}
