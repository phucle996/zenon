use serde::{Deserialize, Serialize};
use zenon_core::{Result, ZenonError};

use super::{append_slices, read_le_u32, read_le_u64};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchMetadataReq {
    pub ns_id: u32,
    pub known_epoch: u64,
    pub producer_id: String,
}

impl FetchMetadataReq {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        let pid = self.producer_id.as_bytes();
        let pid_len = u16::try_from(pid.len())
            .map_err(|_| ZenonError::InvalidArg("producer_id exceeds u16::MAX".into()))?;
        let mut hdr = [0u8; 14];
        hdr[0..4].copy_from_slice(&self.ns_id.to_le_bytes());
        hdr[4..12].copy_from_slice(&self.known_epoch.to_le_bytes());
        hdr[12..14].copy_from_slice(&pid_len.to_le_bytes());
        append_slices(out, &[&hdr, pid]);
        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 14 {
            return Err(ZenonError::Corruption("truncated FetchMetadataReq".into()));
        }
        let ns_id = read_le_u32(buf, 0);
        let known_epoch = read_le_u64(buf, 4);
        let pid_len = u16::from_le_bytes([buf[12], buf[13]]) as usize;
        if 14usize.checked_add(pid_len) != Some(buf.len()) {
            return Err(ZenonError::Corruption(
                "FetchMetadataReq length mismatch".into(),
            ));
        }
        let producer_id = std::str::from_utf8(&buf[14..])
            .map_err(|_| ZenonError::Corruption("invalid UTF-8 producer_id".into()))?
            .to_owned();
        Ok(Self {
            ns_id,
            known_epoch,
            producer_id,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaNodeInfo {
    pub node_id: u32,
    pub alive: bool,
    pub client_addr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaShardInfo {
    pub shard_idx: u16,
    pub leader_node: u32,
    pub writer_lane: u8,
    pub replicas: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaTableRoute {
    pub table_id: u32,
    pub name: String,
    pub part_cols: Vec<u16>,
    pub part_key_is_single_i64: bool,
    pub seq_owner_shard: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetaBoxRoute {
    pub box_id: u32,
    pub name: String,
    pub home_shard: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataRespPayload {
    pub topology_epoch: u64,
    pub ns_id: u32,
    pub shards_count: u16,
    pub replicas: u16,
    pub nodes: Vec<MetaNodeInfo>,
    pub shards: Vec<MetaShardInfo>,
    pub tables: Vec<MetaTableRoute>,
    pub boxes: Vec<MetaBoxRoute>,
}

impl MetadataRespPayload {
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        let node_cnt = u16::try_from(self.nodes.len())
            .map_err(|_| ZenonError::InvalidArg("too many nodes in metadata".into()))?;
        let shard_cnt = u16::try_from(self.shards.len())
            .map_err(|_| ZenonError::InvalidArg("too many shards in metadata".into()))?;
        let table_cnt = u16::try_from(self.tables.len())
            .map_err(|_| ZenonError::InvalidArg("too many tables in metadata".into()))?;
        let box_cnt = u16::try_from(self.boxes.len())
            .map_err(|_| ZenonError::InvalidArg("too many boxes in metadata".into()))?;

        let mut hdr = [0u8; 24];
        hdr[0..8].copy_from_slice(&self.topology_epoch.to_le_bytes());
        hdr[8..12].copy_from_slice(&self.ns_id.to_le_bytes());
        hdr[12..14].copy_from_slice(&self.shards_count.to_le_bytes());
        hdr[14..16].copy_from_slice(&self.replicas.to_le_bytes());
        hdr[16..18].copy_from_slice(&node_cnt.to_le_bytes());
        hdr[18..20].copy_from_slice(&shard_cnt.to_le_bytes());
        hdr[20..22].copy_from_slice(&table_cnt.to_le_bytes());
        hdr[22..24].copy_from_slice(&box_cnt.to_le_bytes());
        out.extend_from_slice(&hdr);

        for n in &self.nodes {
            let addr = n.client_addr.as_bytes();
            let alen = u16::try_from(addr.len())
                .map_err(|_| ZenonError::InvalidArg("node addr exceeds u16::MAX".into()))?;
            let mut nh = [0u8; 7];
            nh[0..4].copy_from_slice(&n.node_id.to_le_bytes());
            nh[4] = u8::from(n.alive);
            nh[5..7].copy_from_slice(&alen.to_le_bytes());
            append_slices(out, &[&nh, addr]);
        }

        for s in &self.shards {
            let rcnt = u8::try_from(s.replicas.len())
                .map_err(|_| ZenonError::InvalidArg("shard replicas exceeds u8::MAX".into()))?;
            let mut sh = [0u8; 8];
            sh[0..2].copy_from_slice(&s.shard_idx.to_le_bytes());
            sh[2..6].copy_from_slice(&s.leader_node.to_le_bytes());
            sh[6] = s.writer_lane;
            sh[7] = rcnt;
            out.extend_from_slice(&sh);
            for &r in &s.replicas {
                out.extend_from_slice(&r.to_le_bytes());
            }
        }

        for t in &self.tables {
            let name = t.name.as_bytes();
            let nlen = u16::try_from(name.len())
                .map_err(|_| ZenonError::InvalidArg("table name exceeds u16::MAX".into()))?;
            let pcnt = u8::try_from(t.part_cols.len())
                .map_err(|_| ZenonError::InvalidArg("part_cols exceeds u8::MAX".into()))?;
            let mut th = [0u8; 10];
            th[0..4].copy_from_slice(&t.table_id.to_le_bytes());
            th[4..6].copy_from_slice(&t.seq_owner_shard.to_le_bytes());
            th[6] = u8::from(t.part_key_is_single_i64);
            th[7] = pcnt;
            th[8..10].copy_from_slice(&nlen.to_le_bytes());
            append_slices(out, &[&th, name]);
            for &c in &t.part_cols {
                out.extend_from_slice(&c.to_le_bytes());
            }
        }

        for b in &self.boxes {
            let name = b.name.as_bytes();
            let nlen = u16::try_from(name.len())
                .map_err(|_| ZenonError::InvalidArg("box name exceeds u16::MAX".into()))?;
            let mut bh = [0u8; 8];
            bh[0..4].copy_from_slice(&b.box_id.to_le_bytes());
            bh[4..6].copy_from_slice(&b.home_shard.to_le_bytes());
            bh[6..8].copy_from_slice(&nlen.to_le_bytes());
            append_slices(out, &[&bh, name]);
        }

        Ok(())
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 24 {
            return Err(ZenonError::Corruption(
                "truncated MetadataRespPayload".into(),
            ));
        }
        let topology_epoch = read_le_u64(buf, 0);
        let ns_id = read_le_u32(buf, 8);
        let shards_count = u16::from_le_bytes([buf[12], buf[13]]);
        let replicas = u16::from_le_bytes([buf[14], buf[15]]);
        let node_cnt = u16::from_le_bytes([buf[16], buf[17]]) as usize;
        let shard_cnt = u16::from_le_bytes([buf[18], buf[19]]) as usize;
        let table_cnt = u16::from_le_bytes([buf[20], buf[21]]) as usize;
        let box_cnt = u16::from_le_bytes([buf[22], buf[23]]) as usize;
        let mut off = 24usize;
        let min_body = node_cnt
            .saturating_mul(7)
            .saturating_add(shard_cnt.saturating_mul(8))
            .saturating_add(table_cnt.saturating_mul(10))
            .saturating_add(box_cnt.saturating_mul(8));
        if min_body > buf.len() - off {
            return Err(ZenonError::Corruption(
                "MetadataRespPayload header counts exceed payload".into(),
            ));
        }

        let take = |off: &mut usize, n: usize| -> Result<&[u8]> {
            let end = off
                .checked_add(n)
                .ok_or_else(|| ZenonError::Corruption("metadata offset overflow".into()))?;
            if end > buf.len() {
                return Err(ZenonError::Corruption(
                    "truncated MetadataRespPayload body".into(),
                ));
            }
            let slice = &buf[*off..end];
            *off = end;
            Ok(slice)
        };

        let mut nodes = Vec::with_capacity(node_cnt.min(256));
        for _ in 0..node_cnt {
            let nh = take(&mut off, 7)?;
            let node_id = read_le_u32(nh, 0);
            let alive = nh[4] != 0;
            let alen = u16::from_le_bytes([nh[5], nh[6]]) as usize;
            let addr_bytes = take(&mut off, alen)?;
            let client_addr = std::str::from_utf8(addr_bytes)
                .map_err(|_| ZenonError::Corruption("invalid UTF-8 node addr".into()))?
                .to_owned();
            nodes.push(MetaNodeInfo {
                node_id,
                alive,
                client_addr,
            });
        }

        let mut shards = Vec::with_capacity(shard_cnt.min(64));
        for _ in 0..shard_cnt {
            let sh = take(&mut off, 8)?;
            let shard_idx = u16::from_le_bytes([sh[0], sh[1]]);
            let leader_node = read_le_u32(sh, 2);
            let writer_lane = sh[6];
            let rcnt = sh[7] as usize;
            let mut reps = Vec::with_capacity(rcnt);
            for _ in 0..rcnt {
                let rb = take(&mut off, 4)?;
                reps.push(read_le_u32(rb, 0));
            }
            shards.push(MetaShardInfo {
                shard_idx,
                leader_node,
                writer_lane,
                replicas: reps,
            });
        }

        let mut tables = Vec::with_capacity(table_cnt.min(256));
        for _ in 0..table_cnt {
            let th = take(&mut off, 10)?;
            let table_id = read_le_u32(th, 0);
            let seq_owner_shard = u16::from_le_bytes([th[4], th[5]]);
            let part_key_is_single_i64 = th[6] != 0;
            let pcnt = th[7] as usize;
            let nlen = u16::from_le_bytes([th[8], th[9]]) as usize;
            let name_bytes = take(&mut off, nlen)?;
            let name = std::str::from_utf8(name_bytes)
                .map_err(|_| ZenonError::Corruption("invalid UTF-8 table name".into()))?
                .to_owned();
            let mut part_cols = Vec::with_capacity(pcnt);
            for _ in 0..pcnt {
                let cb = take(&mut off, 2)?;
                part_cols.push(u16::from_le_bytes([cb[0], cb[1]]));
            }
            tables.push(MetaTableRoute {
                table_id,
                name,
                part_cols,
                part_key_is_single_i64,
                seq_owner_shard,
            });
        }

        let mut boxes = Vec::with_capacity(box_cnt.min(256));
        for _ in 0..box_cnt {
            let bh = take(&mut off, 8)?;
            let box_id = read_le_u32(bh, 0);
            let home_shard = u16::from_le_bytes([bh[4], bh[5]]);
            let nlen = u16::from_le_bytes([bh[6], bh[7]]) as usize;
            let name_bytes = take(&mut off, nlen)?;
            let name = std::str::from_utf8(name_bytes)
                .map_err(|_| ZenonError::Corruption("invalid UTF-8 box name".into()))?
                .to_owned();
            boxes.push(MetaBoxRoute {
                box_id,
                name,
                home_shard,
            });
        }

        if off != buf.len() {
            return Err(ZenonError::Corruption(
                "trailing bytes in MetadataRespPayload".into(),
            ));
        }

        Ok(Self {
            topology_epoch,
            ns_id,
            shards_count,
            replicas,
            nodes,
            shards,
            tables,
            boxes,
        })
    }
}

