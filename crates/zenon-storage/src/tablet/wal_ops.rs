use std::path::PathBuf;

use zenon_core::{Lsn, Result, StorageEnv, TableId, TableSchema, TabletId, TxId, ZenonError};
use zenon_wal::{CoreWal, WalConfig, WalRecord, WalRecordKind};

use super::TableStore;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedWalPut<'a> {
    pub table_id: TableId,
    pub partition_key: &'a [u8],
    pub pk_bytes: &'a [u8],
    pub tuple_bytes: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedWalDelete<'a> {
    pub table_id: TableId,
    pub partition_key: &'a [u8],
    pub pk_bytes: &'a [u8],
}

impl TableStore {
    pub fn put_with_wal<E: StorageEnv>(
        &mut self,
        wal: &mut CoreWal<E>,
        partition_key: &[u8],
        pk_bytes: Vec<u8>,
        payload: Vec<u8>,
        tx_id: TxId,
        sync: bool,
    ) -> Result<(TabletId, Lsn)> {
        let tid = self.route_tablet(partition_key, &pk_bytes);
        let raft_term = self
            .tablets
            .get(&tid)
            .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tid.0)))?
            .raft_term;
        let wal_payload =
            encode_wal_put_payload(self.schema.id, partition_key, &pk_bytes, &payload);
        let rec = WalRecord {
            kind: WalRecordKind::Put,
            tablet_id: tid,
            raft_term,
            tablet_lsn: Lsn(0),
            tx_id,
            payload: wal_payload,
        };
        let lsn = wal.append_record(&rec);
        wal.flush_group_commit(sync)?;

        let tablet = self.tablets.get_mut(&tid).unwrap();
        tablet.put(pk_bytes, payload, tx_id)?;
        tablet.last_lsn = tablet.last_lsn.max(lsn);
        Ok((tid, lsn))
    }

    pub fn delete_with_wal<E: StorageEnv>(
        &mut self,
        wal: &mut CoreWal<E>,
        partition_key: &[u8],
        pk_bytes: &[u8],
        tx_id: TxId,
        sync: bool,
    ) -> Result<(TabletId, Lsn, bool)> {
        let tid = self.route_tablet(partition_key, pk_bytes);
        let raft_term = self
            .tablets
            .get(&tid)
            .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tid.0)))?
            .raft_term;
        let wal_payload = encode_wal_delete_payload(self.schema.id, partition_key, pk_bytes);
        let rec = WalRecord {
            kind: WalRecordKind::Delete,
            tablet_id: tid,
            raft_term,
            tablet_lsn: Lsn(0),
            tx_id,
            payload: wal_payload,
        };
        let lsn = wal.append_record(&rec);
        wal.flush_group_commit(sync)?;

        let tablet = self.tablets.get_mut(&tid).unwrap();
        let deleted = tablet.delete(pk_bytes, tx_id)?;
        tablet.last_lsn = tablet.last_lsn.max(lsn);
        Ok((tid, lsn, deleted))
    }

    pub fn wal_replay(&mut self, records: &[WalRecord]) -> Result<usize> {
        let mut applied = 0usize;
        for rec in records {
            match rec.kind {
                WalRecordKind::Put => {
                    let put = decode_wal_put_payload(&rec.payload)?;
                    if put.table_id != self.schema.id {
                        continue;
                    }
                    let tid = self.route_tablet(put.partition_key, put.pk_bytes);
                    let tablet = self
                        .tablets
                        .get_mut(&tid)
                        .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tid.0)))?;
                    tablet.put(put.pk_bytes.to_vec(), put.tuple_bytes.to_vec(), rec.tx_id)?;
                    tablet.last_lsn = tablet.last_lsn.max(rec.tablet_lsn);
                    tablet.raft_term = tablet.raft_term.max(rec.raft_term);
                    applied += 1;
                }
                WalRecordKind::Delete => {
                    let del = decode_wal_delete_payload(&rec.payload)?;
                    if del.table_id != self.schema.id {
                        continue;
                    }
                    let tid = self.route_tablet(del.partition_key, del.pk_bytes);
                    let tablet = self
                        .tablets
                        .get_mut(&tid)
                        .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tid.0)))?;
                    tablet.delete(del.pk_bytes, rec.tx_id)?;
                    tablet.last_lsn = tablet.last_lsn.max(rec.tablet_lsn);
                    tablet.raft_term = tablet.raft_term.max(rec.raft_term);
                    applied += 1;
                }
                _ => {}
            }
        }
        Ok(applied)
    }

    pub fn recover_from_wal<E: StorageEnv>(
        env: E,
        dir: impl Into<PathBuf>,
        config: WalConfig,
        schema: TableSchema,
        default_max_pages: usize,
    ) -> Result<(CoreWal<E>, Self, usize)> {
        let (wal, records) = CoreWal::recover(env, dir, config)?;
        let mut store = Self::new(schema, default_max_pages);
        let applied = store.wal_replay(&records)?;
        Ok((wal, store, applied))
    }
}

pub fn encode_wal_put_payload(
    table_id: TableId,
    partition_key: &[u8],
    pk_bytes: &[u8],
    tuple_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + partition_key.len() + pk_bytes.len() + tuple_bytes.len());
    out.extend_from_slice(&table_id.0.to_le_bytes());
    out.extend_from_slice(&(partition_key.len() as u32).to_le_bytes());
    out.extend_from_slice(&(pk_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(partition_key);
    out.extend_from_slice(pk_bytes);
    out.extend_from_slice(tuple_bytes);
    out
}

pub fn decode_wal_put_payload(src: &[u8]) -> Result<DecodedWalPut<'_>> {
    if src.len() < 12 {
        return Err(ZenonError::Corruption("truncated wal put payload".into()));
    }
    let table_id = TableId(u32::from_le_bytes(src[0..4].try_into().unwrap()));
    let part_len = u32::from_le_bytes(src[4..8].try_into().unwrap()) as usize;
    let pk_len = u32::from_le_bytes(src[8..12].try_into().unwrap()) as usize;
    let part_end = 12usize
        .checked_add(part_len)
        .ok_or_else(|| ZenonError::Corruption("wal put part_len overflow".into()))?;
    let pk_end = part_end
        .checked_add(pk_len)
        .ok_or_else(|| ZenonError::Corruption("wal put pk_len overflow".into()))?;
    if pk_end > src.len() {
        return Err(ZenonError::Corruption("truncated wal put slices".into()));
    }
    Ok(DecodedWalPut {
        table_id,
        partition_key: &src[12..part_end],
        pk_bytes: &src[part_end..pk_end],
        tuple_bytes: &src[pk_end..],
    })
}

pub fn encode_wal_delete_payload(
    table_id: TableId,
    partition_key: &[u8],
    pk_bytes: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + partition_key.len() + pk_bytes.len());
    out.extend_from_slice(&table_id.0.to_le_bytes());
    out.extend_from_slice(&(partition_key.len() as u32).to_le_bytes());
    out.extend_from_slice(&(pk_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(partition_key);
    out.extend_from_slice(pk_bytes);
    out
}

pub fn decode_wal_delete_payload(src: &[u8]) -> Result<DecodedWalDelete<'_>> {
    if src.len() < 12 {
        return Err(ZenonError::Corruption(
            "truncated wal delete payload".into(),
        ));
    }
    let table_id = TableId(u32::from_le_bytes(src[0..4].try_into().unwrap()));
    let part_len = u32::from_le_bytes(src[4..8].try_into().unwrap()) as usize;
    let pk_len = u32::from_le_bytes(src[8..12].try_into().unwrap()) as usize;
    let part_end = 12usize
        .checked_add(part_len)
        .ok_or_else(|| ZenonError::Corruption("wal delete part_len overflow".into()))?;
    let pk_end = part_end
        .checked_add(pk_len)
        .ok_or_else(|| ZenonError::Corruption("wal delete pk_len overflow".into()))?;
    if pk_end != src.len() {
        return Err(ZenonError::Corruption(
            "invalid wal delete payload length".into(),
        ));
    }
    Ok(DecodedWalDelete {
        table_id,
        partition_key: &src[12..part_end],
        pk_bytes: &src[part_end..pk_end],
    })
}
