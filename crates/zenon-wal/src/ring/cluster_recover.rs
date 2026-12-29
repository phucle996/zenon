use std::collections::HashSet;
use std::path::Path;

use zenon_core::{Result, StorageEnv, TxId, ZenonError};

use crate::wal::{CoreWal, WalConfig};

use super::cluster::{
    PART_WAL_TAG_COMMIT, PART_WAL_TAG_PREPARE, PART_WAL_TAG_SINGLE, PartitionedWalCluster,
    RecoveredPartitionedRecord, decode_envelope, shard_dir,
};

impl<E: StorageEnv> PartitionedWalCluster<E> {
    #[cold]
    #[inline(never)]
    pub fn recover_open<F>(
        base_dir: &Path,
        num_cores: usize,
        cfg: WalConfig,
        mut make_env: F,
    ) -> Result<(Self, Vec<RecoveredPartitionedRecord>)>
    where
        F: FnMut(usize) -> Result<E>,
    {
        if num_cores == 0 {
            return Err(ZenonError::InvalidArg("num_cores must be >= 1".into()));
        }
        cfg.validate()?;

        let mut shards = Vec::with_capacity(num_cores);
        let mut committed_records = Vec::new();
        let mut prepared_records = Vec::new();
        let mut committed_multi_txs: HashSet<TxId> = HashSet::new();
        let mut max_hlc = 0u64;

        for core_idx in 0..num_cores {
            let env = make_env(core_idx)?;
            let dir = shard_dir(base_dir, core_idx);
            let (wal, raw_records) = CoreWal::recover(env, dir, cfg)?;
            shards.push(wal);

            for rec in raw_records {
                let Some(decoded) = decode_envelope(&rec.payload) else {
                    continue;
                };
                max_hlc = max_hlc.max(decoded.hlc_ts);
                match decoded.tag {
                    PART_WAL_TAG_SINGLE => {
                        committed_records.push(RecoveredPartitionedRecord {
                            core_idx,
                            lsn: rec.tablet_lsn,
                            tablet_id: rec.tablet_id,
                            tx_id: rec.tx_id,
                            hlc_ts: decoded.hlc_ts,
                            payload: decoded.payload.to_vec(),
                        });
                    }
                    PART_WAL_TAG_PREPARE => {
                        prepared_records.push(RecoveredPartitionedRecord {
                            core_idx,
                            lsn: rec.tablet_lsn,
                            tablet_id: rec.tablet_id,
                            tx_id: rec.tx_id,
                            hlc_ts: decoded.hlc_ts,
                            payload: decoded.payload.to_vec(),
                        });
                    }
                    PART_WAL_TAG_COMMIT if core_idx == 0 => {
                        committed_multi_txs.insert(rec.tx_id);
                    }
                    _ => {}
                }
            }
        }

        for rec in prepared_records {
            if committed_multi_txs.contains(&rec.tx_id) {
                committed_records.push(rec);
            }
        }
        committed_records.sort_by_key(|r| (r.hlc_ts, r.core_idx, r.lsn));

        let cluster = Self::from_shards(shards, max_hlc.saturating_add(1));
        Ok((cluster, committed_records))
    }
}

pub fn recover_partitioned_hlc<E: StorageEnv, F>(
    base_dir: &Path,
    num_cores: usize,
    cfg: WalConfig,
    make_env: F,
) -> Result<Vec<RecoveredPartitionedRecord>>
where
    F: FnMut(usize) -> Result<E>,
{
    let (cluster, records) =
        PartitionedWalCluster::recover_open(base_dir, num_cores, cfg, make_env)?;
    let _ = cluster.close()?;
    Ok(records)
}
