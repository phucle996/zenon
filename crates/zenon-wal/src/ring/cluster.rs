use std::collections::HashSet;
use std::path::{Path, PathBuf};

use zenon_core::{
    Lsn, RaftTerm, Result, StorageEnv, TableId, TabletId, TxId, ZenonError, route_core_by_bytes_asm,
};

use crate::format::{WalRecord, WalRecordKind};
use crate::wal::{CoreWal, WalConfig};

pub const PART_WAL_ENV_MAGIC: u32 = 0x5A50_5731;
pub const PART_WAL_TAG_SINGLE: u8 = 1;
pub const PART_WAL_TAG_PREPARE: u8 = 2;
pub const PART_WAL_TAG_COMMIT: u8 = 3;

const PART_WAL_ENV_HDR_SIZE: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardWriteItem {
    pub core_idx: usize,
    pub tablet_id: TabletId,
    pub tx_id: TxId,
    pub hlc_ts: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedMultiShardBatch {
    pub hlc_ts: u64,
    pub expected_shards: u16,
    pub shard_lsns: Vec<(usize, Lsn)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredPartitionedRecord {
    pub core_idx: usize,
    pub lsn: Lsn,
    pub tablet_id: TabletId,
    pub tx_id: TxId,
    pub hlc_ts: u64,
    pub payload: Vec<u8>,
}

struct DecodedEnvelope<'a> {
    tag: u8,
    hlc_ts: u64,
    payload: &'a [u8],
}

fn shard_dir(base_dir: &Path, core_idx: usize) -> PathBuf {
    base_dir.join(format!("wal_core_{core_idx:02}"))
}

fn encode_envelope(tag: u8, expected_shards: u16, hlc_ts: u64, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(PART_WAL_ENV_HDR_SIZE + payload.len());
    buf.extend_from_slice(&PART_WAL_ENV_MAGIC.to_le_bytes());
    buf.push(tag);
    buf.push(0);
    buf.extend_from_slice(&expected_shards.to_le_bytes());
    buf.extend_from_slice(&hlc_ts.to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

fn decode_envelope(raw: &[u8]) -> Option<DecodedEnvelope<'_>> {
    if raw.len() < PART_WAL_ENV_HDR_SIZE {
        return None;
    }
    let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if magic != PART_WAL_ENV_MAGIC || raw[5] != 0 {
        return None;
    }
    let tag = raw[4];
    let hlc_ts = u64::from_le_bytes(raw[8..16].try_into().ok()?);
    Some(DecodedEnvelope {
        tag,
        hlc_ts,
        payload: &raw[PART_WAL_ENV_HDR_SIZE..],
    })
}

pub struct PartitionedWalCluster<E: StorageEnv> {
    shards: Vec<CoreWal<E>>,
    commits_per_shard: Vec<u64>,
    total_barriers: u64,
    next_hlc: u64,
}

impl<E: StorageEnv> PartitionedWalCluster<E> {
    pub fn open<F>(
        base_dir: &Path,
        num_cores: usize,
        cfg: WalConfig,
        mut make_env: F,
    ) -> Result<Self>
    where
        F: FnMut(usize) -> Result<E>,
    {
        if num_cores == 0 {
            return Err(ZenonError::InvalidArg("num_cores must be >= 1".into()));
        }
        cfg.validate()?;

        let mut shards = Vec::with_capacity(num_cores);
        for core_idx in 0..num_cores {
            let env = make_env(core_idx)?;
            let dir = shard_dir(base_dir, core_idx);
            shards.push(CoreWal::open(env, dir, cfg)?);
        }

        Ok(Self {
            shards,
            commits_per_shard: vec![0u64; num_cores],
            total_barriers: 0,
            next_hlc: 1,
        })
    }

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

        let cluster = Self {
            shards,
            commits_per_shard: vec![0u64; num_cores],
            total_barriers: 0,
            next_hlc: max_hlc.saturating_add(1),
        };
        Ok((cluster, committed_records))
    }

    #[inline(always)]
    pub fn num_cores(&self) -> usize {
        self.shards.len()
    }

    #[inline(always)]
    pub fn total_barriers(&self) -> u64 {
        self.total_barriers
    }

    #[inline(always)]
    pub fn commits_per_shard(&self) -> &[u64] {
        &self.commits_per_shard
    }

    #[inline]
    pub fn total_commits(&self) -> u64 {
        self.commits_per_shard.iter().copied().sum()
    }

    #[inline]
    pub fn route_core(&self, table_id: TableId, key_bytes: &[u8]) -> usize {
        route_core_by_bytes_asm(table_id.0, key_bytes, self.shards.len() as u64) as usize
    }

    pub fn append_and_sync_shard(
        &mut self,
        core_idx: usize,
        tablet_id: TabletId,
        tx_id: TxId,
        hlc_ts: u64,
        payload: &[u8],
    ) -> Result<Lsn> {
        if core_idx >= self.shards.len() {
            return Err(ZenonError::InvalidArg(format!(
                "core_idx {core_idx} out of bounds for {} cores",
                self.shards.len()
            )));
        }
        let ts = self.resolve_hlc(hlc_ts);
        let rec = WalRecord {
            kind: WalRecordKind::Put,
            tablet_id,
            raft_term: RaftTerm(0),
            tablet_lsn: Lsn(0),
            tx_id,
            payload: encode_envelope(PART_WAL_TAG_SINGLE, 1, ts, payload),
        };
        let lsn = self.shards[core_idx].append_record(&rec);
        self.shards[core_idx].flush_group_commit(true)?;
        self.commits_per_shard[core_idx] += 1;
        self.total_barriers += 1;
        Ok(lsn)
    }

    pub fn commit_parallel_batch(&mut self, items: &[ShardWriteItem]) -> Result<Vec<(usize, Lsn)>>
    where
        E: Send,
    {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let num_cores = self.shards.len();
        let mut buckets: Vec<Vec<usize>> = vec![Vec::new(); num_cores];
        let mut resolved_hlcs = Vec::with_capacity(items.len());
        for (idx, item) in items.iter().enumerate() {
            if item.core_idx >= num_cores {
                return Err(ZenonError::InvalidArg(format!(
                    "core_idx {} out of bounds for {num_cores} cores",
                    item.core_idx
                )));
            }
            resolved_hlcs.push(self.resolve_hlc(item.hlc_ts));
            buckets[item.core_idx].push(idx);
        }

        let touched_shards = buckets.iter().filter(|b| !b.is_empty()).count();
        let mut results = vec![(0usize, Lsn(0)); items.len()];

        if touched_shards == 1 {
            let core_idx = buckets.iter().position(|b| !b.is_empty()).unwrap();
            let shard = &mut self.shards[core_idx];
            for &idx in &buckets[core_idx] {
                let item = &items[idx];
                let rec = WalRecord {
                    kind: WalRecordKind::Put,
                    tablet_id: item.tablet_id,
                    raft_term: RaftTerm(0),
                    tablet_lsn: Lsn(0),
                    tx_id: item.tx_id,
                    payload: encode_envelope(
                        PART_WAL_TAG_SINGLE,
                        1,
                        resolved_hlcs[idx],
                        &item.payload,
                    ),
                };
                let lsn = shard.append_record(&rec);
                results[idx] = (core_idx, lsn);
            }
            shard.flush_group_commit(true)?;
            self.commits_per_shard[core_idx] += buckets[core_idx].len() as u64;
            self.total_barriers += 1;
            return Ok(results);
        }

        let shard_outcomes = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(touched_shards);
            for (core_idx, (shard, item_indices)) in
                self.shards.iter_mut().zip(buckets.iter()).enumerate()
            {
                if item_indices.is_empty() {
                    continue;
                }
                let hlcs = &resolved_hlcs;
                handles.push(scope.spawn(move || -> Result<(usize, Vec<(usize, Lsn)>)> {
                    let mut local = Vec::with_capacity(item_indices.len());
                    for &idx in item_indices {
                        let item = &items[idx];
                        let rec = WalRecord {
                            kind: WalRecordKind::Put,
                            tablet_id: item.tablet_id,
                            raft_term: RaftTerm(0),
                            tablet_lsn: Lsn(0),
                            tx_id: item.tx_id,
                            payload: encode_envelope(
                                PART_WAL_TAG_SINGLE,
                                1,
                                hlcs[idx],
                                &item.payload,
                            ),
                        };
                        let lsn = shard.append_record(&rec);
                        local.push((idx, lsn));
                    }
                    shard.flush_group_commit(true)?;
                    Ok((core_idx, local))
                }));
            }

            let mut out = Vec::with_capacity(handles.len());
            for handle in handles {
                out.push(handle.join().expect("wal shard worker panicked"));
            }
            out
        });

        let mut first_err: Option<ZenonError> = None;
        for outcome in shard_outcomes {
            match outcome {
                Ok((core_idx, local)) => {
                    self.commits_per_shard[core_idx] += local.len() as u64;
                    self.total_barriers += 1;
                    for (idx, lsn) in local {
                        results[idx] = (core_idx, lsn);
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(results)
    }

    pub fn prepare_multi_shard(
        &mut self,
        tx_id: TxId,
        hlc_ts: u64,
        items: &[ShardWriteItem],
    ) -> Result<PreparedMultiShardBatch>
    where
        E: Send,
    {
        if items.is_empty() {
            return Ok(PreparedMultiShardBatch {
                hlc_ts: self.resolve_hlc(hlc_ts),
                expected_shards: 0,
                shard_lsns: Vec::new(),
            });
        }
        let num_cores = self.shards.len();
        let mut buckets: Vec<Vec<usize>> = vec![Vec::new(); num_cores];
        for (idx, item) in items.iter().enumerate() {
            if item.core_idx >= num_cores {
                return Err(ZenonError::InvalidArg(format!(
                    "core_idx {} out of bounds for {num_cores} cores",
                    item.core_idx
                )));
            }
            buckets[item.core_idx].push(idx);
        }

        let ts = self.resolve_hlc(hlc_ts);
        let touched_shards = buckets.iter().filter(|b| !b.is_empty()).count();
        let expected_shards = u16::try_from(touched_shards)
            .map_err(|_| ZenonError::InvalidArg("too many shards in atomic tx".into()))?;
        let mut results = vec![(0usize, Lsn(0)); items.len()];

        let shard_outcomes = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(touched_shards);
            for (core_idx, (shard, item_indices)) in
                self.shards.iter_mut().zip(buckets.iter()).enumerate()
            {
                if item_indices.is_empty() {
                    continue;
                }
                handles.push(scope.spawn(move || -> Result<(usize, Vec<(usize, Lsn)>)> {
                    let mut local = Vec::with_capacity(item_indices.len());
                    for &idx in item_indices {
                        let item = &items[idx];
                        let rec = WalRecord {
                            kind: WalRecordKind::TxPrepare,
                            tablet_id: item.tablet_id,
                            raft_term: RaftTerm(0),
                            tablet_lsn: Lsn(0),
                            tx_id,
                            payload: encode_envelope(
                                PART_WAL_TAG_PREPARE,
                                expected_shards,
                                ts,
                                &item.payload,
                            ),
                        };
                        let lsn = shard.append_record(&rec);
                        local.push((idx, lsn));
                    }
                    shard.flush_group_commit(true)?;
                    Ok((core_idx, local))
                }));
            }

            let mut out = Vec::with_capacity(handles.len());
            for handle in handles {
                out.push(handle.join().expect("wal shard prepare worker panicked"));
            }
            out
        });

        let mut first_err: Option<ZenonError> = None;
        for outcome in shard_outcomes {
            match outcome {
                Ok((core_idx, local)) => {
                    self.total_barriers += 1;
                    for (idx, lsn) in local {
                        results[idx] = (core_idx, lsn);
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(PreparedMultiShardBatch {
            hlc_ts: ts,
            expected_shards,
            shard_lsns: results,
        })
    }

    pub fn commit_multi_shard_coordinator(
        &mut self,
        tx_id: TxId,
        hlc_ts: u64,
        expected_shards: u16,
    ) -> Result<Lsn> {
        let ts = self.resolve_hlc(hlc_ts);
        let commit_rec = WalRecord {
            kind: WalRecordKind::TxCommit,
            tablet_id: TabletId(0),
            raft_term: RaftTerm(0),
            tablet_lsn: Lsn(0),
            tx_id,
            payload: encode_envelope(PART_WAL_TAG_COMMIT, expected_shards, ts, &[]),
        };
        let lsn = self.shards[0].append_record(&commit_rec);
        self.shards[0].flush_group_commit(true)?;
        self.total_barriers += 1;
        Ok(lsn)
    }

    pub fn commit_atomic_multi_shard(
        &mut self,
        tx_id: TxId,
        hlc_ts: u64,
        items: &[ShardWriteItem],
    ) -> Result<Vec<(usize, Lsn)>>
    where
        E: Send,
    {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let prepared = self.prepare_multi_shard(tx_id, hlc_ts, items)?;
        self.commit_multi_shard_coordinator(tx_id, prepared.hlc_ts, prepared.expected_shards)?;
        for &(core_idx, _) in &prepared.shard_lsns {
            self.commits_per_shard[core_idx] += 1;
        }
        Ok(prepared.shard_lsns)
    }

    pub fn close(self) -> Result<Vec<E>> {
        let mut envs = Vec::with_capacity(self.shards.len());
        for shard in self.shards {
            envs.push(shard.close()?);
        }
        Ok(envs)
    }

    pub fn into_envs(self) -> Vec<E> {
        self.shards.into_iter().map(CoreWal::into_env).collect()
    }

    fn resolve_hlc(&mut self, hlc_ts: u64) -> u64 {
        if hlc_ts == 0 {
            let ts = self.next_hlc;
            self.next_hlc = self.next_hlc.saturating_add(1);
            ts
        } else {
            if hlc_ts >= self.next_hlc {
                self.next_hlc = hlc_ts.saturating_add(1);
            }
            hlc_ts
        }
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use zenon_core::{SECTOR_SIZE, TableId, TabletId, TxId};
    use zenon_sim::SimulatedEnv;

    use super::*;
    use crate::LinuxKernelEnv;

    fn test_cfg() -> WalConfig {
        WalConfig {
            segment_size: (SECTOR_SIZE as u64) * 8,
            batch_buf_size: SECTOR_SIZE * 4,
            gc_live_ratio_threshold: 0.5,
        }
    }

    #[test]
    fn partitioned_wal_parallel_commit_and_hlc_recovery() {
        let dir = PathBuf::from("/sim/partitioned_wal_4core");
        let cfg = test_cfg();
        let num_cores = 4usize;

        let mut cluster = PartitionedWalCluster::open(&dir, num_cores, cfg, |c| {
            Ok(SimulatedEnv::new(100 + c as u64))
        })
        .unwrap();
        assert_eq!(cluster.num_cores(), num_cores);

        let routed = cluster.route_core(TableId(7), b"user:42");
        assert!(routed < num_cores);
        assert_eq!(routed, cluster.route_core(TableId(7), b"user:42"));

        let single_lsn = cluster
            .append_and_sync_shard(2, TabletId(10), TxId(1), 50, b"single-c2")
            .unwrap();
        assert_eq!(single_lsn, Lsn(1));

        let batch = vec![
            ShardWriteItem {
                core_idx: 3,
                tablet_id: TabletId(11),
                tx_id: TxId(2),
                hlc_ts: 30,
                payload: b"batch-c3-t30".to_vec(),
            },
            ShardWriteItem {
                core_idx: 0,
                tablet_id: TabletId(12),
                tx_id: TxId(3),
                hlc_ts: 40,
                payload: b"batch-c0-t40".to_vec(),
            },
            ShardWriteItem {
                core_idx: 1,
                tablet_id: TabletId(13),
                tx_id: TxId(4),
                hlc_ts: 20,
                payload: b"batch-c1-t20".to_vec(),
            },
            ShardWriteItem {
                core_idx: 2,
                tablet_id: TabletId(14),
                tx_id: TxId(5),
                hlc_ts: 40,
                payload: b"batch-c2-t40".to_vec(),
            },
        ];
        let batch_lsns = cluster.commit_parallel_batch(&batch).unwrap();
        assert_eq!(batch_lsns.len(), 4);
        assert_eq!(batch_lsns[0].0, 3);
        assert_eq!(batch_lsns[1].0, 0);
        assert_eq!(batch_lsns[2].0, 1);
        assert_eq!(batch_lsns[3].0, 2);

        let atomic_items = vec![
            ShardWriteItem {
                core_idx: 1,
                tablet_id: TabletId(21),
                tx_id: TxId(100),
                hlc_ts: 60,
                payload: b"atomic-ok-c1".to_vec(),
            },
            ShardWriteItem {
                core_idx: 3,
                tablet_id: TabletId(23),
                tx_id: TxId(100),
                hlc_ts: 60,
                payload: b"atomic-ok-c3".to_vec(),
            },
        ];
        let atomic_lsns = cluster
            .commit_atomic_multi_shard(TxId(100), 60, &atomic_items)
            .unwrap();
        assert_eq!(atomic_lsns.len(), 2);

        let incomplete_items = vec![
            ShardWriteItem {
                core_idx: 0,
                tablet_id: TabletId(30),
                tx_id: TxId(200),
                hlc_ts: 70,
                payload: b"atomic-torn-c0".to_vec(),
            },
            ShardWriteItem {
                core_idx: 2,
                tablet_id: TabletId(32),
                tx_id: TxId(200),
                hlc_ts: 70,
                payload: b"atomic-torn-c2".to_vec(),
            },
        ];
        let prepared = cluster
            .prepare_multi_shard(TxId(200), 70, &incomplete_items)
            .unwrap();
        assert_eq!(prepared.expected_shards, 2);

        assert_eq!(cluster.total_commits(), 7);
        assert!(cluster.total_barriers() >= 10);

        let mut envs = cluster.into_envs();
        for env in &mut envs {
            env.crash_power_loss();
        }
        let mut env_iter = envs.into_iter();
        let recovered = recover_partitioned_hlc(&dir, num_cores, cfg, |_| {
            Ok(env_iter.next().expect("shard env"))
        })
        .unwrap();

        let observed: Vec<(u64, usize, u64, &[u8])> = recovered
            .iter()
            .map(|r| (r.hlc_ts, r.core_idx, r.tx_id.0, r.payload.as_slice()))
            .collect();
        assert_eq!(
            observed,
            vec![
                (20, 1, 4, b"batch-c1-t20".as_slice()),
                (30, 3, 2, b"batch-c3-t30".as_slice()),
                (40, 0, 3, b"batch-c0-t40".as_slice()),
                (40, 2, 5, b"batch-c2-t40".as_slice()),
                (50, 2, 1, b"single-c2".as_slice()),
                (60, 1, 100, b"atomic-ok-c1".as_slice()),
                (60, 3, 100, b"atomic-ok-c3".as_slice()),
            ]
        );
        assert!(recovered.iter().all(|r| r.tx_id != TxId(200)));
    }

    #[test]
    fn partitioned_wal_linux_kernel_parallel_batch() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test_partitioned_wal_linux");
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = test_cfg();
        let num_cores = 4usize;

        let mut cluster = PartitionedWalCluster::open(&dir, num_cores, cfg, |c| {
            LinuxKernelEnv::new(500 + c as u64)
        })
        .unwrap();

        let items: Vec<ShardWriteItem> = (0..num_cores)
            .map(|c| ShardWriteItem {
                core_idx: c,
                tablet_id: TabletId(1 + c as u64),
                tx_id: TxId(10 + c as u64),
                hlc_ts: 100 - c as u64,
                payload: format!("linux-core-{c}").into_bytes(),
            })
            .collect();
        let lsns = cluster.commit_parallel_batch(&items).unwrap();
        assert_eq!(lsns.len(), num_cores);

        let _ = cluster.close().unwrap();

        let recovered = recover_partitioned_hlc(&dir, num_cores, cfg, |c| {
            LinuxKernelEnv::new(600 + c as u64)
        })
        .unwrap();
        assert_eq!(recovered.len(), num_cores);
        let hlc_order: Vec<(u64, usize)> =
            recovered.iter().map(|r| (r.hlc_ts, r.core_idx)).collect();
        assert_eq!(hlc_order, vec![(97, 3), (98, 2), (99, 1), (100, 0)]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
