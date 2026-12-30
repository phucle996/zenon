mod recover;
mod worker_pool;

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use zenon_core::{
    Lsn, RaftTerm, Result, StorageEnv, TableId, TabletId, TxId, ZenonError, route_core_by_bytes,
};

use crate::core_wal::{CoreWal, WalConfig};
use crate::format::{WalRecordKind, WalRecordMeta};

pub use recover::recover_partitioned_hlc;

use worker_pool::{DispatchGuard, RawJob, ShardWorkerPool};

pub const PART_WAL_ENV_MAGIC: u32 = 0x5A50_5731;
pub const PART_WAL_TAG_SINGLE: u8 = 1;
pub const PART_WAL_TAG_PREPARE: u8 = 2;
pub const PART_WAL_TAG_COMMIT: u8 = 3;

const PART_WAL_ENV_HDR_SIZE: usize = 16;
const INLINE_SHARD_TASKS: usize = 16;

#[derive(Clone, Copy)]
struct ShardDispatchSpec {
    use_hlcs: bool,
    tx_id: TxId,
    fixed_hlc: u64,
    expected_shards: u16,
    tag: u8,
    kind: WalRecordKind,
    record_commits: bool,
}

#[repr(align(64))]
struct ShardTask<E: StorageEnv> {
    shard: *mut CoreWal<E>,
    items_ptr: *const ShardWriteItem,
    indices_ptr: *const usize,
    indices_len: usize,
    hlcs_ptr: *const u64,
    out_lsns: *mut Lsn,
    tx_id: TxId,
    fixed_hlc: u64,
    result: Result<()>,
    core_idx: usize,
    expected_shards: u16,
    tag: u8,
    kind: WalRecordKind,
}

impl<E: StorageEnv> ShardTask<E> {
    fn empty() -> Self {
        Self {
            shard: std::ptr::null_mut(),
            items_ptr: std::ptr::null(),
            indices_ptr: std::ptr::null(),
            indices_len: 0,
            hlcs_ptr: std::ptr::null(),
            out_lsns: std::ptr::null_mut(),
            tx_id: TxId(0),
            fixed_hlc: 0,
            result: Ok(()),
            core_idx: 0,
            expected_shards: 0,
            tag: 0,
            kind: WalRecordKind::Put,
        }
    }
}

#[inline(always)]
fn encode_envelope_hdr(tag: u8, expected_shards: u16, hlc_ts: u64) -> [u8; PART_WAL_ENV_HDR_SIZE] {
    let mut hdr = [0u8; PART_WAL_ENV_HDR_SIZE];
    hdr[0..4].copy_from_slice(&PART_WAL_ENV_MAGIC.to_le_bytes());
    hdr[4] = tag;
    hdr[5] = 0;
    hdr[6..8].copy_from_slice(&expected_shards.to_le_bytes());
    hdr[8..16].copy_from_slice(&hlc_ts.to_le_bytes());
    hdr
}

fn execute_shard_task<E: StorageEnv>(task: &mut ShardTask<E>) {
    // SAFETY: task.shard points exclusively to a distinct CoreWal<E> for this
    // core_idx, indices_ptr/out_lsns span disjoint slices of length indices_len,
    // and all pointees remain alive until wait_all completes.
    let shard = unsafe { &mut *task.shard };
    let indices = unsafe { std::slice::from_raw_parts(task.indices_ptr, task.indices_len) };
    let out_lsns = unsafe { std::slice::from_raw_parts_mut(task.out_lsns, task.indices_len) };

    for (pos, &idx) in indices.iter().enumerate() {
        // SAFETY: idx was validated < items.len() before dispatch.
        let item = unsafe { &*task.items_ptr.add(idx) };
        let (tx_id, hlc_ts) = if task.hlcs_ptr.is_null() {
            (task.tx_id, task.fixed_hlc)
        } else {
            // SAFETY: hlcs_ptr points to scratch_hlcs of length items.len().
            (item.tx_id, unsafe { *task.hlcs_ptr.add(idx) })
        };
        let hdr = encode_envelope_hdr(task.tag, task.expected_shards, hlc_ts);
        out_lsns[pos] = shard.append_record_parts(
            WalRecordMeta {
                kind: task.kind,
                tablet_id: item.tablet_id,
                raft_term: RaftTerm(0),
                tablet_lsn: Lsn(0),
                tx_id,
            },
            &hdr,
            &item.payload,
        );
    }
    task.result = shard.flush_group_commit(true).map(|_| ());
}

unsafe fn run_shard_task<E: StorageEnv>(ctx: *mut ()) {
    // SAFETY: ctx points to a unique ShardTask<E> owned by the parent stack
    // frame for the entire lifetime of this worker execution.
    let task = unsafe { &mut *ctx.cast::<ShardTask<E>>() };
    execute_shard_task(task);
}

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

pub(super) struct DecodedEnvelope<'a> {
    pub(super) tag: u8,
    pub(super) hlc_ts: u64,
    pub(super) payload: &'a [u8],
}

pub(super) fn shard_dir(base_dir: &Path, core_idx: usize) -> PathBuf {
    base_dir.join(format!("wal_core_{core_idx:02}"))
}

pub(super) fn decode_envelope(raw: &[u8]) -> Option<DecodedEnvelope<'_>> {
    let hdr = raw.first_chunk::<PART_WAL_ENV_HDR_SIZE>()?;
    let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if magic != PART_WAL_ENV_MAGIC || hdr[5] != 0 {
        return None;
    }
    let tag = hdr[4];
    let hlc_ts = u64::from_le_bytes([
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
    ]);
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
    workers: Option<ShardWorkerPool>,
    scratch_counts: Vec<usize>,
    scratch_offsets: Vec<usize>,
    scratch_cursors: Vec<usize>,
    scratch_indices: Vec<usize>,
    scratch_touched: Vec<usize>,
    scratch_hlcs: Vec<u64>,
    scratch_lsns: Vec<Lsn>,
}

impl<E: StorageEnv> PartitionedWalCluster<E> {
    pub(super) fn from_shards(shards: Vec<CoreWal<E>>, next_hlc: u64) -> Self {
        let num_cores = shards.len();
        Self {
            shards,
            commits_per_shard: vec![0u64; num_cores],
            total_barriers: 0,
            next_hlc,
            workers: None,
            scratch_counts: vec![0usize; num_cores],
            scratch_offsets: vec![0usize; num_cores + 1],
            scratch_cursors: vec![0usize; num_cores],
            scratch_indices: Vec::new(),
            scratch_touched: Vec::with_capacity(num_cores),
            scratch_hlcs: Vec::new(),
            scratch_lsns: Vec::new(),
        }
    }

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
        Ok(Self::from_shards(shards, 1))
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
        route_core_by_bytes(table_id.0, key_bytes, self.shards.len() as u64) as usize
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
        let hdr = encode_envelope_hdr(PART_WAL_TAG_SINGLE, 1, ts);
        let lsn = self.shards[core_idx].append_record_parts(
            WalRecordMeta {
                kind: WalRecordKind::Put,
                tablet_id,
                raft_term: RaftTerm(0),
                tablet_lsn: Lsn(0),
                tx_id,
            },
            &hdr,
            payload,
        );
        self.shards[core_idx].flush_group_commit(true)?;
        self.commits_per_shard[core_idx] += 1;
        self.total_barriers += 1;
        Ok(lsn)
    }

    fn scatter_items(&mut self, items: &[ShardWriteItem], collect_hlcs: bool) -> Result<()> {
        let num_cores = self.shards.len();
        self.scratch_counts.fill(0);
        self.scratch_touched.clear();
        if collect_hlcs {
            self.scratch_hlcs.clear();
        }
        for item in items {
            if item.core_idx >= num_cores {
                return Err(ZenonError::InvalidArg(format!(
                    "core_idx {} out of bounds for {num_cores} cores",
                    item.core_idx
                )));
            }
            if collect_hlcs {
                let hlc = self.resolve_hlc(item.hlc_ts);
                self.scratch_hlcs.push(hlc);
            }
            self.scratch_counts[item.core_idx] += 1;
        }

        let mut offset = 0usize;
        for core_idx in 0..num_cores {
            self.scratch_offsets[core_idx] = offset;
            self.scratch_cursors[core_idx] = offset;
            let count = self.scratch_counts[core_idx];
            if count > 0 {
                self.scratch_touched.push(core_idx);
                offset += count;
            }
        }
        self.scratch_offsets[num_cores] = offset;

        if self.scratch_indices.len() < items.len() {
            self.scratch_indices.resize(items.len(), 0);
        }
        for (idx, item) in items.iter().enumerate() {
            let pos = self.scratch_cursors[item.core_idx];
            self.scratch_indices[pos] = idx;
            self.scratch_cursors[item.core_idx] = pos + 1;
        }
        Ok(())
    }

    fn dispatch_touched_shards(
        &mut self,
        items: &[ShardWriteItem],
        spec: ShardDispatchSpec,
        results: &mut [(usize, Lsn)],
    ) -> Result<()>
    where
        E: Send,
    {
        let touched_shards = self.scratch_touched.len();
        if touched_shards == 0 {
            return Ok(());
        }
        if touched_shards == 1 {
            let core_idx = self.scratch_touched[0];
            let shard = &mut self.shards[core_idx];
            let start = self.scratch_offsets[core_idx];
            let end = self.scratch_offsets[core_idx + 1];
            let bucket = &self.scratch_indices[start..end];
            for &idx in bucket {
                let item = &items[idx];
                let (rec_tx, rec_hlc) = if spec.use_hlcs {
                    (item.tx_id, self.scratch_hlcs[idx])
                } else {
                    (spec.tx_id, spec.fixed_hlc)
                };
                let hdr = encode_envelope_hdr(spec.tag, spec.expected_shards, rec_hlc);
                let lsn = shard.append_record_parts(
                    WalRecordMeta {
                        kind: spec.kind,
                        tablet_id: item.tablet_id,
                        raft_term: RaftTerm(0),
                        tablet_lsn: Lsn(0),
                        tx_id: rec_tx,
                    },
                    &hdr,
                    &item.payload,
                );
                results[idx] = (core_idx, lsn);
            }
            shard.flush_group_commit(true)?;
            if spec.record_commits {
                self.commits_per_shard[core_idx] += bucket.len() as u64;
            }
            self.total_barriers += 1;
            return Ok(());
        }

        let num_workers = self.shards.len().saturating_sub(1);
        if self.workers.is_none() {
            self.workers = Some(ShardWorkerPool::new(num_workers)?);
        }

        let mut total_lsn_slots = 0usize;
        for &core_idx in &self.scratch_touched {
            let len = self.scratch_offsets[core_idx + 1] - self.scratch_offsets[core_idx];
            total_lsn_slots += ((len + 7) & !7).max(8);
        }
        if self.scratch_lsns.len() < total_lsn_slots {
            self.scratch_lsns.resize(total_lsn_slots, Lsn(0));
        }

        let shards_base = self.shards.as_mut_ptr();
        let lsns_base = self.scratch_lsns.as_mut_ptr();
        let hlcs_ptr = if spec.use_hlcs {
            self.scratch_hlcs.as_ptr()
        } else {
            std::ptr::null()
        };
        let items_ptr = items.as_ptr();
        let Some(pool) = self.workers.as_ref() else {
            return Ok(());
        };

        let mut inline_tasks: [ShardTask<E>; INLINE_SHARD_TASKS];
        let mut overflow_tasks: Vec<ShardTask<E>>;
        let tasks: &mut [ShardTask<E>] = if touched_shards <= INLINE_SHARD_TASKS {
            inline_tasks = std::array::from_fn(|_| ShardTask::empty());
            &mut inline_tasks[..touched_shards]
        } else {
            overflow_tasks = (0..touched_shards).map(|_| ShardTask::empty()).collect();
            &mut overflow_tasks[..]
        };

        let mut lsn_offset = 0usize;
        for (task, &core_idx) in tasks.iter_mut().zip(self.scratch_touched.iter()) {
            let start = self.scratch_offsets[core_idx];
            let end = self.scratch_offsets[core_idx + 1];
            let bucket = &self.scratch_indices[start..end];
            let len = bucket.len();
            // SAFETY: core_idx values in scratch_touched are strictly distinct and
            // < self.shards.len(); lsn_offset advances by padded stride >= len within
            // scratch_lsns so every task owns disjoint shard and output LSN slices.
            task.shard = unsafe { shards_base.add(core_idx) };
            task.items_ptr = items_ptr;
            task.indices_ptr = bucket.as_ptr();
            task.indices_len = len;
            task.hlcs_ptr = hlcs_ptr;
            task.out_lsns = unsafe { lsns_base.add(lsn_offset) };
            task.tx_id = spec.tx_id;
            task.fixed_hlc = spec.fixed_hlc;
            task.result = Ok(());
            task.core_idx = core_idx;
            task.expected_shards = spec.expected_shards;
            task.tag = spec.tag;
            task.kind = spec.kind;
            lsn_offset += ((len + 7) & !7).max(8);
        }

        if let Some((first_task, rest_tasks)) = tasks.split_first_mut() {
            let mut guard = DispatchGuard {
                pool,
                dispatched: 0,
                waited: false,
            };
            for (worker_idx, task) in rest_tasks.iter_mut().enumerate() {
                let ctx = (task as *mut ShardTask<E>).cast::<()>();
                pool.dispatch(
                    worker_idx,
                    RawJob {
                        func: run_shard_task::<E>,
                        ctx,
                    },
                );
                guard.dispatched = worker_idx + 1;
            }
            execute_shard_task(first_task);
            if let Some(payload) = guard.wait_all() {
                std::panic::resume_unwind(payload);
            }
        }

        let mut first_err: Option<ZenonError> = None;
        let mut read_offset = 0usize;
        for task in tasks.iter_mut() {
            let core_idx = task.core_idx;
            let len = task.indices_len;
            match std::mem::replace(&mut task.result, Ok(())) {
                Ok(()) => {
                    if spec.record_commits {
                        self.commits_per_shard[core_idx] += len as u64;
                    }
                    self.total_barriers += 1;
                    let start = self.scratch_offsets[core_idx];
                    let end = self.scratch_offsets[core_idx + 1];
                    let bucket = &self.scratch_indices[start..end];
                    let lsns = &self.scratch_lsns[read_offset..read_offset + len];
                    for (&idx, &lsn) in bucket.iter().zip(lsns.iter()) {
                        results[idx] = (core_idx, lsn);
                    }
                }
                Err(err) => {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
            read_offset += ((len + 7) & !7).max(8);
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }

    pub fn commit_parallel_batch(&mut self, items: &[ShardWriteItem]) -> Result<Vec<(usize, Lsn)>>
    where
        E: Send,
    {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        self.scatter_items(items, true)?;
        let mut results = vec![(0usize, Lsn(0)); items.len()];
        self.dispatch_touched_shards(
            items,
            ShardDispatchSpec {
                use_hlcs: true,
                tx_id: TxId(0),
                fixed_hlc: 0,
                expected_shards: 1,
                tag: PART_WAL_TAG_SINGLE,
                kind: WalRecordKind::Put,
                record_commits: true,
            },
            &mut results,
        )?;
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
        self.scatter_items(items, false)?;
        let ts = self.resolve_hlc(hlc_ts);
        let expected_shards = u16::try_from(self.scratch_touched.len())
            .map_err(|_| ZenonError::InvalidArg("too many shards in atomic tx".into()))?;
        let mut results = vec![(0usize, Lsn(0)); items.len()];

        self.dispatch_touched_shards(
            items,
            ShardDispatchSpec {
                use_hlcs: false,
                tx_id,
                fixed_hlc: ts,
                expected_shards,
                tag: PART_WAL_TAG_PREPARE,
                kind: WalRecordKind::TxPrepare,
                record_commits: false,
            },
            &mut results,
        )?;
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
        let hdr = encode_envelope_hdr(PART_WAL_TAG_COMMIT, expected_shards, ts);
        let lsn = self.shards[0].append_record_parts(
            WalRecordMeta {
                kind: WalRecordKind::TxCommit,
                tablet_id: TabletId(0),
                raft_term: RaftTerm(0),
                tablet_lsn: Lsn(0),
                tx_id,
            },
            &hdr,
            &[],
        );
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
