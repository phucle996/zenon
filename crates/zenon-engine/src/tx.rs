use hashbrown::HashSet;
use zenon_core::{
    BucketId, NamespaceId, Result, StorageEnv, TableId, TxId, ZenonError, hash_partition_bucket,
};
use zenon_lock::WaiterId;
use zenon_wal::WalChangeOp;
use zenon_worker::{BatchCursor, ExecResult, TxState, VectorBatch};

use crate::ZenonEngine;
use crate::boxes::PendingBoxOp;
use crate::state::snapshot::backend::LazyScanCursor;

#[derive(Debug, Clone)]
pub struct PendingRowChange {
    pub ns_id: NamespaceId,
    pub table_id: TableId,
    pub bucket_id: BucketId,
    pub op: WalChangeOp,
    pub pk: Vec<u8>,
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
}

pub struct DeferredExecOutcome {
    pub result: ExecResult,
    pub wal_dirty: bool,
    pub full_snapshot_rebuild: bool,
    pub dirty_keys: Vec<(TableId, Vec<u8>)>,
    pub committed_changes: Vec<PendingRowChange>,
    pub blocked_waiter: Option<WaiterId>,
    pub blocked_autocommit_tx: Option<TxId>,
}

impl DeferredExecOutcome {
    #[inline]
    pub fn clean(result: ExecResult, full_snapshot_rebuild: bool) -> Self {
        Self {
            result,
            wal_dirty: false,
            full_snapshot_rebuild,
            dirty_keys: Vec::new(),
            committed_changes: Vec::new(),
            blocked_waiter: None,
            blocked_autocommit_tx: None,
        }
    }
}

pub enum LocalTryResult {
    Handled(Result<ExecResult>),
    NeedsWriter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlClusterKind {
    ReadOnly,
    TxBegin,
    TxCommit,
    TxRollback,
    Ddl,
    Dml,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadGate {
    Standalone,
    Cluster {
        is_leader: bool,
        lease_valid: bool,
        within_staleness: bool,
    },
}

pub enum ZenonScanCursor {
    Eager(std::vec::IntoIter<VectorBatch>),
    Lazy(Box<LazyScanCursor>),
}

impl BatchCursor for ZenonScanCursor {
    fn next_batch(&mut self) -> Result<Option<VectorBatch>> {
        match self {
            Self::Eager(iter) => Ok(iter.next()),
            Self::Lazy(cursor) => cursor.next_batch(),
        }
    }
}

pub const DEFAULT_SEQUENCE_LEASE_BLOCK: i64 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SequenceLease {
    pub next_val: i64,
    pub lease_end: i64,
}

const _: () = assert!(std::mem::size_of::<SequenceLease>() == 16);

impl SequenceLease {
    #[inline(always)]
    pub fn from_high_water(max_val: i64) -> Self {
        Self {
            next_val: max_val,
            lease_end: i64::MAX,
        }
    }

    #[inline(always)]
    pub fn with_lease_block(start_inclusive: i64, block_len: i64) -> Self {
        let lease_end = start_inclusive
            .saturating_add(block_len.max(1))
            .saturating_sub(1);
        Self {
            next_val: start_inclusive.saturating_sub(1),
            lease_end,
        }
    }

    #[inline(always)]
    pub fn has_local_budget(&self) -> bool {
        self.next_val < self.lease_end
    }

    #[inline(always)]
    pub fn next_checked(&mut self) -> Result<i64> {
        let next = self
            .next_val
            .checked_add(1)
            .ok_or_else(|| ZenonError::InvalidArg("BIGSERIAL sequence overflow".into()))?;
        if next > self.lease_end {
            return Err(ZenonError::InvalidArg(
                "BIGSERIAL local sequence lease exhausted".into(),
            ));
        }
        self.next_val = next;
        Ok(next)
    }

    #[inline(always)]
    pub fn sync_max(&mut self, val: i64) {
        if val > self.next_val {
            self.next_val = val;
        }
        if val > self.lease_end {
            self.lease_end = val;
        }
    }
}

#[derive(Clone)]
pub(crate) struct TxSavepointEntry {
    pub(crate) name: String,
    pub(crate) write_set: Option<zenon_worker::TxWriteSet>,
    pub(crate) dirty_tables: HashSet<TableId>,
    pub(crate) dirty_keys_len: usize,
    pub(crate) row_changes_len: usize,
    pub(crate) box_ops_len: usize,
}

#[derive(Default)]
pub(crate) struct TxScratch {
    pub(crate) dirty_tables: HashSet<TableId>,
    pub(crate) dirty_keys: Vec<(TableId, Vec<u8>)>,
    pub(crate) row_changes: Vec<PendingRowChange>,
    pub(crate) box_ops: Vec<PendingBoxOp>,
    pub(crate) savepoints: Vec<TxSavepointEntry>,
    pub(crate) use_partitioned_wal: bool,
}

pub(crate) struct CommittedTxParts {
    pub(crate) wal_dirty: bool,
    pub(crate) dirty_keys: Vec<(TableId, Vec<u8>)>,
    pub(crate) committed_changes: Vec<PendingRowChange>,
}


#[inline]
pub(crate) fn cdc_bucket_id(pk_bytes: &[u8]) -> BucketId {
    if pk_bytes.is_empty() {
        BucketId(0)
    } else {
        BucketId(hash_partition_bucket(pk_bytes, 16).0)
    }
}

impl<E: StorageEnv> ZenonEngine<E> {

    pub fn abort_tx(&mut self, tx_id: TxId) {
        self.tx_state.remove(&tx_id);
        self.release_tx_locks(tx_id, &[]);
        let _ = self.tx_mgr.abort_tx(tx_id);
    }

    pub(crate) fn commit_tx_epilogue(
        &mut self,
        tx_id: TxId,
        sync_wal: bool,
    ) -> Result<CommittedTxParts> {
        let scratch = self.tx_state.remove(&tx_id).unwrap_or_default();
        self.finish_commit_scratch(tx_id, scratch, sync_wal)
    }

    pub(crate) fn commit_tx_epilogue_sql(
        &mut self,
        tx_id: TxId,
        sync_wal: bool,
        force_partitioned_wal: bool,
    ) -> Result<CommittedTxParts>
    where
        E: Send,
    {
        let scratch = self.tx_state.remove(&tx_id).unwrap_or_default();
        let use_part = scratch.use_partitioned_wal || force_partitioned_wal;
        if use_part
            && !scratch.dirty_keys.is_empty()
            && let Some(mut cluster) = self.wal_cluster.take()
        {
            let commit_res = self.tx_mgr.commit_tx_partitioned(tx_id, &mut cluster);
            self.wal_cluster = Some(cluster);
            let (_, touched) = commit_res?;
            self.partitioned_wal_commits += touched as u64;
            self.wal_sync_barriers += 1;
            let (_, box_dirty) = self.commit_box_ops_vec(tx_id, scratch.box_ops, sync_wal)?;
            self.release_tx_locks(tx_id, &scratch.dirty_keys);
            return Ok(CommittedTxParts {
                wal_dirty: box_dirty,
                dirty_keys: scratch.dirty_keys,
                committed_changes: scratch.row_changes,
            });
        }
        self.finish_commit_scratch(tx_id, scratch, sync_wal)
    }

    fn finish_commit_scratch(
        &mut self,
        tx_id: TxId,
        scratch: TxScratch,
        sync_wal: bool,
    ) -> Result<CommittedTxParts> {
        let dirty_keys = scratch.dirty_keys;
        let committed_changes = scratch.row_changes;
        let mut wal_dirty = if sync_wal {
            self.tx_mgr.commit_tx(tx_id)?;
            if !dirty_keys.is_empty() {
                self.wal_sync_barriers += 1;
            }
            false
        } else {
            self.tx_mgr.commit_tx_deferred(tx_id)?;
            !dirty_keys.is_empty()
        };
        let (_, box_dirty) = self.commit_box_ops_vec(tx_id, scratch.box_ops, sync_wal)?;
        wal_dirty |= box_dirty;
        self.release_tx_locks(tx_id, &dirty_keys);
        Ok(CommittedTxParts {
            wal_dirty,
            dirty_keys,
            committed_changes,
        })
    }

    pub fn is_tx_pending(&self, tx_id: TxId) -> bool {
        matches!(self.tx_mgr.tx_table().status(tx_id), Some(TxState::Pending))
    }

    pub(crate) fn mark_tx_dirty(&mut self, tx_id: TxId, table_id: TableId, pk_bytes: Vec<u8>) {
        let scratch = self.tx_state.entry(tx_id).or_default();
        scratch.dirty_tables.insert(table_id);
        scratch.dirty_keys.push((table_id, pk_bytes));
    }

    #[inline]
    pub(crate) fn record_tx_change(&mut self, tx_id: TxId, change: PendingRowChange) {
        self.tx_state
            .entry(tx_id)
            .or_default()
            .row_changes
            .push(change);
    }

    pub(crate) fn tx_has_pending_writes(&self, tx_id: TxId, table_id: TableId) -> bool {
        self.tx_state
            .get(&tx_id)
            .is_some_and(|s| s.dirty_tables.contains(&table_id))
    }
}
