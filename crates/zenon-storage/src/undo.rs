use serde::{Deserialize, Serialize};
use zenon_core::{TX_ID_NONE, TxId};

pub const UNDO_PTR_NONE: u64 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RowVersionMeta {
    pub tx_id: TxId,
    pub undo_ptr: u64,
    pub deleted: bool,
    pub intent_tx: TxId,
}

impl RowVersionMeta {
    #[inline(always)]
    pub const fn has_intent(&self) -> bool {
        self.intent_tx.0 != TX_ID_NONE
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoRecord {
    pub prev_tx_id: TxId,
    pub prev_undo_ptr: u64,
    pub prev_deleted: bool,
    pub prev_payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct UndoLog {
    base_ptr: u64,
    records: Vec<UndoRecord>,
    owner_txs: Vec<TxId>,
}

impl Default for UndoLog {
    fn default() -> Self {
        Self::new()
    }
}

impl UndoLog {
    pub fn new() -> Self {
        Self {
            base_ptr: 1,
            records: Vec::new(),
            owner_txs: Vec::new(),
        }
    }

    #[inline]
    pub fn push(&mut self, record: UndoRecord) -> u64 {
        let owner_tx = record.prev_tx_id;
        self.push_for_tx(owner_tx, record)
    }

    #[inline]
    pub fn push_for_tx(&mut self, writer_tx: TxId, record: UndoRecord) -> u64 {
        let ptr = self.base_ptr + self.records.len() as u64;
        self.records.push(record);
        self.owner_txs.push(writer_tx);
        ptr
    }

    #[inline]
    pub fn get(&self, ptr: u64) -> Option<&UndoRecord> {
        if ptr == UNDO_PTR_NONE || ptr < self.base_ptr {
            return None;
        }
        let idx = (ptr - self.base_ptr) as usize;
        self.records.get(idx)
    }

    pub fn gc_before(&mut self, min_active_tx: TxId) -> usize {
        let mut drop_count = 0usize;
        while drop_count < self.owner_txs.len() && self.owner_txs[drop_count] < min_active_tx {
            drop_count += 1;
        }
        if drop_count > 0 {
            self.records.drain(..drop_count);
            self.owner_txs.drain(..drop_count);
            self.base_ptr += drop_count as u64;
        }
        drop_count
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub read_ts: TxId,
    pub active_txs: Vec<TxId>,
}

impl Snapshot {
    #[inline]
    pub fn is_visible<F>(&self, tx_id: TxId, committed_check: F) -> bool
    where
        F: Fn(TxId) -> bool,
    {
        if tx_id.0 == TX_ID_NONE {
            return true;
        }
        if tx_id > self.read_ts {
            return false;
        }
        if self.active_txs.contains(&tx_id) {
            return false;
        }
        committed_check(tx_id)
    }
}
