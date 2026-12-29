use serde::{Deserialize, Serialize};
use zenon_core::{RowMetaFlags, TX_ID_NONE, TxId};

pub const UNDO_PTR_NONE: u64 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RowVersionMeta {
    pub tx_id: TxId,
    pub undo_ptr: u64,
    pub flags: RowMetaFlags,
    pub intent_tx: TxId,
}

impl RowVersionMeta {
    #[inline(always)]
    pub const fn live(tx_id: TxId) -> Self {
        Self {
            tx_id,
            undo_ptr: UNDO_PTR_NONE,
            flags: RowMetaFlags::LIVE,
            intent_tx: TxId(TX_ID_NONE),
        }
    }

    #[inline(always)]
    pub const fn has_intent(&self) -> bool {
        self.intent_tx.0 != TX_ID_NONE
    }

    #[inline(always)]
    pub const fn is_live(&self) -> bool {
        self.flags.is_live()
    }

    #[inline(always)]
    pub const fn is_deleted(&self) -> bool {
        self.flags.is_deleted()
    }

    #[inline(always)]
    pub const fn is_locked(&self) -> bool {
        self.flags.is_locked()
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UndoRecord {
    pub prev_tx_id: TxId,
    pub prev_undo_ptr: u64,
    pub payload_off: u64,
    pub payload_len: u32,
    pub prev_deleted: bool,
}

const _: () = assert!(std::mem::size_of::<UndoRecord>() == 32);

#[derive(Debug, Clone)]
pub struct UndoLog {
    base_ptr: u64,
    arena_base: u64,
    records: Vec<UndoRecord>,
    owner_txs: Vec<TxId>,
    arena: Vec<u8>,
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
            arena_base: 0,
            records: Vec::new(),
            owner_txs: Vec::new(),
            arena: Vec::new(),
        }
    }

    #[inline]
    pub fn push_record(
        &mut self,
        writer_tx: TxId,
        prev_tx_id: TxId,
        prev_undo_ptr: u64,
        prev_deleted: bool,
        prev_payload: &[u8],
    ) -> u64 {
        let payload_off = self.arena_base + self.arena.len() as u64;
        self.arena.extend_from_slice(prev_payload);
        let ptr = self.base_ptr + self.records.len() as u64;
        self.records.push(UndoRecord {
            prev_tx_id,
            prev_undo_ptr,
            payload_off,
            payload_len: prev_payload.len() as u32,
            prev_deleted,
        });
        self.owner_txs.push(writer_tx);
        ptr
    }

    #[inline(always)]
    pub fn payload(&self, rec: &UndoRecord) -> &[u8] {
        let len = rec.payload_len as usize;
        if len == 0 {
            return &[];
        }
        let Some(rel) = rec.payload_off.checked_sub(self.arena_base) else {
            return &[];
        };
        let start = rel as usize;
        let end = start.saturating_add(len);
        self.arena.get(start..end).unwrap_or(&[])
    }

    #[inline]
    pub fn get(&self, ptr: u64) -> Option<(UndoRecord, &[u8])> {
        if ptr == UNDO_PTR_NONE || ptr < self.base_ptr {
            return None;
        }
        let idx = (ptr - self.base_ptr) as usize;
        let rec = *self.records.get(idx)?;
        Some((rec, self.payload(&rec)))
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
            if let Some(first) = self.records.first() {
                let drop_bytes = first.payload_off.saturating_sub(self.arena_base) as usize;
                let clamped = drop_bytes.min(self.arena.len());
                if clamped > 0 {
                    self.arena.drain(..clamped);
                    self.arena_base += clamped as u64;
                }
            } else {
                self.arena_base += self.arena.len() as u64;
                self.arena.clear();
            }
        }
        drop_count
    }

    pub fn transform_live_payloads<F>(&mut self, mut f: F) -> zenon_core::Result<()>
    where
        F: FnMut(&[u8], &mut Vec<u8>) -> zenon_core::Result<()>,
    {
        if self.records.is_empty() {
            return Ok(());
        }
        let mut new_arena = Vec::with_capacity(self.arena.len());
        let mut scratch = Vec::with_capacity(128);
        for rec in &mut self.records {
            let new_off = new_arena.len() as u64;
            if rec.prev_deleted || rec.payload_len == 0 {
                rec.payload_off = new_off;
                rec.payload_len = 0;
                continue;
            }
            let rel = rec.payload_off.saturating_sub(self.arena_base) as usize;
            let end = rel.saturating_add(rec.payload_len as usize);
            let old_slice = self.arena.get(rel..end).unwrap_or(&[]);
            scratch.clear();
            f(old_slice, &mut scratch)?;
            new_arena.extend_from_slice(&scratch);
            rec.payload_off = new_off;
            rec.payload_len = scratch.len() as u32;
        }
        self.arena = new_arena;
        self.arena_base = 0;
        Ok(())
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
