use std::collections::BTreeMap;
use std::ops::Bound;

use zenon_core::{Result, TX_ID_NONE, TxId, ZenonError};

use crate::page::PAGE_PAYLOAD_MAX;
use crate::undo::{RowVersionMeta, Snapshot, UNDO_PTR_NONE, UndoLog, UndoRecord};

const ENTRY_OVERHEAD_BYTES: usize = 48;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotRowEntry {
    pub meta: RowVersionMeta,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Default)]
pub struct HotBTree {
    entries: BTreeMap<Vec<u8>, HotRowEntry>,
    approx_bytes: usize,
}

impl HotBTree {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline(always)]
    pub fn estimated_bytes(&self) -> usize {
        self.approx_bytes
    }

    #[inline(always)]
    pub fn estimated_pages(&self) -> usize {
        if self.entries.is_empty() {
            0
        } else {
            self.approx_bytes.div_ceil(PAGE_PAYLOAD_MAX)
        }
    }

    #[inline]
    pub fn max_tx_id(&self) -> TxId {
        let mut max_tx = 0u64;
        for entry in self.entries.values() {
            max_tx = max_tx.max(entry.meta.tx_id.0).max(entry.meta.intent_tx.0);
        }
        TxId(max_tx)
    }

    #[inline]
    pub fn get_raw(&self, key: &[u8]) -> Option<(&RowVersionMeta, &[u8])> {
        self.entries
            .get(key)
            .map(|e| (&e.meta, e.payload.as_slice()))
    }

    #[inline]
    pub fn get_visible<'a>(
        &'a self,
        key: &[u8],
        snap: &Snapshot,
        undo: &'a UndoLog,
    ) -> Option<&'a [u8]> {
        self.get_visible_with(key, snap, undo, |_| true)
    }

    pub fn get_visible_with<'a, F>(
        &'a self,
        key: &[u8],
        snap: &Snapshot,
        undo: &'a UndoLog,
        committed_check: F,
    ) -> Option<&'a [u8]>
    where
        F: Fn(TxId) -> bool,
    {
        let entry = self.entries.get(key)?;
        match resolve_entry_visible(entry, snap, undo, &committed_check) {
            VisibleLookup::Value(v) => Some(v),
            VisibleLookup::Deleted | VisibleLookup::NotVisible => None,
        }
    }

    pub(crate) fn lookup_visible_state<'a, F>(
        &'a self,
        key: &[u8],
        snap: &Snapshot,
        undo: &'a UndoLog,
        committed_check: F,
    ) -> VisibleLookup<'a>
    where
        F: Fn(TxId) -> bool,
    {
        let Some(entry) = self.entries.get(key) else {
            return VisibleLookup::NotVisible;
        };
        resolve_entry_visible(entry, snap, undo, &committed_check)
    }

    pub fn put_version(
        &mut self,
        key: Vec<u8>,
        payload: Vec<u8>,
        tx_id: TxId,
        undo: &mut UndoLog,
    ) -> Result<()> {
        if let Some(entry) = self.entries.get_mut(&key) {
            if entry.meta.has_intent() && entry.meta.intent_tx != tx_id {
                return Err(ZenonError::TxConflict(format!(
                    "write-write conflict with intent tx {}",
                    entry.meta.intent_tx.0
                )));
            }
            let old_len = entry.payload.len();
            let new_len = payload.len();
            let old_payload = std::mem::replace(&mut entry.payload, payload);
            let undo_ptr = undo.push_for_tx(
                tx_id,
                UndoRecord {
                    prev_tx_id: entry.meta.tx_id,
                    prev_undo_ptr: entry.meta.undo_ptr,
                    prev_deleted: entry.meta.deleted,
                    prev_payload: old_payload,
                },
            );
            entry.meta = RowVersionMeta {
                tx_id,
                undo_ptr,
                deleted: false,
                intent_tx: TxId(TX_ID_NONE),
            };
            self.approx_bytes = self.approx_bytes.saturating_sub(old_len) + new_len;
            return Ok(());
        }

        let added = key.len() + payload.len() + ENTRY_OVERHEAD_BYTES;
        self.entries.insert(
            key,
            HotRowEntry {
                meta: RowVersionMeta {
                    tx_id,
                    undo_ptr: UNDO_PTR_NONE,
                    deleted: false,
                    intent_tx: TxId(TX_ID_NONE),
                },
                payload,
            },
        );
        self.approx_bytes += added;
        Ok(())
    }

    pub fn delete_version(&mut self, key: &[u8], tx_id: TxId, undo: &mut UndoLog) -> Result<bool> {
        let Some(entry) = self.entries.get_mut(key) else {
            return Ok(false);
        };
        if entry.meta.has_intent() && entry.meta.intent_tx != tx_id {
            return Err(ZenonError::TxConflict(format!(
                "delete conflict with intent tx {}",
                entry.meta.intent_tx.0
            )));
        }
        if entry.meta.deleted && !entry.meta.has_intent() {
            return Ok(false);
        }
        let old_len = entry.payload.len();
        let old_payload = std::mem::take(&mut entry.payload);
        let undo_ptr = undo.push_for_tx(
            tx_id,
            UndoRecord {
                prev_tx_id: entry.meta.tx_id,
                prev_undo_ptr: entry.meta.undo_ptr,
                prev_deleted: entry.meta.deleted,
                prev_payload: old_payload,
            },
        );
        entry.meta = RowVersionMeta {
            tx_id,
            undo_ptr,
            deleted: true,
            intent_tx: TxId(TX_ID_NONE),
        };
        self.approx_bytes = self.approx_bytes.saturating_sub(old_len);
        Ok(true)
    }

    pub(crate) fn insert_tombstone(&mut self, key: Vec<u8>, tx_id: TxId) {
        let added = key.len() + ENTRY_OVERHEAD_BYTES;
        if self.entries.contains_key(&key) {
            let entry = self.entries.get_mut(&key).unwrap();
            let old_len = entry.payload.len();
            entry.payload.clear();
            entry.meta = RowVersionMeta {
                tx_id,
                undo_ptr: UNDO_PTR_NONE,
                deleted: true,
                intent_tx: TxId(TX_ID_NONE),
            };
            self.approx_bytes = self.approx_bytes.saturating_sub(old_len);
            return;
        }
        self.entries.insert(
            key,
            HotRowEntry {
                meta: RowVersionMeta {
                    tx_id,
                    undo_ptr: UNDO_PTR_NONE,
                    deleted: true,
                    intent_tx: TxId(TX_ID_NONE),
                },
                payload: Vec::new(),
            },
        );
        self.approx_bytes += added;
    }

    pub fn write_intent(
        &mut self,
        key: Vec<u8>,
        payload: Option<Vec<u8>>,
        tx_id: TxId,
        undo: &mut UndoLog,
    ) -> Result<()> {
        if tx_id.0 == TX_ID_NONE {
            return Err(ZenonError::InvalidArg(
                "intent tx_id must be non-zero".into(),
            ));
        }
        if let Some(entry) = self.entries.get_mut(&key) {
            if entry.meta.has_intent() && entry.meta.intent_tx != tx_id {
                return Err(ZenonError::TxConflict(format!(
                    "intent conflict with tx {}",
                    entry.meta.intent_tx.0
                )));
            }
            let old_len = entry.payload.len();
            let deleted = payload.is_none();
            let new_payload = payload.unwrap_or_default();
            let new_len = new_payload.len();
            let undo_ptr = if entry.meta.intent_tx == tx_id {
                entry.payload = new_payload;
                entry.meta.undo_ptr
            } else {
                let old_payload = std::mem::replace(&mut entry.payload, new_payload);
                undo.push_for_tx(
                    tx_id,
                    UndoRecord {
                        prev_tx_id: entry.meta.tx_id,
                        prev_undo_ptr: entry.meta.undo_ptr,
                        prev_deleted: entry.meta.deleted,
                        prev_payload: old_payload,
                    },
                )
            };
            entry.meta = RowVersionMeta {
                tx_id,
                undo_ptr,
                deleted,
                intent_tx: tx_id,
            };
            self.approx_bytes = self.approx_bytes.saturating_sub(old_len) + new_len;
            return Ok(());
        }

        let deleted = payload.is_none();
        let new_payload = payload.unwrap_or_default();
        let added = key.len() + new_payload.len() + ENTRY_OVERHEAD_BYTES;
        self.entries.insert(
            key,
            HotRowEntry {
                meta: RowVersionMeta {
                    tx_id,
                    undo_ptr: UNDO_PTR_NONE,
                    deleted,
                    intent_tx: tx_id,
                },
                payload: new_payload,
            },
        );
        self.approx_bytes += added;
        Ok(())
    }

    pub fn resolve_intent_commit(&mut self, key: &[u8], tx_id: TxId) -> Result<bool> {
        let Some(entry) = self.entries.get_mut(key) else {
            return Ok(false);
        };
        if entry.meta.intent_tx != tx_id {
            return Ok(false);
        }
        entry.meta.intent_tx = TxId(TX_ID_NONE);
        Ok(true)
    }

    pub fn resolve_intent_abort(
        &mut self,
        key: &[u8],
        tx_id: TxId,
        undo: &UndoLog,
    ) -> Result<bool> {
        let Some(entry) = self.entries.get(key) else {
            return Ok(false);
        };
        if entry.meta.intent_tx != tx_id {
            return Ok(false);
        }
        let undo_ptr = entry.meta.undo_ptr;
        if undo_ptr == UNDO_PTR_NONE {
            if let Some(removed) = self.entries.remove(key) {
                let sub = key.len() + removed.payload.len() + ENTRY_OVERHEAD_BYTES;
                self.approx_bytes = self.approx_bytes.saturating_sub(sub);
            }
            return Ok(true);
        }

        let prev = undo.get(undo_ptr).ok_or_else(|| {
            ZenonError::Corruption("missing undo record during intent abort".into())
        })?;
        let entry = self.entries.get_mut(key).unwrap();
        let old_len = entry.payload.len();
        let new_len = prev.prev_payload.len();
        entry.meta = RowVersionMeta {
            tx_id: prev.prev_tx_id,
            undo_ptr: prev.prev_undo_ptr,
            deleted: prev.prev_deleted,
            intent_tx: TxId(TX_ID_NONE),
        };
        entry.payload = prev.prev_payload.clone();
        self.approx_bytes = self.approx_bytes.saturating_sub(old_len) + new_len;
        Ok(true)
    }

    #[inline]
    pub fn scan_visible<'a>(
        &'a self,
        start_key: Option<&[u8]>,
        end_key: Option<&[u8]>,
        snap: &Snapshot,
        undo: &'a UndoLog,
    ) -> Vec<(&'a [u8], &'a [u8])> {
        self.scan_visible_with(start_key, end_key, snap, undo, |_| true)
    }

    pub fn scan_visible_with<'a, F>(
        &'a self,
        start_key: Option<&[u8]>,
        end_key: Option<&[u8]>,
        snap: &Snapshot,
        undo: &'a UndoLog,
        committed_check: F,
    ) -> Vec<(&'a [u8], &'a [u8])>
    where
        F: Fn(TxId) -> bool,
    {
        let lower = match start_key {
            Some(k) => Bound::Included(k),
            None => Bound::Unbounded,
        };
        let upper = match end_key {
            Some(k) => Bound::Excluded(k),
            None => Bound::Unbounded,
        };
        let mut out = Vec::new();
        for (k, entry) in self.entries.range::<[u8], _>((lower, upper)) {
            if let VisibleLookup::Value(v) =
                resolve_entry_visible(entry, snap, undo, &committed_check)
            {
                out.push((k.as_slice(), v));
            }
        }
        out
    }

    pub fn scan_raw(&self) -> impl Iterator<Item = (&[u8], &RowVersionMeta, &[u8])> {
        self.entries
            .iter()
            .map(|(k, e)| (k.as_slice(), &e.meta, e.payload.as_slice()))
    }

    pub fn has_unresolved_intents(&self) -> bool {
        self.entries.values().any(|e| e.meta.has_intent())
    }

    pub fn split_at_mid(&mut self) -> Option<(Vec<u8>, HotBTree)> {
        if self.entries.len() < 2 {
            return None;
        }
        let mid = self.entries.len() / 2;
        let split_key = self.entries.keys().nth(mid)?.clone();
        let right_entries = self.entries.split_off(&split_key);
        let right_bytes: usize = right_entries
            .iter()
            .map(|(k, e)| k.len() + e.payload.len() + ENTRY_OVERHEAD_BYTES)
            .sum();
        self.approx_bytes = self.approx_bytes.saturating_sub(right_bytes);
        Some((
            split_key,
            HotBTree {
                entries: right_entries,
                approx_bytes: right_bytes,
            },
        ))
    }

    pub fn merge_from(&mut self, mut right: HotBTree) {
        self.approx_bytes += right.approx_bytes;
        self.entries.append(&mut right.entries);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.approx_bytes = 0;
    }
}

pub(crate) enum VisibleLookup<'a> {
    Value(&'a [u8]),
    Deleted,
    NotVisible,
}

pub(crate) fn resolve_entry_visible<'a, F>(
    entry: &'a HotRowEntry,
    snap: &Snapshot,
    undo: &'a UndoLog,
    committed_check: &F,
) -> VisibleLookup<'a>
where
    F: Fn(TxId) -> bool,
{
    if !entry.meta.has_intent() && snap.is_visible(entry.meta.tx_id, committed_check) {
        if entry.meta.deleted {
            return VisibleLookup::Deleted;
        }
        return VisibleLookup::Value(entry.payload.as_slice());
    }

    let mut ptr = entry.meta.undo_ptr;
    while ptr != UNDO_PTR_NONE {
        let Some(rec) = undo.get(ptr) else {
            break;
        };
        if snap.is_visible(rec.prev_tx_id, committed_check) {
            if rec.prev_deleted {
                return VisibleLookup::Deleted;
            }
            return VisibleLookup::Value(rec.prev_payload.as_slice());
        }
        ptr = rec.prev_undo_ptr;
    }
    VisibleLookup::NotVisible
}
