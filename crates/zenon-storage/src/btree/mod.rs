mod arena;
mod node;
mod simd;

use zenon_core::{Result, RowMetaFlags, TX_ID_NONE, TxId, ZenonError};

use crate::page::PAGE_PAYLOAD_MAX;
use crate::undo::{RowVersionMeta, Snapshot, UNDO_PTR_NONE, UndoLog, UndoRecord};

use arena::{ByteArena, ByteSpan};
use node::{InternalNode, LeafNode, NODE_CAP, NODE_NONE, NodeIdx};

const ENTRY_OVERHEAD_BYTES: usize = 48;
const MAX_TREE_HEIGHT: usize = 24;
const LEAF_GROW_THRESHOLD: usize = 256;
const TREE_COMPACT_MIN_LEAVES: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotIndexMemoryStats {
    pub live_entries: usize,
    pub leaf_count: usize,
    pub empty_leaves: usize,
    pub leaf_fill_pct: u8,
    pub internal_count: usize,
    pub leaf_bytes_used: usize,
    pub leaf_bytes_cap: usize,
    pub internal_bytes_used: usize,
    pub internal_bytes_cap: usize,
    pub arena_used_bytes: usize,
    pub arena_cap_bytes: usize,
    pub arena_dead_bytes: usize,
    pub total_allocated_bytes: usize,
    pub leaf_struct_bytes: usize,
    pub internal_struct_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct HotBTree {
    leaves: Vec<LeafNode>,
    internals: Vec<InternalNode>,
    arena: ByteArena,
    root: NodeIdx,
    head_leaf: NodeIdx,
    tail_leaf: NodeIdx,
    height: u8,
    count: usize,
    approx_bytes: usize,
}

impl Default for HotBTree {
    fn default() -> Self {
        Self::new()
    }
}

impl HotBTree {
    pub fn new() -> Self {
        Self {
            leaves: Vec::new(),
            internals: Vec::new(),
            arena: ByteArena::new(),
            root: NODE_NONE,
            head_leaf: NODE_NONE,
            tail_leaf: NODE_NONE,
            height: 0,
            count: 0,
            approx_bytes: 0,
        }
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.count
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[inline(always)]
    pub fn estimated_bytes(&self) -> usize {
        self.approx_bytes
    }

    #[inline(always)]
    pub fn estimated_pages(&self) -> usize {
        if self.count == 0 {
            0
        } else {
            self.approx_bytes.div_ceil(PAGE_PAYLOAD_MAX)
        }
    }

    #[inline]
    pub fn max_tx_id(&self) -> TxId {
        let mut max_tx = 0u64;
        let mut cur = self.head_leaf;
        while cur != NODE_NONE {
            let leaf = &self.leaves[cur as usize];
            let len = leaf.len_usize();
            for &tx in &leaf.tx_ids[..len] {
                max_tx = max_tx.max(tx);
            }
            if leaf.intent_mask != 0 {
                for &itx in &leaf.intent_txs[..len] {
                    max_tx = max_tx.max(itx);
                }
            }
            cur = leaf.next;
        }
        TxId(max_tx)
    }

    #[inline]
    pub fn get_raw(&self, key: &[u8]) -> Option<(RowVersionMeta, &[u8])> {
        let (leaf_idx, slot) = self.find_slot(key)?;
        let leaf = &self.leaves[leaf_idx as usize];
        Some((leaf.meta_at(slot), self.arena.get(leaf.vals[slot])))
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
        match self.lookup_visible_state(key, snap, undo, committed_check) {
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
        let Some((leaf_idx, slot)) = self.find_slot(key) else {
            return VisibleLookup::NotVisible;
        };
        let leaf = &self.leaves[leaf_idx as usize];
        let bit = 1u16 << slot;
        if (leaf.intent_mask & bit) == 0
            && snap.is_visible(TxId(leaf.tx_ids[slot]), &committed_check)
        {
            if (leaf.live_mask & bit) == 0 {
                return VisibleLookup::Deleted;
            }
            return VisibleLookup::Value(self.arena.get(leaf.vals[slot]));
        }
        resolve_undo_visible(leaf.undo_ptrs[slot], snap, undo, &committed_check)
    }

    #[inline]
    pub fn set_row_lock_bits(
        &mut self,
        key: &[u8],
        locked_ex: bool,
        locked_sh: bool,
        has_waiters: bool,
    ) -> bool {
        let Some((leaf_idx, slot)) = self.find_slot(key) else {
            return false;
        };
        let Some(leaf) = self.leaves.get_mut(leaf_idx as usize) else {
            return false;
        };
        leaf.set_lock_bits(slot, locked_ex, locked_sh, has_waiters);
        true
    }

    pub fn put_version(
        &mut self,
        key: &[u8],
        payload: &[u8],
        tx_id: TxId,
        undo: &mut UndoLog,
    ) -> Result<()> {
        let meta = RowVersionMeta::live(tx_id);
        if self.root == NODE_NONE {
            self.insert_root_entry(key, meta, payload)?;
            self.approx_bytes += key.len() + payload.len() + ENTRY_OVERHEAD_BYTES;
            return Ok(());
        }
        if self.is_strictly_after_tail(key) {
            self.append_right_edge(key, meta, payload)?;
            self.approx_bytes += key.len() + payload.len() + ENTRY_OVERHEAD_BYTES;
            return Ok(());
        }
        let mut path = [(NODE_NONE, 0usize); MAX_TREE_HEIGHT];
        let (leaf_idx, depth) = self.descend_with_path(key, &mut path)?;
        match self.leaves[leaf_idx as usize].search(&self.arena, key) {
            Ok(slot) => {
                let existing = self.leaves[leaf_idx as usize].meta_at(slot);
                if existing.has_intent() && existing.intent_tx != tx_id {
                    return Err(ZenonError::TxConflict(format!(
                        "write-write conflict with intent tx {}",
                        existing.intent_tx.0
                    )));
                }
                let old_span = self.leaves[leaf_idx as usize].vals[slot];
                let old_len = old_span.len_usize();
                let new_len = payload.len();
                let old_payload = self.arena.get(old_span).to_vec();
                let new_span = self.arena.replace_unique(old_span, payload)?;
                let undo_ptr = undo.push_for_tx(
                    tx_id,
                    UndoRecord {
                        prev_tx_id: existing.tx_id,
                        prev_undo_ptr: existing.undo_ptr,
                        prev_deleted: existing.is_deleted(),
                        prev_payload: old_payload,
                    },
                );
                let mut flags = RowMetaFlags::LIVE;
                flags.set_lock_bits(
                    existing.flags.is_locked_ex(),
                    existing.flags.is_locked_sh(),
                    existing.flags.has_waiters(),
                );
                let leaf = &mut self.leaves[leaf_idx as usize];
                leaf.vals[slot] = new_span;
                leaf.set_meta(
                    slot,
                    RowVersionMeta {
                        tx_id,
                        undo_ptr,
                        flags,
                        intent_tx: TxId(TX_ID_NONE),
                    },
                );
                self.approx_bytes = self.approx_bytes.saturating_sub(old_len) + new_len;
                self.maybe_compact_arena();
                Ok(())
            }
            Err(pos) => {
                self.insert_at_leaf(leaf_idx, pos, key, meta, payload, &path[..depth])?;
                self.approx_bytes += key.len() + payload.len() + ENTRY_OVERHEAD_BYTES;
                Ok(())
            }
        }
    }

    pub fn delete_version(&mut self, key: &[u8], tx_id: TxId, undo: &mut UndoLog) -> Result<bool> {
        let Some((leaf_idx, slot)) = self.find_slot(key) else {
            return Ok(false);
        };
        let meta = self.leaves[leaf_idx as usize].meta_at(slot);
        if meta.has_intent() && meta.intent_tx != tx_id {
            return Err(ZenonError::TxConflict(format!(
                "delete conflict with intent tx {}",
                meta.intent_tx.0
            )));
        }
        if meta.is_deleted() && !meta.has_intent() {
            return Ok(false);
        }
        let old_span = self.leaves[leaf_idx as usize].vals[slot];
        let old_len = old_span.len_usize();
        let old_payload = self.arena.get(old_span).to_vec();
        self.arena.mark_dead(old_span);
        let undo_ptr = undo.push_for_tx(
            tx_id,
            UndoRecord {
                prev_tx_id: meta.tx_id,
                prev_undo_ptr: meta.undo_ptr,
                prev_deleted: meta.is_deleted(),
                prev_payload: old_payload,
            },
        );
        let mut flags = RowMetaFlags::DEAD;
        flags.set_lock_bits(
            meta.flags.is_locked_ex(),
            meta.flags.is_locked_sh(),
            meta.flags.has_waiters(),
        );
        let leaf = &mut self.leaves[leaf_idx as usize];
        leaf.vals[slot] = ByteSpan::EMPTY;
        leaf.set_meta(
            slot,
            RowVersionMeta {
                tx_id,
                undo_ptr,
                flags,
                intent_tx: TxId(TX_ID_NONE),
            },
        );
        self.approx_bytes = self.approx_bytes.saturating_sub(old_len);
        self.maybe_compact_arena();
        Ok(true)
    }

    pub(crate) fn insert_tombstone(&mut self, key: &[u8], tx_id: TxId) {
        let meta = RowVersionMeta {
            tx_id,
            undo_ptr: UNDO_PTR_NONE,
            flags: RowMetaFlags::DEAD,
            intent_tx: TxId(TX_ID_NONE),
        };
        if self.root == NODE_NONE {
            if self.insert_root_entry(key, meta, &[]).is_ok() {
                self.approx_bytes += key.len() + ENTRY_OVERHEAD_BYTES;
            }
            return;
        }
        if self.is_strictly_after_tail(key) {
            if self.append_right_edge(key, meta, &[]).is_ok() {
                self.approx_bytes += key.len() + ENTRY_OVERHEAD_BYTES;
            }
            return;
        }
        let mut path = [(NODE_NONE, 0usize); MAX_TREE_HEIGHT];
        let Ok((leaf_idx, depth)) = self.descend_with_path(key, &mut path) else {
            return;
        };
        match self.leaves[leaf_idx as usize].search(&self.arena, key) {
            Ok(slot) => {
                let old_span = self.leaves[leaf_idx as usize].vals[slot];
                let old_len = old_span.len_usize();
                self.arena.mark_dead(old_span);
                let leaf = &mut self.leaves[leaf_idx as usize];
                leaf.vals[slot] = ByteSpan::EMPTY;
                leaf.set_meta(slot, meta);
                self.approx_bytes = self.approx_bytes.saturating_sub(old_len);
                self.maybe_compact_arena();
            }
            Err(pos) => {
                if self
                    .insert_at_leaf(leaf_idx, pos, key, meta, &[], &path[..depth])
                    .is_ok()
                {
                    self.approx_bytes += key.len() + ENTRY_OVERHEAD_BYTES;
                }
            }
        }
    }

    pub fn write_intent(
        &mut self,
        key: &[u8],
        payload: Option<&[u8]>,
        tx_id: TxId,
        undo: &mut UndoLog,
    ) -> Result<()> {
        if tx_id.0 == TX_ID_NONE {
            return Err(ZenonError::InvalidArg(
                "intent tx_id must be non-zero".into(),
            ));
        }
        let flags = RowMetaFlags::from_live(payload.is_some());
        let new_bytes = payload.unwrap_or(&[]);
        let new_meta = RowVersionMeta {
            tx_id,
            undo_ptr: UNDO_PTR_NONE,
            flags,
            intent_tx: tx_id,
        };
        if self.root == NODE_NONE {
            self.insert_root_entry(key, new_meta, new_bytes)?;
            self.approx_bytes += key.len() + new_bytes.len() + ENTRY_OVERHEAD_BYTES;
            return Ok(());
        }
        if self.is_strictly_after_tail(key) {
            self.append_right_edge(key, new_meta, new_bytes)?;
            self.approx_bytes += key.len() + new_bytes.len() + ENTRY_OVERHEAD_BYTES;
            return Ok(());
        }
        let mut path = [(NODE_NONE, 0usize); MAX_TREE_HEIGHT];
        let (leaf_idx, depth) = self.descend_with_path(key, &mut path)?;
        match self.leaves[leaf_idx as usize].search(&self.arena, key) {
            Ok(slot) => {
                let meta = self.leaves[leaf_idx as usize].meta_at(slot);
                if meta.has_intent() && meta.intent_tx != tx_id {
                    return Err(ZenonError::TxConflict(format!(
                        "intent conflict with tx {}",
                        meta.intent_tx.0
                    )));
                }
                let old_span = self.leaves[leaf_idx as usize].vals[slot];
                let old_len = old_span.len_usize();
                let new_len = new_bytes.len();
                let undo_ptr = if meta.intent_tx == tx_id {
                    meta.undo_ptr
                } else {
                    let old_payload = self.arena.get(old_span).to_vec();
                    undo.push_for_tx(
                        tx_id,
                        UndoRecord {
                            prev_tx_id: meta.tx_id,
                            prev_undo_ptr: meta.undo_ptr,
                            prev_deleted: meta.is_deleted(),
                            prev_payload: old_payload,
                        },
                    )
                };
                let mut updated_flags = flags;
                updated_flags.set_lock_bits(
                    meta.flags.is_locked_ex(),
                    meta.flags.is_locked_sh(),
                    meta.flags.has_waiters(),
                );
                let new_span = self.arena.replace_unique(old_span, new_bytes)?;
                let leaf = &mut self.leaves[leaf_idx as usize];
                leaf.vals[slot] = new_span;
                leaf.set_meta(
                    slot,
                    RowVersionMeta {
                        tx_id,
                        undo_ptr,
                        flags: updated_flags,
                        intent_tx: tx_id,
                    },
                );
                self.approx_bytes = self.approx_bytes.saturating_sub(old_len) + new_len;
                self.maybe_compact_arena();
                Ok(())
            }
            Err(pos) => {
                self.insert_at_leaf(leaf_idx, pos, key, new_meta, new_bytes, &path[..depth])?;
                self.approx_bytes += key.len() + new_bytes.len() + ENTRY_OVERHEAD_BYTES;
                Ok(())
            }
        }
    }

    pub fn resolve_intent_commit(&mut self, key: &[u8], tx_id: TxId) -> Result<bool> {
        let Some((leaf_idx, slot)) = self.find_slot(key) else {
            return Ok(false);
        };
        let leaf = &mut self.leaves[leaf_idx as usize];
        if leaf.intent_txs[slot] != tx_id.0 {
            return Ok(false);
        }
        leaf.clear_intent(slot);
        Ok(true)
    }

    pub fn resolve_intent_abort(
        &mut self,
        key: &[u8],
        tx_id: TxId,
        undo: &UndoLog,
    ) -> Result<bool> {
        let Some((leaf_idx, slot)) = self.find_slot(key) else {
            return Ok(false);
        };
        let meta = self.leaves[leaf_idx as usize].meta_at(slot);
        if meta.intent_tx != tx_id {
            return Ok(false);
        }
        let undo_ptr = meta.undo_ptr;
        if undo_ptr == UNDO_PTR_NONE {
            let (old_k, old_v) = self.leaves[leaf_idx as usize].remove_at(slot, &self.arena);
            let sub = old_k.len_usize() + old_v.len_usize() + ENTRY_OVERHEAD_BYTES;
            self.arena.mark_dead(old_k);
            self.arena.mark_dead(old_v);
            self.count -= 1;
            self.approx_bytes = self.approx_bytes.saturating_sub(sub);
            if self.count == 0 {
                self.clear();
            } else if self.leaves.len() >= TREE_COMPACT_MIN_LEAVES
                && self.count * 4 < self.leaves.len() * NODE_CAP
            {
                self.compact_tree();
            } else {
                self.maybe_compact_arena();
            }
            return Ok(true);
        }

        let prev = undo.get(undo_ptr).ok_or_else(|| {
            ZenonError::Corruption("missing undo record during intent abort".into())
        })?;
        let old_span = self.leaves[leaf_idx as usize].vals[slot];
        let old_len = old_span.len_usize();
        let new_len = prev.prev_payload.len();
        let new_span = self.arena.replace_unique(old_span, &prev.prev_payload)?;
        let leaf = &mut self.leaves[leaf_idx as usize];
        leaf.vals[slot] = new_span;
        leaf.set_meta(
            slot,
            RowVersionMeta {
                tx_id: prev.prev_tx_id,
                undo_ptr: prev.prev_undo_ptr,
                flags: RowMetaFlags::from_deleted(prev.prev_deleted),
                intent_tx: TxId(TX_ID_NONE),
            },
        );
        self.approx_bytes = self.approx_bytes.saturating_sub(old_len) + new_len;
        self.maybe_compact_arena();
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
        let mut out = Vec::new();
        for (k, meta, payload) in self.scan_raw_range(start_key, end_key) {
            if let VisibleLookup::Value(v) =
                resolve_slot_visible(meta, payload, snap, undo, &committed_check)
            {
                out.push((k, v));
            }
        }
        out
    }

    #[inline]
    pub fn scan_raw(&self) -> HotBTreeScanIter<'_, '_> {
        self.scan_raw_range(None, None)
    }

    pub fn scan_raw_range<'a, 'b>(
        &'a self,
        start_key: Option<&[u8]>,
        end_key: Option<&'b [u8]>,
    ) -> HotBTreeScanIter<'a, 'b> {
        if self.count == 0 {
            return HotBTreeScanIter {
                tree: self,
                leaf_idx: NODE_NONE,
                slot: 0,
                end_key,
            };
        }
        let (mut leaf_idx, mut slot) = match start_key {
            Some(sk) => {
                let l_idx = self.descend_to_leaf(sk);
                let leaf = &self.leaves[l_idx as usize];
                let pos = match leaf.search(&self.arena, sk) {
                    Ok(p) | Err(p) => p,
                };
                (l_idx, pos)
            }
            None => (self.head_leaf, 0),
        };
        while leaf_idx != NODE_NONE && slot >= self.leaves[leaf_idx as usize].len_usize() {
            leaf_idx = self.leaves[leaf_idx as usize].next;
            slot = 0;
        }
        HotBTreeScanIter {
            tree: self,
            leaf_idx,
            slot,
            end_key,
        }
    }

    pub fn has_unresolved_intents(&self) -> bool {
        let mut cur = self.head_leaf;
        while cur != NODE_NONE {
            let leaf = &self.leaves[cur as usize];
            if leaf.intent_mask != 0 {
                return true;
            }
            cur = leaf.next;
        }
        false
    }

    pub fn split_at_mid(&mut self) -> Option<(Vec<u8>, HotBTree)> {
        if self.count < 2 {
            return None;
        }
        let mid = self.count / 2;
        let mut left = HotBTree::with_capacity_hint(mid, self.approx_bytes / 2);
        let mut right = HotBTree::with_capacity_hint(self.count - mid, self.approx_bytes / 2);
        let mut split_key: Option<Vec<u8>> = None;
        let mut idx = 0usize;

        let mut cur = self.head_leaf;
        while cur != NODE_NONE {
            let leaf = &self.leaves[cur as usize];
            for slot in 0..leaf.len_usize() {
                let k = self.arena.get(leaf.keys[slot]);
                let v = self.arena.get(leaf.vals[slot]);
                let m = leaf.meta_at(slot);
                let added = k.len() + v.len() + ENTRY_OVERHEAD_BYTES;
                if idx < mid {
                    let _ = left.insert_new_entry(k, m, v);
                    left.approx_bytes += added;
                } else {
                    if split_key.is_none() {
                        split_key = Some(k.to_vec());
                    }
                    let _ = right.insert_new_entry(k, m, v);
                    right.approx_bytes += added;
                }
                idx += 1;
            }
            cur = leaf.next;
        }

        *self = left;
        Some((split_key?, right))
    }

    pub fn merge_from(&mut self, right: HotBTree) {
        if right.count == 0 {
            return;
        }
        if self.count == 0 {
            *self = right;
            return;
        }
        for (k, meta, v) in right.scan_raw() {
            if let Some((leaf_idx, slot)) = self.find_slot(k) {
                let old_span = self.leaves[leaf_idx as usize].vals[slot];
                let old_len = old_span.len_usize();
                if let Ok(new_span) = self.arena.replace_unique(old_span, v) {
                    let leaf = &mut self.leaves[leaf_idx as usize];
                    leaf.vals[slot] = new_span;
                    leaf.set_meta(slot, meta);
                    self.approx_bytes = self.approx_bytes.saturating_sub(old_len) + v.len();
                }
            } else {
                let added = k.len() + v.len() + ENTRY_OVERHEAD_BYTES;
                if self.insert_new_entry(k, meta, v).is_ok() {
                    self.approx_bytes += added;
                }
            }
        }
        self.maybe_compact_arena();
    }

    pub fn clear(&mut self) {
        self.leaves = Vec::new();
        self.internals = Vec::new();
        self.arena = ByteArena::new();
        self.root = NODE_NONE;
        self.head_leaf = NODE_NONE;
        self.tail_leaf = NODE_NONE;
        self.height = 0;
        self.count = 0;
        self.approx_bytes = 0;
    }

    pub fn memory_stats(&self) -> HotIndexMemoryStats {
        let leaf_struct_bytes = std::mem::size_of::<LeafNode>();
        let internal_struct_bytes = std::mem::size_of::<InternalNode>();
        let empty_leaves = self.leaves.iter().filter(|l| l.len == 0).count();
        let total_leaf_slots = self.leaves.len() * NODE_CAP;
        let leaf_fill_pct = (self.count * 100)
            .checked_div(total_leaf_slots)
            .map_or(100, |p| p.min(100) as u8);
        let leaf_bytes_used = self.leaves.len() * leaf_struct_bytes;
        let leaf_bytes_cap = self.leaves.capacity() * leaf_struct_bytes;
        let internal_bytes_used = self.internals.len() * internal_struct_bytes;
        let internal_bytes_cap = self.internals.capacity() * internal_struct_bytes;
        let arena_used_bytes = self.arena.len();
        let arena_cap_bytes = self.arena.capacity();
        let arena_dead_bytes = self.arena.dead_bytes();
        HotIndexMemoryStats {
            live_entries: self.count,
            leaf_count: self.leaves.len(),
            empty_leaves,
            leaf_fill_pct,
            internal_count: self.internals.len(),
            leaf_bytes_used,
            leaf_bytes_cap,
            internal_bytes_used,
            internal_bytes_cap,
            arena_used_bytes,
            arena_cap_bytes,
            arena_dead_bytes,
            total_allocated_bytes: leaf_bytes_cap + internal_bytes_cap + arena_cap_bytes,
            leaf_struct_bytes,
            internal_struct_bytes,
        }
    }

    fn with_capacity_hint(entries: usize, approx_bytes: usize) -> Self {
        let leaf_est = entries.div_ceil(NODE_CAP).max(1);
        let internal_est = if leaf_est > 1 {
            leaf_est.div_ceil(NODE_CAP) + 1
        } else {
            0
        };
        Self {
            leaves: Vec::with_capacity(leaf_est),
            internals: Vec::with_capacity(internal_est),
            arena: ByteArena::with_capacity(approx_bytes),
            root: NODE_NONE,
            head_leaf: NODE_NONE,
            tail_leaf: NODE_NONE,
            height: 0,
            count: 0,
            approx_bytes: 0,
        }
    }

    #[inline(always)]
    fn alloc_leaf(&mut self, leaf: LeafNode) -> Result<NodeIdx> {
        let idx = u32::try_from(self.leaves.len())
            .map_err(|_| ZenonError::Full("hot index leaf arena overflow".into()))?;
        if idx == NODE_NONE {
            return Err(ZenonError::Full("hot index leaf arena exhausted".into()));
        }
        if self.leaves.len() == self.leaves.capacity() && self.leaves.len() >= LEAF_GROW_THRESHOLD {
            let grow = (self.leaves.len() / 4).max(64);
            self.leaves.reserve_exact(grow);
        }
        self.leaves.push(leaf);
        Ok(idx)
    }

    #[inline(always)]
    fn alloc_internal(&mut self, internal: InternalNode) -> Result<NodeIdx> {
        let idx = u32::try_from(self.internals.len())
            .map_err(|_| ZenonError::Full("hot index internal arena overflow".into()))?;
        if idx == NODE_NONE {
            return Err(ZenonError::Full(
                "hot index internal arena exhausted".into(),
            ));
        }
        self.internals.push(internal);
        Ok(idx)
    }

    #[inline(always)]
    fn is_strictly_after_tail(&self, key: &[u8]) -> bool {
        if self.tail_leaf == NODE_NONE {
            return false;
        }
        let tail = &self.leaves[self.tail_leaf as usize];
        let len = tail.len_usize();
        len > 0 && key > self.arena.get(tail.keys[len - 1])
    }

    #[inline(always)]
    fn descend_to_leaf(&self, key: &[u8]) -> NodeIdx {
        let mut cur = self.root;
        let height = self.height as usize;
        for depth in 0..height {
            let internal = &self.internals[cur as usize];
            let child_pos = internal.route_child(&self.arena, key);
            cur = internal.children[child_pos];
            if depth + 1 < height {
                zenon_core::prefetch_read_l1(self.internals.as_ptr().wrapping_add(cur as usize));
            } else {
                zenon_core::prefetch_read_l1(self.leaves.as_ptr().wrapping_add(cur as usize));
            }
        }
        cur
    }

    #[inline]
    fn find_slot(&self, key: &[u8]) -> Option<(NodeIdx, usize)> {
        if self.root == NODE_NONE {
            return None;
        }
        let leaf_idx = self.descend_to_leaf(key);
        let leaf = &self.leaves[leaf_idx as usize];
        leaf.search(&self.arena, key)
            .ok()
            .map(|slot| (leaf_idx, slot))
    }

    #[inline]
    fn insert_root_entry(
        &mut self,
        key: &[u8],
        meta: RowVersionMeta,
        payload: &[u8],
    ) -> Result<()> {
        let key_span = self.arena.alloc(key)?;
        let val_span = self.arena.alloc(payload)?;
        let mut leaf = LeafNode::new();
        leaf.insert_at(0, key_span, val_span, meta, &self.arena);
        let idx = self.alloc_leaf(leaf)?;
        self.root = idx;
        self.head_leaf = idx;
        self.tail_leaf = idx;
        self.height = 0;
        self.count = 1;
        Ok(())
    }

    #[inline]
    fn descend_with_path(
        &self,
        key: &[u8],
        path: &mut [(NodeIdx, usize); MAX_TREE_HEIGHT],
    ) -> Result<(NodeIdx, usize)> {
        let depth = self.height as usize;
        if depth >= MAX_TREE_HEIGHT {
            return Err(ZenonError::Full("hot index height limit".into()));
        }
        let mut cur = self.root;
        for slot in path.iter_mut().take(depth) {
            let internal = &self.internals[cur as usize];
            let child_pos = internal.route_child(&self.arena, key);
            *slot = (cur, child_pos);
            cur = internal.children[child_pos];
        }
        Ok((cur, depth))
    }

    #[inline]
    fn insert_at_leaf(
        &mut self,
        leaf_idx: NodeIdx,
        pos: usize,
        key: &[u8],
        meta: RowVersionMeta,
        payload: &[u8],
        path: &[(NodeIdx, usize)],
    ) -> Result<()> {
        let key_span = self.arena.alloc(key)?;
        let val_span = self.arena.alloc(payload)?;
        if self.leaves[leaf_idx as usize].len_usize() < NODE_CAP {
            self.leaves[leaf_idx as usize].insert_at(pos, key_span, val_span, meta, &self.arena);
            self.count += 1;
            return Ok(());
        }
        self.split_leaf_and_insert(leaf_idx, pos, key_span, val_span, meta, path)
    }

    fn insert_new_entry(&mut self, key: &[u8], meta: RowVersionMeta, payload: &[u8]) -> Result<()> {
        if self.root == NODE_NONE {
            return self.insert_root_entry(key, meta, payload);
        }
        if self.is_strictly_after_tail(key) {
            return self.append_right_edge(key, meta, payload);
        }
        let mut path = [(NODE_NONE, 0usize); MAX_TREE_HEIGHT];
        let (leaf_idx, depth) = self.descend_with_path(key, &mut path)?;
        let Err(pos) = self.leaves[leaf_idx as usize].search(&self.arena, key) else {
            unreachable!("insert_new_entry called with existing key");
        };
        self.insert_at_leaf(leaf_idx, pos, key, meta, payload, &path[..depth])
    }

    fn append_right_edge(
        &mut self,
        key: &[u8],
        meta: RowVersionMeta,
        payload: &[u8],
    ) -> Result<()> {
        let tail_idx = self.tail_leaf;
        let tail_len = self.leaves[tail_idx as usize].len_usize();
        let key_span = self.arena.alloc(key)?;
        let val_span = self.arena.alloc(payload)?;

        if tail_len < NODE_CAP {
            self.leaves[tail_idx as usize].insert_at(
                tail_len,
                key_span,
                val_span,
                meta,
                &self.arena,
            );
            self.count += 1;
            return Ok(());
        }

        let depth = self.height as usize;
        if depth >= MAX_TREE_HEIGHT {
            return Err(ZenonError::Full("hot index height limit".into()));
        }
        let mut path = [(NODE_NONE, 0usize); MAX_TREE_HEIGHT];
        let mut cur = self.root;
        for slot in path.iter_mut().take(depth) {
            let internal = &self.internals[cur as usize];
            let child_pos = internal.len as usize;
            *slot = (cur, child_pos);
            cur = internal.children[child_pos];
        }
        debug_assert_eq!(cur, tail_idx);

        let sep_span = self.arena.alloc(key)?;
        let mut right = LeafNode::new();
        right.insert_at(0, key_span, val_span, meta, &self.arena);
        right.prev = tail_idx;
        let right_idx = self.alloc_leaf(right)?;
        self.leaves[tail_idx as usize].next = right_idx;
        self.tail_leaf = right_idx;
        self.count += 1;

        self.promote_split(&path[..depth], sep_span, right_idx)
    }

    fn split_leaf_and_insert(
        &mut self,
        leaf_idx: NodeIdx,
        pos: usize,
        key_span: ByteSpan,
        val_span: ByteSpan,
        meta: RowVersionMeta,
        path: &[(NodeIdx, usize)],
    ) -> Result<()> {
        let mut tmp_keys = [ByteSpan::EMPTY; NODE_CAP + 1];
        let mut tmp_vals = [ByteSpan::EMPTY; NODE_CAP + 1];
        let mut tmp_tx_ids = [0u64; NODE_CAP + 1];
        let mut tmp_undo_ptrs = [0u64; NODE_CAP + 1];
        let mut tmp_intent_txs = [TX_ID_NONE; NODE_CAP + 1];
        let (old_next, tmp_live, tmp_lock_ex, tmp_lock_sh, tmp_waiter, tmp_intent) = {
            let leaf = &self.leaves[leaf_idx as usize];
            tmp_keys[..pos].copy_from_slice(&leaf.keys[..pos]);
            tmp_vals[..pos].copy_from_slice(&leaf.vals[..pos]);
            tmp_tx_ids[..pos].copy_from_slice(&leaf.tx_ids[..pos]);
            tmp_undo_ptrs[..pos].copy_from_slice(&leaf.undo_ptrs[..pos]);
            tmp_intent_txs[..pos].copy_from_slice(&leaf.intent_txs[..pos]);
            tmp_keys[pos] = key_span;
            tmp_vals[pos] = val_span;
            tmp_tx_ids[pos] = meta.tx_id.0;
            tmp_undo_ptrs[pos] = meta.undo_ptr;
            tmp_intent_txs[pos] = meta.intent_tx.0;
            tmp_keys[pos + 1..NODE_CAP + 1].copy_from_slice(&leaf.keys[pos..NODE_CAP]);
            tmp_vals[pos + 1..NODE_CAP + 1].copy_from_slice(&leaf.vals[pos..NODE_CAP]);
            tmp_tx_ids[pos + 1..NODE_CAP + 1].copy_from_slice(&leaf.tx_ids[pos..NODE_CAP]);
            tmp_undo_ptrs[pos + 1..NODE_CAP + 1].copy_from_slice(&leaf.undo_ptrs[pos..NODE_CAP]);
            tmp_intent_txs[pos + 1..NODE_CAP + 1].copy_from_slice(&leaf.intent_txs[pos..NODE_CAP]);

            let low_mask = (1u32 << pos) - 1;
            let insert_bit = |mask: u16, val: bool| -> u32 {
                ((mask as u32) & low_mask)
                    | ((val as u32) << pos)
                    | (((mask as u32) & !low_mask) << 1)
            };
            (
                leaf.next,
                insert_bit(leaf.live_mask, meta.flags.is_live()),
                insert_bit(leaf.lock_ex_mask, meta.flags.is_locked_ex()),
                insert_bit(leaf.lock_sh_mask, meta.flags.is_locked_sh()),
                insert_bit(leaf.waiter_mask, meta.flags.has_waiters()),
                insert_bit(leaf.intent_mask, meta.has_intent()),
            )
        };

        let mid = if old_next == NODE_NONE && pos == NODE_CAP {
            NODE_CAP
        } else {
            NODE_CAP / 2
        };

        let sep_span = self.arena.alloc_from_span(tmp_keys[mid])?;

        let mut right = LeafNode::new();
        let right_len = (NODE_CAP + 1) - mid;
        right.keys[..right_len].copy_from_slice(&tmp_keys[mid..NODE_CAP + 1]);
        right.vals[..right_len].copy_from_slice(&tmp_vals[mid..NODE_CAP + 1]);
        right.tx_ids[..right_len].copy_from_slice(&tmp_tx_ids[mid..NODE_CAP + 1]);
        right.undo_ptrs[..right_len].copy_from_slice(&tmp_undo_ptrs[mid..NODE_CAP + 1]);
        right.intent_txs[..right_len].copy_from_slice(&tmp_intent_txs[mid..NODE_CAP + 1]);
        right.live_mask = (tmp_live >> mid) as u16;
        right.lock_ex_mask = (tmp_lock_ex >> mid) as u16;
        right.lock_sh_mask = (tmp_lock_sh >> mid) as u16;
        right.waiter_mask = (tmp_waiter >> mid) as u16;
        right.intent_mask = (tmp_intent >> mid) as u16;
        right.len = right_len as u16;
        right.prev = leaf_idx;
        right.next = old_next;
        right.rebuild_prefix_and_heads(&self.arena);
        let right_idx = self.alloc_leaf(right)?;

        {
            let left = &mut self.leaves[leaf_idx as usize];
            left.keys[..mid].copy_from_slice(&tmp_keys[..mid]);
            left.vals[..mid].copy_from_slice(&tmp_vals[..mid]);
            left.tx_ids[..mid].copy_from_slice(&tmp_tx_ids[..mid]);
            left.undo_ptrs[..mid].copy_from_slice(&tmp_undo_ptrs[..mid]);
            left.intent_txs[..mid].copy_from_slice(&tmp_intent_txs[..mid]);
            left.keys[mid..NODE_CAP].fill(ByteSpan::EMPTY);
            left.vals[mid..NODE_CAP].fill(ByteSpan::EMPTY);
            left.tx_ids[mid..NODE_CAP].fill(0);
            left.undo_ptrs[mid..NODE_CAP].fill(0);
            left.intent_txs[mid..NODE_CAP].fill(TX_ID_NONE);
            let left_mask = (1u32 << mid) - 1;
            left.live_mask = (tmp_live & left_mask) as u16;
            left.lock_ex_mask = (tmp_lock_ex & left_mask) as u16;
            left.lock_sh_mask = (tmp_lock_sh & left_mask) as u16;
            left.waiter_mask = (tmp_waiter & left_mask) as u16;
            left.intent_mask = (tmp_intent & left_mask) as u16;
            left.len = mid as u16;
            left.next = right_idx;
            left.rebuild_prefix_and_heads(&self.arena);
        }
        if old_next != NODE_NONE {
            self.leaves[old_next as usize].prev = right_idx;
        } else {
            self.tail_leaf = right_idx;
        }

        self.count += 1;
        self.promote_split(path, sep_span, right_idx)
    }

    fn promote_split(
        &mut self,
        path: &[(NodeIdx, usize)],
        mut sep_span: ByteSpan,
        mut right_idx: NodeIdx,
    ) -> Result<()> {
        for &(parent_idx, child_pos) in path.iter().rev() {
            let parent_len = self.internals[parent_idx as usize].len as usize;
            if parent_len < NODE_CAP {
                self.internals[parent_idx as usize].insert_sep(
                    child_pos,
                    sep_span,
                    right_idx,
                    &self.arena,
                );
                return Ok(());
            }

            let mut tmp_keys = [ByteSpan::EMPTY; NODE_CAP + 1];
            let mut tmp_children = [NODE_NONE; NODE_CAP + 2];
            {
                let parent = &self.internals[parent_idx as usize];
                tmp_keys[..child_pos].copy_from_slice(&parent.keys[..child_pos]);
                tmp_keys[child_pos] = sep_span;
                tmp_keys[child_pos + 1..NODE_CAP + 1]
                    .copy_from_slice(&parent.keys[child_pos..NODE_CAP]);
                tmp_children[..=child_pos].copy_from_slice(&parent.children[..=child_pos]);
                tmp_children[child_pos + 1] = right_idx;
                tmp_children[child_pos + 2..NODE_CAP + 2]
                    .copy_from_slice(&parent.children[child_pos + 1..NODE_CAP + 1]);
            }

            let mid = if child_pos == NODE_CAP {
                NODE_CAP - 1
            } else {
                NODE_CAP / 2
            };
            let promoted_sep = tmp_keys[mid];
            let right_key_len = NODE_CAP - mid;

            let mut right_node = InternalNode {
                heads: [i32::MAX; NODE_CAP],
                keys: [ByteSpan::EMPTY; NODE_CAP],
                children: [NODE_NONE; NODE_CAP + 1],
                prefix_inline: 0,
                prefix_len: 0,
                len: right_key_len as u16,
            };
            right_node.keys[..right_key_len].copy_from_slice(&tmp_keys[mid + 1..NODE_CAP + 1]);
            right_node.children[..right_key_len + 1]
                .copy_from_slice(&tmp_children[mid + 1..NODE_CAP + 2]);
            right_node.rebuild_prefix_and_heads(&self.arena);
            let new_right_idx = self.alloc_internal(right_node)?;

            let left_node = &mut self.internals[parent_idx as usize];
            left_node.keys[..mid].copy_from_slice(&tmp_keys[..mid]);
            left_node.keys[mid..NODE_CAP].fill(ByteSpan::EMPTY);
            left_node.children[..mid + 1].copy_from_slice(&tmp_children[..mid + 1]);
            left_node.children[mid + 1..=NODE_CAP].fill(NODE_NONE);
            left_node.len = mid as u16;
            left_node.rebuild_prefix_and_heads(&self.arena);

            sep_span = promoted_sep;
            right_idx = new_right_idx;
        }

        let new_root = InternalNode::new(self.root, sep_span, right_idx, &self.arena);
        self.root = self.alloc_internal(new_root)?;
        self.height = self.height.saturating_add(1);
        Ok(())
    }

    fn compact_tree(&mut self) {
        if self.count == 0 {
            self.clear();
            return;
        }
        let mut rebuilt =
            HotBTree::with_capacity_hint(self.count, self.arena.live_bytes_estimate());
        let mut cur = self.head_leaf;
        while cur != NODE_NONE {
            let leaf = &self.leaves[cur as usize];
            for slot in 0..leaf.len_usize() {
                let k = self.arena.get(leaf.keys[slot]);
                let v = self.arena.get(leaf.vals[slot]);
                let m = leaf.meta_at(slot);
                let added = k.len() + v.len() + ENTRY_OVERHEAD_BYTES;
                if rebuilt.insert_new_entry(k, m, v).is_ok() {
                    rebuilt.approx_bytes += added;
                }
            }
            cur = leaf.next;
        }
        *self = rebuilt;
    }

    fn maybe_compact_arena(&mut self) {
        if !self.arena.needs_compact() {
            return;
        }
        let mut new_arena = ByteArena::with_capacity(self.arena.live_bytes_estimate());
        for leaf in &mut self.leaves {
            let len = leaf.len_usize();
            for i in 0..len {
                let k = self.arena.get(leaf.keys[i]);
                let v = self.arena.get(leaf.vals[i]);
                if let Ok(nk) = new_arena.alloc(k) {
                    leaf.keys[i] = nk;
                }
                if let Ok(nv) = new_arena.alloc(v) {
                    leaf.vals[i] = nv;
                }
            }
        }
        for internal in &mut self.internals {
            let len = internal.len as usize;
            for i in 0..len {
                let k = self.arena.get(internal.keys[i]);
                if let Ok(nk) = new_arena.alloc(k) {
                    internal.keys[i] = nk;
                }
            }
        }
        self.arena = new_arena;
    }
}

pub struct HotBTreeScanIter<'a, 'b> {
    tree: &'a HotBTree,
    leaf_idx: NodeIdx,
    slot: usize,
    end_key: Option<&'b [u8]>,
}

impl<'a> Iterator for HotBTreeScanIter<'a, '_> {
    type Item = (&'a [u8], RowVersionMeta, &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        while self.leaf_idx != NODE_NONE {
            let leaf = &self.tree.leaves[self.leaf_idx as usize];
            let len = leaf.len_usize();
            if self.slot < len {
                let s = self.slot;
                if s == 0 && leaf.next != NODE_NONE {
                    zenon_core::prefetch_read_l1(
                        self.tree.leaves.as_ptr().wrapping_add(leaf.next as usize),
                    );
                }
                let key = self.tree.arena.get(leaf.keys[s]);
                if let Some(end) = self.end_key
                    && key >= end
                {
                    self.leaf_idx = NODE_NONE;
                    return None;
                }
                self.slot += 1;
                if self.slot >= len {
                    self.leaf_idx = leaf.next;
                    self.slot = 0;
                }
                return Some((key, leaf.meta_at(s), self.tree.arena.get(leaf.vals[s])));
            }
            self.leaf_idx = leaf.next;
            self.slot = 0;
        }
        None
    }
}

pub(crate) enum VisibleLookup<'a> {
    Value(&'a [u8]),
    Deleted,
    NotVisible,
}

#[cold]
#[inline(never)]
fn resolve_undo_visible<'a, F>(
    mut ptr: u64,
    snap: &Snapshot,
    undo: &'a UndoLog,
    committed_check: &F,
) -> VisibleLookup<'a>
where
    F: Fn(TxId) -> bool,
{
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

#[inline]
fn resolve_slot_visible<'a, F>(
    meta: RowVersionMeta,
    payload: &'a [u8],
    snap: &Snapshot,
    undo: &'a UndoLog,
    committed_check: &F,
) -> VisibleLookup<'a>
where
    F: Fn(TxId) -> bool,
{
    if !meta.has_intent() && snap.is_visible(meta.tx_id, committed_check) {
        if meta.is_deleted() {
            return VisibleLookup::Deleted;
        }
        return VisibleLookup::Value(payload);
    }
    resolve_undo_visible(meta.undo_ptr, snap, undo, committed_check)
}

#[cfg(test)]
mod unit_tests {
    use super::simd::{
        compare_prefix, extract_head_i32, lcp_len, pack_prefix_u64, scalar_lower_bound_16,
        simd_lower_bound_16,
    };
    use super::*;
    use std::cmp::Ordering;

    #[test]
    fn simd_head_bounds() {
        let mut heads = [i32::MAX; 16];
        for (i, slot) in heads.iter_mut().enumerate() {
            *slot = ((i as u32 * 100) ^ 0x8000_0000) as i32;
        }
        for len in 0..=16 {
            for probe in [0u32, 1, 100, 150, 700, 1500, 1600, u32::MAX] {
                let needle = (probe ^ 0x8000_0000) as i32;
                assert_eq!(
                    simd_lower_bound_16(&heads, len, needle),
                    scalar_lower_bound_16(&heads, len, needle)
                );
            }
        }
        let dup = [
            0,
            0,
            5,
            5,
            5,
            9,
            i32::MAX,
            i32::MAX,
            i32::MAX,
            i32::MAX,
            i32::MAX,
            i32::MAX,
            i32::MAX,
            i32::MAX,
            i32::MAX,
            i32::MAX,
        ];
        assert_eq!(simd_lower_bound_16(&dup, 6, 5), 2);
        assert_eq!(simd_lower_bound_16(&dup, 6, 6), 5);
        assert_eq!(simd_lower_bound_16(&dup, 6, 0), 0);
        assert_eq!(simd_lower_bound_16(&dup, 6, -1), 0);
        assert_eq!(simd_lower_bound_16(&dup, 6, 10), 6);
    }

    #[test]
    fn prefix_helpers() {
        assert_eq!(
            lcp_len(b"https://api.velda.dev/a", b"https://api.velda.dev/b"),
            22
        );
        assert_eq!(lcp_len(b"abc", b"abd"), 2);
        assert_eq!(lcp_len(b"abc", b"abc\0"), 3);
        let p_short = b"abc";
        assert_eq!(
            compare_prefix(b"ab", pack_prefix_u64(p_short), 3, p_short),
            Ordering::Less
        );
        assert_eq!(
            compare_prefix(b"abc", pack_prefix_u64(p_short), 3, p_short),
            Ordering::Equal
        );
        assert_eq!(
            compare_prefix(b"abcd", pack_prefix_u64(p_short), 3, p_short),
            Ordering::Equal
        );
        assert_eq!(
            compare_prefix(b"abd", pack_prefix_u64(p_short), 3, p_short),
            Ordering::Greater
        );
        assert!(extract_head_i32(b"abcd", 0) < extract_head_i32(b"abce", 0));
    }

    #[test]
    fn flat_index_order_split_merge() {
        let mut tree = HotBTree::new();
        let mut undo = UndoLog::new();
        let snap = Snapshot {
            read_ts: TxId(10_000),
            active_txs: vec![],
        };

        for i in 0u64..1200 {
            let k = format!("https://api.velda.dev/v1/users/u_{i:06}").into_bytes();
            let v = format!("row_{i}").into_bytes();
            tree.put_version(&k, &v, TxId(i + 1), &mut undo).unwrap();
        }
        for i in (0u64..600).rev() {
            let k = format!("https://api.velda.dev/v1/admins/a_{i:06}").into_bytes();
            let v = format!("adm_{i}").into_bytes();
            tree.put_version(&k, &v, TxId(2000 + i), &mut undo).unwrap();
        }
        assert_eq!(tree.len(), 1800);

        let mut prev_k: Option<Vec<u8>> = None;
        let mut seen = 0usize;
        for (k, _, _) in tree.scan_raw() {
            if let Some(pk) = prev_k.as_deref() {
                assert!(pk < k);
            }
            prev_k = Some(k.to_vec());
            seen += 1;
        }
        assert_eq!(seen, 1800);

        let range = tree.scan_visible(
            Some(b"https://api.velda.dev/v1/users/u_000100"),
            Some(b"https://api.velda.dev/v1/users/u_000110"),
            &snap,
            &undo,
        );
        assert_eq!(range.len(), 10);
        assert_eq!(range[0].1, b"row_100");
        assert_eq!(range[9].1, b"row_109");

        let (split_key, right) = tree.split_at_mid().unwrap();
        assert_eq!(tree.len() + right.len(), 1800);
        assert!(tree.scan_raw().all(|(k, _, _)| k < split_key.as_slice()));
        assert!(right.scan_raw().all(|(k, _, _)| k >= split_key.as_slice()));

        tree.merge_from(right);
        assert_eq!(tree.len(), 1800);
        assert_eq!(
            tree.get_visible(b"https://api.velda.dev/v1/users/u_001199", &snap, &undo),
            Some(b"row_1199".as_slice())
        );
    }

    #[test]
    fn memory_reclaim_abort_and_clear() {
        let mut tree = HotBTree::new();
        let mut undo = UndoLog::new();
        for i in 0u64..1000 {
            tree.write_intent(&i.to_be_bytes(), Some(&[0xAB; 48]), TxId(i + 1), &mut undo)
                .unwrap();
        }
        for i in 1u64..1000 {
            tree.resolve_intent_abort(&i.to_be_bytes(), TxId(i + 1), &undo)
                .unwrap();
        }
        let st = tree.memory_stats();
        assert_eq!(st.live_entries, 1);
        assert_eq!(st.empty_leaves, 0);
        assert_eq!(st.leaf_count, 1);
        assert_eq!(st.leaf_struct_bytes, 768);
        assert!(st.total_allocated_bytes < 4096);

        tree.clear();
        assert_eq!(tree.memory_stats().total_allocated_bytes, 0);
    }
}
