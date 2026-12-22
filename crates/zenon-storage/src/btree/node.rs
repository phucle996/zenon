use std::cmp::Ordering;

use zenon_core::{TX_ID_NONE, TxId};

use crate::undo::RowVersionMeta;

use super::arena::{ByteArena, ByteSpan};
use super::simd::{
    compare_prefix, extract_head_i32, lcp_len, pack_prefix_u64, simd_lower_bound_16,
};

pub(crate) const NODE_CAP: usize = 16;
pub(crate) const NODE_NONE: u32 = u32::MAX;
pub(crate) type NodeIdx = u32;

#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub(crate) struct LeafNode {
    pub(crate) heads: [i32; NODE_CAP],
    pub(crate) prefix_inline: u64,
    pub(crate) prefix_span: ByteSpan,
    pub(crate) prefix_len: u16,
    pub(crate) len: u16,
    pub(crate) deleted_mask: u16,
    pub(crate) intent_mask: u16,
    pub(crate) prev: NodeIdx,
    pub(crate) next: NodeIdx,
    pub(crate) keys: [ByteSpan; NODE_CAP],
    pub(crate) vals: [ByteSpan; NODE_CAP],
    pub(crate) tx_ids: [u64; NODE_CAP],
    pub(crate) undo_ptrs: [u64; NODE_CAP],
    pub(crate) intent_txs: [u64; NODE_CAP],
}

impl LeafNode {
    pub(crate) fn new() -> Self {
        Self {
            heads: [i32::MAX; NODE_CAP],
            prefix_inline: 0,
            prefix_span: ByteSpan::EMPTY,
            prefix_len: 0,
            len: 0,
            deleted_mask: 0,
            intent_mask: 0,
            prev: NODE_NONE,
            next: NODE_NONE,
            keys: [ByteSpan::EMPTY; NODE_CAP],
            vals: [ByteSpan::EMPTY; NODE_CAP],
            tx_ids: [0; NODE_CAP],
            undo_ptrs: [0; NODE_CAP],
            intent_txs: [TX_ID_NONE; NODE_CAP],
        }
    }

    #[inline(always)]
    pub(crate) fn len_usize(&self) -> usize {
        self.len as usize
    }

    #[inline(always)]
    pub(crate) fn meta_at(&self, slot: usize) -> RowVersionMeta {
        let bit = 1u16 << slot;
        RowVersionMeta {
            tx_id: TxId(self.tx_ids[slot]),
            undo_ptr: self.undo_ptrs[slot],
            deleted: (self.deleted_mask & bit) != 0,
            intent_tx: TxId(self.intent_txs[slot]),
        }
    }

    #[inline(always)]
    pub(crate) fn set_meta(&mut self, slot: usize, meta: RowVersionMeta) {
        let bit = 1u16 << slot;
        self.tx_ids[slot] = meta.tx_id.0;
        self.undo_ptrs[slot] = meta.undo_ptr;
        self.intent_txs[slot] = meta.intent_tx.0;
        if meta.deleted {
            self.deleted_mask |= bit;
        } else {
            self.deleted_mask &= !bit;
        }
        if meta.has_intent() {
            self.intent_mask |= bit;
        } else {
            self.intent_mask &= !bit;
        }
    }

    #[inline(always)]
    pub(crate) fn clear_intent(&mut self, slot: usize) {
        self.intent_txs[slot] = TX_ID_NONE;
        self.intent_mask &= !(1u16 << slot);
    }

    #[inline]
    pub(crate) fn rebuild_prefix_and_heads(&mut self, arena: &ByteArena) {
        let len = self.len as usize;
        if len == 0 {
            self.prefix_inline = 0;
            self.prefix_span = ByteSpan::EMPTY;
            self.prefix_len = 0;
            self.heads = [i32::MAX; NODE_CAP];
            return;
        }
        let first = arena.get(self.keys[0]);
        let last = arena.get(self.keys[len - 1]);
        let p = lcp_len(first, last).min(u16::MAX as usize);
        self.prefix_len = p as u16;
        self.prefix_span = ByteSpan {
            off: self.keys[0].off,
            len: p as u32,
        };
        self.prefix_inline = pack_prefix_u64(&first[..p]);
        for i in 0..len {
            self.heads[i] = extract_head_i32(arena.get(self.keys[i]), p);
        }
        for i in len..NODE_CAP {
            self.heads[i] = i32::MAX;
        }
    }

    #[inline]
    pub(crate) fn search(
        &self,
        arena: &ByteArena,
        needle: &[u8],
    ) -> std::result::Result<usize, usize> {
        let len = self.len as usize;
        if len == 0 {
            return Err(0);
        }
        let p = self.prefix_len as usize;
        if p > 0 {
            let prefix_full = if p > 8 {
                arena.get(self.prefix_span)
            } else {
                &[]
            };
            match compare_prefix(needle, self.prefix_inline, p, prefix_full) {
                Ordering::Less => return Err(0),
                Ordering::Greater => return Err(len),
                Ordering::Equal => {}
            }
        }

        let needle_head = extract_head_i32(needle, p);
        let mut idx = simd_lower_bound_16(&self.heads, len, needle_head);
        let fast_exact_len = p + 4;
        while idx < len && self.heads[idx] == needle_head {
            let k_span = self.keys[idx];
            if needle.len() == fast_exact_len && k_span.len_usize() == fast_exact_len {
                return Ok(idx);
            }
            let cand = arena.get(k_span);
            let cmp = if needle.len() >= fast_exact_len && cand.len() >= fast_exact_len {
                needle[fast_exact_len..].cmp(&cand[fast_exact_len..])
            } else {
                needle[p..].cmp(&cand[p..])
            };
            match cmp {
                Ordering::Equal => return Ok(idx),
                Ordering::Less => return Err(idx),
                Ordering::Greater => idx += 1,
            }
        }
        Err(idx)
    }

    pub(crate) fn insert_at(
        &mut self,
        pos: usize,
        key_span: ByteSpan,
        val_span: ByteSpan,
        meta: RowVersionMeta,
        arena: &ByteArena,
    ) {
        let len = self.len as usize;
        debug_assert!(len < NODE_CAP && pos <= len);
        let new_key = arena.get(key_span);
        let old_p = self.prefix_len as usize;

        for i in (pos..len).rev() {
            self.heads[i + 1] = self.heads[i];
            self.keys[i + 1] = self.keys[i];
            self.vals[i + 1] = self.vals[i];
            self.tx_ids[i + 1] = self.tx_ids[i];
            self.undo_ptrs[i + 1] = self.undo_ptrs[i];
            self.intent_txs[i + 1] = self.intent_txs[i];
        }
        self.deleted_mask = insert_bit_u16(self.deleted_mask, pos, meta.deleted);
        self.intent_mask = insert_bit_u16(self.intent_mask, pos, meta.has_intent());
        self.keys[pos] = key_span;
        self.vals[pos] = val_span;
        self.tx_ids[pos] = meta.tx_id.0;
        self.undo_ptrs[pos] = meta.undo_ptr;
        self.intent_txs[pos] = meta.intent_tx.0;
        self.len = (len + 1) as u16;

        if len == 0 {
            self.rebuild_prefix_and_heads(arena);
            return;
        }
        if pos == 0 || pos == len {
            let prefix_ok = old_p == 0
                || (new_key.len() >= old_p && &new_key[..old_p] == arena.get(self.prefix_span));
            if !prefix_ok {
                self.rebuild_prefix_and_heads(arena);
                return;
            }
            if pos == 0 {
                self.prefix_span = ByteSpan {
                    off: key_span.off,
                    len: old_p as u32,
                };
            }
        }
        self.heads[pos] = extract_head_i32(new_key, old_p);
    }

    pub(crate) fn remove_at(&mut self, pos: usize, arena: &ByteArena) -> (ByteSpan, ByteSpan) {
        let len = self.len as usize;
        debug_assert!(pos < len);
        let old_k = self.keys[pos];
        let old_v = self.vals[pos];
        for i in pos..len - 1 {
            self.heads[i] = self.heads[i + 1];
            self.keys[i] = self.keys[i + 1];
            self.vals[i] = self.vals[i + 1];
            self.tx_ids[i] = self.tx_ids[i + 1];
            self.undo_ptrs[i] = self.undo_ptrs[i + 1];
            self.intent_txs[i] = self.intent_txs[i + 1];
        }
        self.deleted_mask = remove_bit_u16(self.deleted_mask, pos);
        self.intent_mask = remove_bit_u16(self.intent_mask, pos);
        self.len = (len - 1) as u16;
        self.heads[len - 1] = i32::MAX;
        self.keys[len - 1] = ByteSpan::EMPTY;
        self.vals[len - 1] = ByteSpan::EMPTY;
        self.tx_ids[len - 1] = 0;
        self.undo_ptrs[len - 1] = 0;
        self.intent_txs[len - 1] = TX_ID_NONE;
        if self.len == 0 || pos == 0 || pos == len - 1 {
            self.rebuild_prefix_and_heads(arena);
        }
        (old_k, old_v)
    }
}

#[inline(always)]
fn insert_bit_u16(mask: u16, pos: usize, bit_val: bool) -> u16 {
    let low_mask = (1u32 << pos) - 1;
    let low = (mask as u32) & low_mask;
    let high = ((mask as u32) & !low_mask) << 1;
    let inserted = (bit_val as u32) << pos;
    (low | high | inserted) as u16
}

#[inline(always)]
fn remove_bit_u16(mask: u16, pos: usize) -> u16 {
    let low_mask = (1u32 << pos) - 1;
    let low = (mask as u32) & low_mask;
    let high = ((mask as u32) >> 1) & !low_mask;
    (low | high) as u16
}

#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub(crate) struct InternalNode {
    pub(crate) heads: [i32; NODE_CAP],
    pub(crate) prefix_inline: u64,
    pub(crate) prefix_span: ByteSpan,
    pub(crate) prefix_len: u16,
    pub(crate) len: u16,
    pub(crate) children: [NodeIdx; NODE_CAP + 1],
    pub(crate) keys: [ByteSpan; NODE_CAP],
}

impl InternalNode {
    pub(crate) fn new(
        left_child: NodeIdx,
        sep_key: ByteSpan,
        right_child: NodeIdx,
        arena: &ByteArena,
    ) -> Self {
        let mut node = Self {
            heads: [i32::MAX; NODE_CAP],
            keys: [ByteSpan::EMPTY; NODE_CAP],
            children: [NODE_NONE; NODE_CAP + 1],
            prefix_inline: 0,
            prefix_span: ByteSpan::EMPTY,
            prefix_len: 0,
            len: 1,
        };
        node.keys[0] = sep_key;
        node.children[0] = left_child;
        node.children[1] = right_child;
        node.rebuild_prefix_and_heads(arena);
        node
    }

    pub(crate) fn rebuild_prefix_and_heads(&mut self, arena: &ByteArena) {
        let len = self.len as usize;
        if len == 0 {
            self.prefix_inline = 0;
            self.prefix_span = ByteSpan::EMPTY;
            self.prefix_len = 0;
            self.heads = [i32::MAX; NODE_CAP];
            return;
        }
        let first = arena.get(self.keys[0]);
        let last = arena.get(self.keys[len - 1]);
        let p = lcp_len(first, last).min(u16::MAX as usize);
        self.prefix_len = p as u16;
        self.prefix_span = ByteSpan {
            off: self.keys[0].off,
            len: p as u32,
        };
        self.prefix_inline = pack_prefix_u64(&first[..p]);
        for i in 0..len {
            self.heads[i] = extract_head_i32(arena.get(self.keys[i]), p);
        }
        for i in len..NODE_CAP {
            self.heads[i] = i32::MAX;
        }
    }

    #[inline]
    pub(crate) fn route_child(&self, arena: &ByteArena, needle: &[u8]) -> usize {
        let len = self.len as usize;
        if len == 0 {
            return 0;
        }
        let p = self.prefix_len as usize;
        if p > 0 {
            let prefix_full = if p > 8 {
                arena.get(self.prefix_span)
            } else {
                &[]
            };
            match compare_prefix(needle, self.prefix_inline, p, prefix_full) {
                Ordering::Less => return 0,
                Ordering::Greater => return len,
                Ordering::Equal => {}
            }
        }

        let needle_head = extract_head_i32(needle, p);
        let mut idx = simd_lower_bound_16(&self.heads, len, needle_head);
        let fast_exact_len = p + 4;
        while idx < len && self.heads[idx] == needle_head {
            let k_span = self.keys[idx];
            if needle.len() == fast_exact_len && k_span.len_usize() == fast_exact_len {
                return idx + 1;
            }
            let cand = arena.get(k_span);
            let cmp = if needle.len() >= fast_exact_len && cand.len() >= fast_exact_len {
                needle[fast_exact_len..].cmp(&cand[fast_exact_len..])
            } else {
                needle[p..].cmp(&cand[p..])
            };
            match cmp {
                Ordering::Less => return idx,
                Ordering::Equal => return idx + 1,
                Ordering::Greater => idx += 1,
            }
        }
        idx
    }

    pub(crate) fn insert_sep(
        &mut self,
        pos: usize,
        sep_key: ByteSpan,
        right_child: NodeIdx,
        arena: &ByteArena,
    ) {
        let len = self.len as usize;
        debug_assert!(len < NODE_CAP && pos <= len);
        for i in (pos..len).rev() {
            self.heads[i + 1] = self.heads[i];
            self.keys[i + 1] = self.keys[i];
            self.children[i + 2] = self.children[i + 1];
        }
        self.keys[pos] = sep_key;
        self.children[pos + 1] = right_child;
        self.len = (len + 1) as u16;
        let old_p = self.prefix_len as usize;
        let new_key = arena.get(sep_key);
        if pos == 0 || pos == len {
            let prefix_ok = old_p == 0
                || (new_key.len() >= old_p && &new_key[..old_p] == arena.get(self.prefix_span));
            if !prefix_ok {
                self.rebuild_prefix_and_heads(arena);
                return;
            }
            if pos == 0 {
                self.prefix_span = ByteSpan {
                    off: sep_key.off,
                    len: old_p as u32,
                };
            }
        }
        self.heads[pos] = extract_head_i32(new_key, old_p);
    }
}
