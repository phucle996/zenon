use std::cmp::Ordering;

use zenon_core::{RowMetaFlags, TX_ID_NONE, TxId};

use crate::undo::RowVersionMeta;

use super::arena::{ByteArena, ByteSpan};
use zenon_core::pack_be_u64_prefix;

use super::simd::{
    compare_prefix_long, compare_prefix_short, extract_head_i32, lcp_len, simd_lower_bound_16,
};

pub(crate) const NODE_CAP: usize = 16;
pub(crate) const NODE_NONE: u32 = u32::MAX;
pub(crate) type NodeIdx = u32;

#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub(crate) struct LeafNode {
    pub(crate) heads: [i32; NODE_CAP],
    pub(crate) prefix_inline: u64,
    pub(crate) prefix_len: u16,
    pub(crate) len: u16,
    pub(crate) live_mask: u16,
    pub(crate) lock_ex_mask: u16,
    pub(crate) lock_sh_mask: u16,
    pub(crate) waiter_mask: u16,
    pub(crate) intent_mask: u16,
    pub(crate) _pad: u16,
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
            prefix_len: 0,
            len: 0,
            live_mask: 0,
            lock_ex_mask: 0,
            lock_sh_mask: 0,
            waiter_mask: 0,
            intent_mask: 0,
            _pad: 0,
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
        let mut flags = RowMetaFlags::from_live((self.live_mask & bit) != 0);
        flags.set_lock_bits(
            (self.lock_ex_mask & bit) != 0,
            (self.lock_sh_mask & bit) != 0,
            (self.waiter_mask & bit) != 0,
        );
        RowVersionMeta {
            tx_id: TxId(self.tx_ids[slot]),
            undo_ptr: self.undo_ptrs[slot],
            flags,
            intent_tx: TxId(self.intent_txs[slot]),
        }
    }

    #[inline(always)]
    pub(crate) fn set_meta(&mut self, slot: usize, meta: RowVersionMeta) {
        let bit = 1u16 << slot;
        self.tx_ids[slot] = meta.tx_id.0;
        self.undo_ptrs[slot] = meta.undo_ptr;
        self.intent_txs[slot] = meta.intent_tx.0;
        self.live_mask = (self.live_mask & !bit) | ((meta.flags.is_live() as u16) << slot);
        self.lock_ex_mask =
            (self.lock_ex_mask & !bit) | ((meta.flags.is_locked_ex() as u16) << slot);
        self.lock_sh_mask =
            (self.lock_sh_mask & !bit) | ((meta.flags.is_locked_sh() as u16) << slot);
        self.waiter_mask = (self.waiter_mask & !bit) | ((meta.flags.has_waiters() as u16) << slot);
        self.intent_mask = (self.intent_mask & !bit) | ((meta.has_intent() as u16) << slot);
    }

    #[inline(always)]
    pub(crate) fn set_lock_bits(
        &mut self,
        slot: usize,
        locked_ex: bool,
        locked_sh: bool,
        has_waiters: bool,
    ) {
        let bit = 1u16 << slot;
        self.lock_ex_mask = (self.lock_ex_mask & !bit) | ((locked_ex as u16) << slot);
        self.lock_sh_mask = (self.lock_sh_mask & !bit) | ((locked_sh as u16) << slot);
        self.waiter_mask = (self.waiter_mask & !bit) | ((has_waiters as u16) << slot);
    }

    #[inline(always)]
    pub(crate) fn clear_intent(&mut self, slot: usize) {
        self.intent_txs[slot] = TX_ID_NONE;
        self.intent_mask &= !(1u16 << slot);
    }

    #[inline]
    pub(crate) fn rebuild_prefix_and_heads(&mut self, arena: &ByteArena) {
        let (inline, plen) =
            rebuild_node_prefix_and_heads(&self.keys, &mut self.heads, self.len as usize, arena);
        self.prefix_inline = inline;
        self.prefix_len = plen;
    }

    #[inline]
    pub(crate) fn search(
        &self,
        arena: &ByteArena,
        needle: &[u8],
    ) -> std::result::Result<usize, usize> {
        search_node_keys(
            &self.heads,
            &self.keys,
            self.prefix_inline,
            self.prefix_len as usize,
            self.len as usize,
            arena,
            needle,
        )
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
        self.live_mask = insert_bit_u16(self.live_mask, pos, meta.flags.is_live());
        self.lock_ex_mask = insert_bit_u16(self.lock_ex_mask, pos, meta.flags.is_locked_ex());
        self.lock_sh_mask = insert_bit_u16(self.lock_sh_mask, pos, meta.flags.is_locked_sh());
        self.waiter_mask = insert_bit_u16(self.waiter_mask, pos, meta.flags.has_waiters());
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
            let ref_span = self.keys[if pos == 0 { 1 } else { 0 }];
            let prefix_ok = old_p == 0
                || (new_key.len() >= old_p && new_key[..old_p] == arena.get(ref_span)[..old_p]);
            if !prefix_ok {
                self.rebuild_prefix_and_heads(arena);
                return;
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
        self.live_mask = remove_bit_u16(self.live_mask, pos);
        self.lock_ex_mask = remove_bit_u16(self.lock_ex_mask, pos);
        self.lock_sh_mask = remove_bit_u16(self.lock_sh_mask, pos);
        self.waiter_mask = remove_bit_u16(self.waiter_mask, pos);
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
        let (inline, plen) =
            rebuild_node_prefix_and_heads(&self.keys, &mut self.heads, self.len as usize, arena);
        self.prefix_inline = inline;
        self.prefix_len = plen;
    }

    #[inline]
    pub(crate) fn route_child(&self, arena: &ByteArena, needle: &[u8]) -> usize {
        match search_node_keys(
            &self.heads,
            &self.keys,
            self.prefix_inline,
            self.prefix_len as usize,
            self.len as usize,
            arena,
            needle,
        ) {
            Ok(idx) => idx + 1,
            Err(idx) => idx,
        }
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
            let ref_span = self.keys[if pos == 0 { 1 } else { 0 }];
            let prefix_ok = old_p == 0
                || (new_key.len() >= old_p && new_key[..old_p] == arena.get(ref_span)[..old_p]);
            if !prefix_ok {
                self.rebuild_prefix_and_heads(arena);
                return;
            }
        }
        self.heads[pos] = extract_head_i32(new_key, old_p);
    }
}

#[inline]
fn rebuild_node_prefix_and_heads(
    keys: &[ByteSpan; NODE_CAP],
    heads: &mut [i32; NODE_CAP],
    len: usize,
    arena: &ByteArena,
) -> (u64, u16) {
    if len == 0 {
        *heads = [i32::MAX; NODE_CAP];
        return (0, 0);
    }
    let first = arena.get(keys[0]);
    let last = arena.get(keys[len - 1]);
    let p = lcp_len(first, last).min(u16::MAX as usize);
    let prefix_inline = pack_be_u64_prefix(&first[..p]);
    for i in 0..len {
        heads[i] = extract_head_i32(arena.get(keys[i]), p);
    }
    heads[len..NODE_CAP].fill(i32::MAX);
    (prefix_inline, p as u16)
}

#[inline(always)]
fn search_node_keys(
    heads: &[i32; NODE_CAP],
    keys: &[ByteSpan; NODE_CAP],
    prefix_inline: u64,
    p: usize,
    len: usize,
    arena: &ByteArena,
    needle: &[u8],
) -> std::result::Result<usize, usize> {
    if len == 0 {
        return Err(0);
    }
    if p > 0 {
        let ord = if p <= 8 {
            compare_prefix_short(needle, prefix_inline, p)
        } else {
            let prefix_full = arena.get(ByteSpan {
                off: keys[0].off,
                len: p as u32,
            });
            compare_prefix_long(needle, prefix_inline, p, prefix_full)
        };
        match ord {
            Ordering::Less => return Err(0),
            Ordering::Greater => return Err(len),
            Ordering::Equal => {}
        }
    }

    let needle_head = extract_head_i32(needle, p);
    let mut idx = simd_lower_bound_16(heads, len, needle_head);
    let fast_exact_len = p + 4;
    while idx < len && heads[idx] == needle_head {
        let k_span = keys[idx];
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
