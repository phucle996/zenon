use std::ops::Range;
use std::sync::Arc;

use zenon_core::pack_be_u64_prefix as pack_head_u64;

use super::{
    INTERNAL_MAX_KEYS, INTERNAL_MERGE_THRESHOLD, INTERNAL_SPLIT_POINT, LEAF_MAX_ENTRIES,
    LEAF_MERGE_THRESHOLD, LEAF_SPLIT_POINT, LeafSlot, OrderedIndexEntry, OrderedIndexInternal,
    OrderedIndexLeaf, OrderedIndexMap, OrderedIndexNode, append_arena, common_prefix_len,
    slice_arena,
};

#[inline]
fn chained_byte(prefix: &[u8], suffix: &[u8], idx: usize) -> Option<u8> {
    if idx < prefix.len() {
        prefix.get(idx).copied()
    } else {
        suffix.get(idx - prefix.len()).copied()
    }
}

fn common_prefix_len_chained(p1: &[u8], s1: &[u8], p2: &[u8], s2: &[u8]) -> usize {
    let max_len = (p1.len() + s1.len()).min(p2.len() + s2.len());
    let mut i = 0usize;
    while i < max_len {
        if chained_byte(p1, s1, i) != chained_byte(p2, s2, i) {
            break;
        }
        i += 1;
    }
    i
}

impl OrderedIndexLeaf {
    #[cold]
    #[inline(never)]
    pub(super) fn from_single_cold(idx_key: &[u8], pk_bytes: &[u8]) -> Self {
        let mut arena = Vec::with_capacity(pk_bytes.len());
        let slot = append_arena(&mut arena, &[], pk_bytes);
        Self {
            heads: vec![0u64],
            slots: vec![slot],
            arena,
            prefix: idx_key.into(),
            dead_bytes: 0,
        }
    }

    fn from_sorted_entries(entries: &[OrderedIndexEntry]) -> Self {
        if entries.is_empty() {
            return Self::default();
        }
        let plen = common_prefix_len(&entries[0].idx_key, &entries[entries.len() - 1].idx_key);
        let prefix: Box<[u8]> = entries[0].idx_key[..plen].into();
        let mut arena_cap = 0usize;
        for e in entries {
            arena_cap += (e.idx_key.len() - plen) + e.pk_bytes.len();
        }
        let mut heads = Vec::with_capacity(entries.len());
        let mut slots = Vec::with_capacity(entries.len());
        let mut arena = Vec::with_capacity(arena_cap);
        for e in entries {
            let suffix = &e.idx_key[plen..];
            heads.push(pack_head_u64(suffix));
            slots.push(append_arena(&mut arena, suffix, &e.pk_bytes));
        }
        Self {
            heads,
            slots,
            arena,
            prefix,
            dead_bytes: 0,
        }
    }

    pub(super) fn insert_at(&mut self, pos: usize, idx_key: &[u8], pk_bytes: &[u8]) {
        if !idx_key.starts_with(self.prefix.as_ref()) {
            self.shrink_prefix_cold(idx_key);
        }
        let suffix = idx_key.get(self.prefix.len()..).unwrap_or(&[]);
        let head = pack_head_u64(suffix);
        let slot = append_arena(&mut self.arena, suffix, pk_bytes);
        self.heads.insert(pos, head);
        self.slots.insert(pos, slot);
    }

    #[cold]
    #[inline(never)]
    fn shrink_prefix_cold(&mut self, new_key: &[u8]) {
        let new_plen = common_prefix_len(&self.prefix, new_key);
        let extra = &self.prefix[new_plen..];
        let n = self.slots.len();
        let mut arena_cap = 0usize;
        for &slot in &self.slots {
            arena_cap += extra.len() + slot.key_len as usize + slot.pk_len as usize;
        }
        let mut new_arena = Vec::with_capacity(arena_cap);
        let mut new_slots = Vec::with_capacity(n);
        let mut new_heads = Vec::with_capacity(n);
        for &slot in &self.slots {
            let key_off = u32::try_from(new_arena.len()).unwrap_or(u32::MAX);
            new_arena.extend_from_slice(extra);
            new_arena.extend_from_slice(self.slot_key(slot));
            let key_len = u32::try_from(extra.len() + slot.key_len as usize).unwrap_or(u32::MAX);
            let head = pack_head_u64(slice_arena(&new_arena, key_off, key_len));
            let pk_off = u32::try_from(new_arena.len()).unwrap_or(u32::MAX);
            new_arena.extend_from_slice(self.slot_pk(slot));
            new_heads.push(head);
            new_slots.push(LeafSlot {
                key_off,
                key_len,
                pk_off,
                pk_len: slot.pk_len,
            });
        }
        self.prefix = self.prefix[..new_plen].into();
        self.heads = new_heads;
        self.slots = new_slots;
        self.arena = new_arena;
        self.dead_bytes = 0;
    }

    pub(super) fn remove_at(&mut self, pos: usize) {
        self.heads.remove(pos);
        let slot = self.slots.remove(pos);
        self.dead_bytes += slot.key_len as usize + slot.pk_len as usize;
        if self.dead_bytes * 2 > self.arena.len() {
            self.compact_arena_cold();
        }
    }

    #[cold]
    #[inline(never)]
    fn compact_arena_cold(&mut self) {
        if self.slots.is_empty() {
            self.arena.clear();
            self.dead_bytes = 0;
            return;
        }
        let first = self.slot_key(self.slots[0]);
        let last = self.slot_key(self.slots[self.slots.len() - 1]);
        let extra_plen = common_prefix_len(first, last);
        let mut arena_cap = 0usize;
        for &slot in &self.slots {
            arena_cap += (slot.key_len as usize - extra_plen) + slot.pk_len as usize;
        }
        let mut new_arena = Vec::with_capacity(arena_cap);
        if extra_plen > 0 {
            let mut new_prefix = Vec::with_capacity(self.prefix.len() + extra_plen);
            new_prefix.extend_from_slice(&self.prefix);
            new_prefix.extend_from_slice(&first[..extra_plen]);
            self.prefix = new_prefix.into_boxed_slice();
            for (i, slot) in self.slots.iter_mut().enumerate() {
                let s = *slot;
                let suf = &slice_arena(&self.arena, s.key_off, s.key_len)[extra_plen..];
                let pk = slice_arena(&self.arena, s.pk_off, s.pk_len);
                self.heads[i] = pack_head_u64(suf);
                *slot = append_arena(&mut new_arena, suf, pk);
            }
        } else {
            for slot in &mut self.slots {
                let s = *slot;
                let suf = slice_arena(&self.arena, s.key_off, s.key_len);
                let pk = slice_arena(&self.arena, s.pk_off, s.pk_len);
                *slot = append_arena(&mut new_arena, suf, pk);
            }
        }
        self.arena = new_arena;
        self.dead_bytes = 0;
    }

    #[cold]
    #[inline(never)]
    fn split_off_cold(&mut self) -> (Self, Vec<u8>, Vec<u8>) {
        let len = self.slots.len();
        let right = build_leaf_from_parts(&[(self, LEAF_SPLIT_POINT..len)]);
        let (sep_key, sep_pk) = right.first_key_pk();
        *self = build_leaf_from_parts(&[(self, 0..LEAF_SPLIT_POINT)]);
        (right, sep_key, sep_pk)
    }
}

#[cold]
#[inline(never)]
fn build_leaf_from_parts(parts: &[(&OrderedIndexLeaf, Range<usize>)]) -> OrderedIndexLeaf {
    let total: usize = parts.iter().map(|(_, r)| r.len()).sum();
    if total == 0 {
        return OrderedIndexLeaf::default();
    }
    let Some((first_leaf, first_range)) = parts.iter().find(|(_, r)| !r.is_empty()) else {
        return OrderedIndexLeaf::default();
    };
    let Some((last_leaf, last_range)) = parts.iter().rev().find(|(_, r)| !r.is_empty()) else {
        return OrderedIndexLeaf::default();
    };
    let first_suf = first_leaf.slot_key(first_leaf.slots[first_range.start]);
    let last_suf = last_leaf.slot_key(last_leaf.slots[last_range.end - 1]);
    let new_plen =
        common_prefix_len_chained(&first_leaf.prefix, first_suf, &last_leaf.prefix, last_suf);

    let mut prefix_vec = Vec::with_capacity(new_plen);
    let from_p = new_plen.min(first_leaf.prefix.len());
    prefix_vec.extend_from_slice(&first_leaf.prefix[..from_p]);
    if new_plen > from_p {
        prefix_vec.extend_from_slice(&first_suf[..(new_plen - from_p)]);
    }

    let mut arena_cap = 0usize;
    for (leaf, range) in parts {
        let lp = leaf.prefix.len();
        for &slot in &leaf.slots[range.clone()] {
            arena_cap += (lp + slot.key_len as usize - new_plen) + slot.pk_len as usize;
        }
    }

    let mut heads = Vec::with_capacity(total);
    let mut slots = Vec::with_capacity(total);
    let mut arena = Vec::with_capacity(arena_cap);

    for (leaf, range) in parts {
        let lp = leaf.prefix.len();
        for &slot in &leaf.slots[range.clone()] {
            let old_suf = leaf.slot_key(slot);
            let old_pk = leaf.slot_pk(slot);
            let key_off = u32::try_from(arena.len()).unwrap_or(u32::MAX);
            if new_plen <= lp {
                arena.extend_from_slice(&leaf.prefix[new_plen..]);
                arena.extend_from_slice(old_suf);
            } else {
                arena.extend_from_slice(&old_suf[(new_plen - lp)..]);
            }
            let key_len = u32::try_from(arena.len() - key_off as usize).unwrap_or(u32::MAX);
            let head = pack_head_u64(slice_arena(&arena, key_off, key_len));
            let pk_off = u32::try_from(arena.len()).unwrap_or(u32::MAX);
            arena.extend_from_slice(old_pk);
            heads.push(head);
            slots.push(LeafSlot {
                key_off,
                key_len,
                pk_off,
                pk_len: slot.pk_len,
            });
        }
    }

    OrderedIndexLeaf {
        heads,
        slots,
        arena,
        prefix: prefix_vec.into_boxed_slice(),
        dead_bytes: 0,
    }
}

impl OrderedIndexInternal {
    fn insert_sep_and_child(
        &mut self,
        sep_idx: usize,
        sep_key: &[u8],
        sep_pk: &[u8],
        right_child: Arc<OrderedIndexNode>,
    ) {
        let head = pack_head_u64(sep_key);
        let slot = append_arena(&mut self.arena, sep_key, sep_pk);
        self.sep_heads.insert(sep_idx, head);
        self.sep_slots.insert(sep_idx, slot);
        self.children.insert(sep_idx + 1, right_child);
    }

    fn replace_sep(&mut self, sep_idx: usize, sep_key: &[u8], sep_pk: &[u8]) {
        let old = self.sep_slots[sep_idx];
        self.dead_bytes += old.key_len as usize + old.pk_len as usize;
        self.sep_heads[sep_idx] = pack_head_u64(sep_key);
        self.sep_slots[sep_idx] = append_arena(&mut self.arena, sep_key, sep_pk);
        if self.dead_bytes * 2 > self.arena.len() {
            self.compact_arena_cold();
        }
    }

    fn remove_sep_and_child(&mut self, sep_idx: usize, child_idx: usize) {
        self.sep_heads.remove(sep_idx);
        let old = self.sep_slots.remove(sep_idx);
        self.children.remove(child_idx);
        self.dead_bytes += old.key_len as usize + old.pk_len as usize;
        if self.dead_bytes * 2 > self.arena.len() {
            self.compact_arena_cold();
        }
    }

    #[cold]
    #[inline(never)]
    fn compact_arena_cold(&mut self) {
        let mut arena_cap = 0usize;
        for &slot in &self.sep_slots {
            arena_cap += slot.key_len as usize + slot.pk_len as usize;
        }
        let mut new_arena = Vec::with_capacity(arena_cap);
        for slot in &mut self.sep_slots {
            let s = *slot;
            let k = slice_arena(&self.arena, s.key_off, s.key_len);
            let p = slice_arena(&self.arena, s.pk_off, s.pk_len);
            *slot = append_arena(&mut new_arena, k, p);
        }
        self.arena = new_arena;
        self.dead_bytes = 0;
    }

    #[cold]
    #[inline(never)]
    fn split_internal_cold(&mut self) -> (Self, Vec<u8>, Vec<u8>) {
        let mid = INTERNAL_SPLIT_POINT;
        let (up_key, up_pk) = self.sep_key_pk_owned(mid);
        let right_children = self.children.split_off(mid + 1);
        let right_sep_count = self.sep_slots.len() - (mid + 1);
        let mut right_cap = 0usize;
        for &slot in &self.sep_slots[(mid + 1)..] {
            right_cap += slot.key_len as usize + slot.pk_len as usize;
        }
        let mut right_heads = Vec::with_capacity(right_sep_count);
        let mut right_slots = Vec::with_capacity(right_sep_count);
        let mut right_arena = Vec::with_capacity(right_cap);
        for (&head, &slot) in self.sep_heads[(mid + 1)..]
            .iter()
            .zip(&self.sep_slots[(mid + 1)..])
        {
            right_heads.push(head);
            right_slots.push(append_arena(
                &mut right_arena,
                self.slot_key(slot),
                self.slot_pk(slot),
            ));
        }
        self.sep_heads.truncate(mid);
        self.sep_slots.truncate(mid);
        self.compact_arena_cold();
        let right = Self {
            sep_heads: right_heads,
            sep_slots: right_slots,
            arena: right_arena,
            children: right_children,
            dead_bytes: 0,
        };
        (right, up_key, up_pk)
    }
}

#[cold]
#[inline(never)]
fn build_internal_from_parts(
    left: Option<(&OrderedIndexInternal, Range<usize>, Range<usize>)>,
    mid_sep: Option<(&[u8], &[u8])>,
    right: Option<(&OrderedIndexInternal, Range<usize>, Range<usize>)>,
) -> OrderedIndexInternal {
    let sep_count = left.as_ref().map_or(0, |(_, sr, _)| sr.len())
        + usize::from(mid_sep.is_some())
        + right.as_ref().map_or(0, |(_, sr, _)| sr.len());
    let child_count = left.as_ref().map_or(0, |(_, _, cr)| cr.len())
        + right.as_ref().map_or(0, |(_, _, cr)| cr.len());

    let mut arena_cap = mid_sep.map_or(0, |(k, p)| k.len() + p.len());
    if let Some((l, sr, _)) = &left {
        for &slot in &l.sep_slots[sr.clone()] {
            arena_cap += slot.key_len as usize + slot.pk_len as usize;
        }
    }
    if let Some((r, sr, _)) = &right {
        for &slot in &r.sep_slots[sr.clone()] {
            arena_cap += slot.key_len as usize + slot.pk_len as usize;
        }
    }

    let mut sep_heads = Vec::with_capacity(sep_count);
    let mut sep_slots = Vec::with_capacity(sep_count);
    let mut arena = Vec::with_capacity(arena_cap);
    let mut children = Vec::with_capacity(child_count);

    if let Some((l, sr, cr)) = left {
        for (&head, &slot) in l.sep_heads[sr.clone()].iter().zip(&l.sep_slots[sr]) {
            sep_heads.push(head);
            sep_slots.push(append_arena(&mut arena, l.slot_key(slot), l.slot_pk(slot)));
        }
        for c in &l.children[cr] {
            children.push(Arc::clone(c));
        }
    }
    if let Some((k, p)) = mid_sep {
        sep_heads.push(pack_head_u64(k));
        sep_slots.push(append_arena(&mut arena, k, p));
    }
    if let Some((r, sr, cr)) = right {
        for (&head, &slot) in r.sep_heads[sr.clone()].iter().zip(&r.sep_slots[sr]) {
            sep_heads.push(head);
            sep_slots.push(append_arena(&mut arena, r.slot_key(slot), r.slot_pk(slot)));
        }
        for c in &r.children[cr] {
            children.push(Arc::clone(c));
        }
    }

    OrderedIndexInternal {
        sep_heads,
        sep_slots,
        arena,
        children,
        dead_bytes: 0,
    }
}

fn balanced_chunk_sizes(total: usize, max_chunk: usize, min_chunk: usize) -> Vec<usize> {
    if total <= max_chunk {
        return vec![total];
    }
    let full = total / max_chunk;
    let rem = total % max_chunk;
    if rem == 0 {
        return vec![max_chunk; full];
    }
    if rem < min_chunk {
        let mut sizes = vec![max_chunk; full - 1];
        let combined = max_chunk + rem;
        let first = combined / 2;
        sizes.push(first);
        sizes.push(combined - first);
        sizes
    } else {
        let mut sizes = vec![max_chunk; full];
        sizes.push(rem);
        sizes
    }
}

#[cold]
#[inline(never)]
pub(super) fn split_node_cold(
    node: &mut Arc<OrderedIndexNode>,
    path: &[usize],
) -> Option<(Vec<u8>, Vec<u8>, Arc<OrderedIndexNode>)> {
    if let Some((&ci, rest)) = path.split_first() {
        let OrderedIndexNode::Internal(internal) = Arc::make_mut(node) else {
            return None;
        };
        let (sep_key, sep_pk, right_child) = split_node_cold(&mut internal.children[ci], rest)?;
        internal.insert_sep_and_child(ci, &sep_key, &sep_pk, right_child);
        if internal.sep_slots.len() > INTERNAL_MAX_KEYS {
            let (right_int, up_key, up_pk) = internal.split_internal_cold();
            return Some((up_key, up_pk, Arc::new(OrderedIndexNode::Internal(right_int))));
        }
        None
    } else {
        let OrderedIndexNode::Leaf(leaf) = Arc::make_mut(node) else {
            return None;
        };
        let (right_leaf, sep_key, sep_pk) = leaf.split_off_cold();
        Some((sep_key, sep_pk, Arc::new(OrderedIndexNode::Leaf(right_leaf))))
    }
}

#[cold]
#[inline(never)]
fn rebalance_leaf_child_cold(parent: &mut OrderedIndexInternal, ci: usize) {
    let OrderedIndexNode::Leaf(cur_leaf) = parent.children[ci].as_ref() else {
        return;
    };
    let cur_len = cur_leaf.len();
    if cur_len > LEAF_MERGE_THRESHOLD {
        return;
    }

    if ci + 1 < parent.children.len()
        && let OrderedIndexNode::Leaf(right_leaf) = parent.children[ci + 1].as_ref()
    {
        let right_len = right_leaf.len();
        if cur_len + right_len <= LEAF_MAX_ENTRIES {
            let merged =
                build_leaf_from_parts(&[(cur_leaf, 0..cur_len), (right_leaf, 0..right_len)]);
            parent.children[ci] = Arc::new(OrderedIndexNode::Leaf(merged));
            parent.remove_sep_and_child(ci, ci + 1);
            return;
        }
    }

    if ci > 0
        && let OrderedIndexNode::Leaf(left_leaf) = parent.children[ci - 1].as_ref()
    {
        let left_len = left_leaf.len();
        if left_len + cur_len <= LEAF_MAX_ENTRIES {
            let merged =
                build_leaf_from_parts(&[(left_leaf, 0..left_len), (cur_leaf, 0..cur_len)]);
            parent.children[ci - 1] = Arc::new(OrderedIndexNode::Leaf(merged));
            parent.remove_sep_and_child(ci - 1, ci);
            return;
        }
    }

    if ci + 1 < parent.children.len()
        && let OrderedIndexNode::Leaf(right_leaf) = parent.children[ci + 1].as_ref()
    {
        let right_len = right_leaf.len();
        let delta = (right_len - cur_len) / 2;
        if delta > 0 {
            let new_left = build_leaf_from_parts(&[(cur_leaf, 0..cur_len), (right_leaf, 0..delta)]);
            let new_right = build_leaf_from_parts(&[(right_leaf, delta..right_len)]);
            let (sep_key, sep_pk) = new_right.first_key_pk();
            parent.children[ci] = Arc::new(OrderedIndexNode::Leaf(new_left));
            parent.children[ci + 1] = Arc::new(OrderedIndexNode::Leaf(new_right));
            parent.replace_sep(ci, &sep_key, &sep_pk);
            return;
        }
    }

    if ci > 0
        && let OrderedIndexNode::Leaf(left_leaf) = parent.children[ci - 1].as_ref()
    {
        let left_len = left_leaf.len();
        let delta = (left_len - cur_len) / 2;
        if delta > 0 {
            let split = left_len - delta;
            let new_left = build_leaf_from_parts(&[(left_leaf, 0..split)]);
            let new_right =
                build_leaf_from_parts(&[(left_leaf, split..left_len), (cur_leaf, 0..cur_len)]);
            let (sep_key, sep_pk) = new_right.first_key_pk();
            parent.children[ci - 1] = Arc::new(OrderedIndexNode::Leaf(new_left));
            parent.children[ci] = Arc::new(OrderedIndexNode::Leaf(new_right));
            parent.replace_sep(ci - 1, &sep_key, &sep_pk);
        }
    }
}

#[cold]
#[inline(never)]
fn rebalance_internal_child_cold(parent: &mut OrderedIndexInternal, ci: usize) {
    let OrderedIndexNode::Internal(cur_int) = parent.children[ci].as_ref() else {
        return;
    };
    let cur_keys = cur_int.sep_slots.len();
    if cur_keys > INTERNAL_MERGE_THRESHOLD {
        return;
    }

    if ci + 1 < parent.children.len()
        && let OrderedIndexNode::Internal(right_int) = parent.children[ci + 1].as_ref()
    {
        let right_keys = right_int.sep_slots.len();
        if cur_keys + 1 + right_keys <= INTERNAL_MAX_KEYS {
            let (p_key, p_pk) = parent.sep_key_pk_owned(ci);
            let merged = build_internal_from_parts(
                Some((cur_int, 0..cur_keys, 0..cur_int.children.len())),
                Some((&p_key, &p_pk)),
                Some((right_int, 0..right_keys, 0..right_int.children.len())),
            );
            parent.children[ci] = Arc::new(OrderedIndexNode::Internal(merged));
            parent.remove_sep_and_child(ci, ci + 1);
            return;
        }
    }

    if ci > 0
        && let OrderedIndexNode::Internal(left_int) = parent.children[ci - 1].as_ref()
    {
        let left_keys = left_int.sep_slots.len();
        if left_keys + 1 + cur_keys <= INTERNAL_MAX_KEYS {
            let (p_key, p_pk) = parent.sep_key_pk_owned(ci - 1);
            let merged = build_internal_from_parts(
                Some((left_int, 0..left_keys, 0..left_int.children.len())),
                Some((&p_key, &p_pk)),
                Some((cur_int, 0..cur_keys, 0..cur_int.children.len())),
            );
            parent.children[ci - 1] = Arc::new(OrderedIndexNode::Internal(merged));
            parent.remove_sep_and_child(ci - 1, ci);
            return;
        }
    }

    if ci + 1 < parent.children.len()
        && let OrderedIndexNode::Internal(right_int) = parent.children[ci + 1].as_ref()
    {
        let right_keys = right_int.sep_slots.len();
        let delta = (right_keys - cur_keys) / 2;
        if delta > 0 {
            let (p_key, p_pk) = parent.sep_key_pk_owned(ci);
            let (up_key, up_pk) = right_int.sep_key_pk_owned(delta - 1);
            let new_left = build_internal_from_parts(
                Some((cur_int, 0..cur_keys, 0..cur_int.children.len())),
                Some((&p_key, &p_pk)),
                Some((right_int, 0..(delta - 1), 0..delta)),
            );
            let new_right = build_internal_from_parts(
                Some((
                    right_int,
                    delta..right_keys,
                    delta..right_int.children.len(),
                )),
                None,
                None,
            );
            parent.children[ci] = Arc::new(OrderedIndexNode::Internal(new_left));
            parent.children[ci + 1] = Arc::new(OrderedIndexNode::Internal(new_right));
            parent.replace_sep(ci, &up_key, &up_pk);
            return;
        }
    }

    if ci > 0
        && let OrderedIndexNode::Internal(left_int) = parent.children[ci - 1].as_ref()
    {
        let left_keys = left_int.sep_slots.len();
        let delta = (left_keys - cur_keys) / 2;
        if delta > 0 {
            let split = left_keys - delta;
            let (p_key, p_pk) = parent.sep_key_pk_owned(ci - 1);
            let (up_key, up_pk) = left_int.sep_key_pk_owned(split);
            let new_left = build_internal_from_parts(
                Some((left_int, 0..split, 0..(split + 1))),
                None,
                None,
            );
            let new_right = build_internal_from_parts(
                Some((
                    left_int,
                    (split + 1)..left_keys,
                    (split + 1)..left_int.children.len(),
                )),
                Some((&p_key, &p_pk)),
                Some((cur_int, 0..cur_keys, 0..cur_int.children.len())),
            );
            parent.children[ci - 1] = Arc::new(OrderedIndexNode::Internal(new_left));
            parent.children[ci] = Arc::new(OrderedIndexNode::Internal(new_right));
            parent.replace_sep(ci - 1, &up_key, &up_pk);
        }
    }
}

#[cold]
#[inline(never)]
pub(super) fn rebalance_path_cold(node: &mut Arc<OrderedIndexNode>, path: &[usize]) -> bool {
    let Some((&ci, rest)) = path.split_first() else {
        return false;
    };
    let OrderedIndexNode::Internal(internal) = Arc::make_mut(node) else {
        return false;
    };
    if rest.is_empty() {
        rebalance_leaf_child_cold(internal, ci);
    } else if rebalance_path_cold(&mut internal.children[ci], rest) {
        rebalance_internal_child_cold(internal, ci);
    }
    internal.sep_slots.len() <= INTERNAL_MERGE_THRESHOLD
}

impl OrderedIndexMap {
    pub fn from_entries(mut entries: Vec<OrderedIndexEntry>) -> Self {
        if entries.is_empty() {
            return Self::default();
        }
        entries.sort_unstable_by(|a, b| {
            a.idx_key
                .as_ref()
                .cmp(b.idx_key.as_ref())
                .then_with(|| a.pk_bytes.as_ref().cmp(b.pk_bytes.as_ref()))
        });
        entries.dedup();
        let total_entries = entries.len();

        let leaf_sizes = balanced_chunk_sizes(total_entries, LEAF_MAX_ENTRIES, LEAF_SPLIT_POINT);
        struct LevelItem {
            min_key: Box<[u8]>,
            min_pk: Box<[u8]>,
            node: Arc<OrderedIndexNode>,
        }
        let mut level: Vec<LevelItem> = Vec::with_capacity(leaf_sizes.len());
        let mut offset = 0usize;
        for sz in leaf_sizes {
            let chunk = &entries[offset..offset + sz];
            let min_key = chunk[0].idx_key.clone();
            let min_pk = chunk[0].pk_bytes.clone();
            let leaf = OrderedIndexLeaf::from_sorted_entries(chunk);
            level.push(LevelItem {
                min_key,
                min_pk,
                node: Arc::new(OrderedIndexNode::Leaf(leaf)),
            });
            offset += sz;
        }
        let mut height: u8 = 1;

        while level.len() > 1 {
            let chunk_sizes = balanced_chunk_sizes(
                level.len(),
                INTERNAL_MAX_KEYS + 1,
                INTERNAL_SPLIT_POINT + 1,
            );
            let mut next_level = Vec::with_capacity(chunk_sizes.len());
            let mut iter = level.into_iter();
            for sz in chunk_sizes {
                let mut children = Vec::with_capacity(sz);
                let mut sep_heads = Vec::with_capacity(sz - 1);
                let mut sep_slots = Vec::with_capacity(sz - 1);
                let mut raw_seps: Vec<OrderedIndexEntry> = Vec::with_capacity(sz - 1);
                let mut arena_cap = 0usize;
                let mut first_min: Option<OrderedIndexEntry> = None;

                for idx in 0..sz {
                    let Some(item) = iter.next() else {
                        break;
                    };
                    if idx == 0 {
                        first_min = Some(OrderedIndexEntry {
                            idx_key: item.min_key,
                            pk_bytes: item.min_pk,
                        });
                    } else {
                        arena_cap += item.min_key.len() + item.min_pk.len();
                        raw_seps.push(OrderedIndexEntry {
                            idx_key: item.min_key,
                            pk_bytes: item.min_pk,
                        });
                    }
                    children.push(item.node);
                }
                let mut arena = Vec::with_capacity(arena_cap);
                for sep in &raw_seps {
                    sep_heads.push(pack_head_u64(&sep.idx_key));
                    sep_slots.push(append_arena(&mut arena, &sep.idx_key, &sep.pk_bytes));
                }
                let internal = OrderedIndexInternal {
                    sep_heads,
                    sep_slots,
                    arena,
                    children,
                    dead_bytes: 0,
                };
                if let Some(first) = first_min {
                    next_level.push(LevelItem {
                        min_key: first.idx_key,
                        min_pk: first.pk_bytes,
                        node: Arc::new(OrderedIndexNode::Internal(internal)),
                    });
                }
            }
            level = next_level;
            height += 1;
        }

        let root = level.pop().map(|item| item.node);
        Self {
            root,
            total_entries,
            height,
        }
    }
}
