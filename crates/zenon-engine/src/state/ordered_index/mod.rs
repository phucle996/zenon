mod mutate;
#[cfg(test)]
mod tests;

use std::cmp::Ordering;
use std::sync::Arc;

use zenon_core::pack_be_u64_prefix as pack_head_u64;

use mutate::{rebalance_path_cold, split_node_cold};

pub(super) const LEAF_MAX_ENTRIES: usize = 64;
pub(super) const LEAF_SPLIT_POINT: usize = LEAF_MAX_ENTRIES / 2;
pub(super) const LEAF_MERGE_THRESHOLD: usize = LEAF_MAX_ENTRIES / 4;

pub(super) const INTERNAL_MAX_KEYS: usize = 64;
pub(super) const INTERNAL_SPLIT_POINT: usize = INTERNAL_MAX_KEYS / 2;
pub(super) const INTERNAL_MERGE_THRESHOLD: usize = INTERNAL_MAX_KEYS / 4;

const MAX_TREE_HEIGHT: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderedIndexEntry {
    pub idx_key: Box<[u8]>,
    pub pk_bytes: Box<[u8]>,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LeafSlot {
    pub(super) key_off: u32,
    pub(super) key_len: u32,
    pub(super) pk_off: u32,
    pub(super) pk_len: u32,
}

#[derive(Clone, Default)]
pub(super) struct OrderedIndexLeaf {
    pub(super) heads: Vec<u64>,
    pub(super) slots: Vec<LeafSlot>,
    pub(super) arena: Vec<u8>,
    pub(super) prefix: Box<[u8]>,
    pub(super) dead_bytes: usize,
}

#[derive(Clone, Default)]
pub(super) struct OrderedIndexInternal {
    pub(super) sep_heads: Vec<u64>,
    pub(super) sep_slots: Vec<LeafSlot>,
    pub(super) arena: Vec<u8>,
    pub(super) children: Vec<Arc<OrderedIndexNode>>,
    pub(super) dead_bytes: usize,
}

#[derive(Clone)]
pub(super) enum OrderedIndexNode {
    Leaf(OrderedIndexLeaf),
    Internal(OrderedIndexInternal),
}

#[derive(Clone, Default)]
pub struct OrderedIndexMap {
    pub(super) root: Option<Arc<OrderedIndexNode>>,
    pub(super) total_entries: usize,
    pub(super) height: u8,
}

const _: () = assert!(std::mem::size_of::<OrderedIndexEntry>() == 32);
const _: () = assert!(std::mem::size_of::<LeafSlot>() == 16);
const _: () = assert!(std::mem::size_of::<OrderedIndexMap>() == 24);

#[inline(always)]
pub(super) fn slice_arena(arena: &[u8], off: u32, len: u32) -> &[u8] {
    let start = off as usize;
    let end = start + len as usize;
    arena.get(start..end).unwrap_or(&[])
}

#[inline]
pub(super) fn append_arena(arena: &mut Vec<u8>, key: &[u8], pk: &[u8]) -> LeafSlot {
    let key_off = u32::try_from(arena.len()).unwrap_or(u32::MAX);
    let key_len = u32::try_from(key.len()).unwrap_or(u32::MAX);
    arena.extend_from_slice(key);
    let pk_off = u32::try_from(arena.len()).unwrap_or(u32::MAX);
    let pk_len = u32::try_from(pk.len()).unwrap_or(u32::MAX);
    arena.extend_from_slice(pk);
    LeafSlot {
        key_off,
        key_len,
        pk_off,
        pk_len,
    }
}

#[inline]
pub(super) fn common_prefix_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

#[inline(never)]
fn lower_bound_heads_asm(
    heads: &[u64],
    slots: &[LeafSlot],
    arena: &[u8],
    target: &[u8],
    target_head: u64,
) -> usize {
    let n = heads.len().min(slots.len());
    let heads = &heads[..n];
    let slots = &slots[..n];
    let mut lo = 0usize;
    let mut hi = n;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        let Some(&head) = heads.get(mid) else {
            break;
        };
        let less = if head != target_head {
            head < target_head
        } else {
            let Some(slot) = slots.get(mid) else {
                break;
            };
            slice_arena(arena, slot.key_off, slot.key_len) < target
        };
        if less {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

impl OrderedIndexLeaf {
    #[inline(always)]
    pub(super) fn len(&self) -> usize {
        self.slots.len()
    }

    #[inline(always)]
    pub(super) fn slot_key(&self, slot: LeafSlot) -> &[u8] {
        slice_arena(&self.arena, slot.key_off, slot.key_len)
    }

    #[inline(always)]
    pub(super) fn slot_pk(&self, slot: LeafSlot) -> &[u8] {
        slice_arena(&self.arena, slot.pk_off, slot.pk_len)
    }

    pub(super) fn first_key_pk(&self) -> (Vec<u8>, Vec<u8>) {
        let Some(&slot) = self.slots.first() else {
            return (Vec::new(), Vec::new());
        };
        let suffix = self.slot_key(slot);
        let mut key = Vec::with_capacity(self.prefix.len() + suffix.len());
        key.extend_from_slice(&self.prefix);
        key.extend_from_slice(suffix);
        let pk = self.slot_pk(slot).to_vec();
        (key, pk)
    }

    #[inline(always)]
    fn lower_bound_suffix(&self, target_suffix: &[u8]) -> usize {
        lower_bound_heads_asm(
            &self.heads,
            &self.slots,
            &self.arena,
            target_suffix,
            pack_head_u64(target_suffix),
        )
    }

    #[inline]
    fn lower_bound(&self, target: &[u8]) -> usize {
        match target.strip_prefix(self.prefix.as_ref()) {
            Some(suf) => self.lower_bound_suffix(suf),
            None => {
                if target < self.prefix.as_ref() {
                    0
                } else {
                    self.len()
                }
            }
        }
    }

    #[inline]
    fn search_key_pk(&self, idx_key: &[u8], pk_bytes: &[u8]) -> Result<usize, usize> {
        let Some(target_suffix) = idx_key.strip_prefix(self.prefix.as_ref()) else {
            return Err(if idx_key < self.prefix.as_ref() {
                0
            } else {
                self.len()
            });
        };
        let target_head = pack_head_u64(target_suffix);
        let n = self.heads.len().min(self.slots.len());
        let heads = &self.heads[..n];
        let slots = &self.slots[..n];
        let mut lo = 0usize;
        let mut hi = n;
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            let Some(&head) = heads.get(mid) else {
                break;
            };
            let cmp = if head != target_head {
                head.cmp(&target_head)
            } else {
                let Some(&slot) = slots.get(mid) else {
                    break;
                };
                self.slot_key(slot)
                    .cmp(target_suffix)
                    .then_with(|| self.slot_pk(slot).cmp(pk_bytes))
            };
            match cmp {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => return Ok(mid),
            }
        }
        Err(lo)
    }
}

impl OrderedIndexInternal {
    #[inline(always)]
    pub(super) fn slot_key(&self, slot: LeafSlot) -> &[u8] {
        slice_arena(&self.arena, slot.key_off, slot.key_len)
    }

    #[inline(always)]
    pub(super) fn slot_pk(&self, slot: LeafSlot) -> &[u8] {
        slice_arena(&self.arena, slot.pk_off, slot.pk_len)
    }

    pub(super) fn sep_key_pk_owned(&self, idx: usize) -> (Vec<u8>, Vec<u8>) {
        let slot = self.sep_slots[idx];
        (self.slot_key(slot).to_vec(), self.slot_pk(slot).to_vec())
    }

    #[inline(always)]
    fn lower_bound_key(&self, target: &[u8], target_head: u64) -> usize {
        lower_bound_heads_asm(
            &self.sep_heads,
            &self.sep_slots,
            &self.arena,
            target,
            target_head,
        )
    }

    #[inline(never)]
    fn upper_bound_key_pk(&self, idx_key: &[u8], idx_head: u64, pk_bytes: &[u8]) -> usize {
        let n = self.sep_heads.len().min(self.sep_slots.len());
        let heads = &self.sep_heads[..n];
        let slots = &self.sep_slots[..n];
        let mut lo = 0usize;
        let mut hi = n;
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            let Some(&head) = heads.get(mid) else {
                break;
            };
            let le = if head != idx_head {
                head < idx_head
            } else {
                let Some(&slot) = slots.get(mid) else {
                    break;
                };
                self.slot_key(slot)
                    .cmp(idx_key)
                    .then_with(|| self.slot_pk(slot).cmp(pk_bytes))
                    != Ordering::Greater
            };
            if le {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lo
    }
}

#[cfg(test)]
impl OrderedIndexNode {
    fn leaf_count(&self) -> usize {
        match self {
            Self::Leaf(_) => 1,
            Self::Internal(internal) => internal.children.iter().map(|c| c.leaf_count()).sum(),
        }
    }
}

fn scan_forward_node<F>(
    node: &OrderedIndexNode,
    lower: &[u8],
    lower_head: u64,
    upper: Option<&[u8]>,
    upper_head: u64,
    is_leftmost: bool,
    visit: &mut F,
) -> bool
where
    F: FnMut(&[u8], &[u8], &[u8]) -> bool,
{
    match node {
        OrderedIndexNode::Leaf(leaf) => {
            let start = if is_leftmost {
                leaf.lower_bound(lower)
            } else {
                0
            };
            let (end, hit_upper) = match upper {
                None => (leaf.len(), false),
                Some(u) => match u.strip_prefix(leaf.prefix.as_ref()) {
                    None => {
                        if u < leaf.prefix.as_ref() {
                            return false;
                        }
                        (leaf.len(), false)
                    }
                    Some(u_suf) => {
                        let e = leaf.lower_bound_suffix(u_suf);
                        (e, e < leaf.len())
                    }
                },
            };
            if start < end
                && let Some(slots) = leaf.slots.get(start..end)
            {
                let prefix = leaf.prefix.as_ref();
                for &slot in slots {
                    if !visit(
                        prefix,
                        slice_arena(&leaf.arena, slot.key_off, slot.key_len),
                        slice_arena(&leaf.arena, slot.pk_off, slot.pk_len),
                    ) {
                        return false;
                    }
                }
            }
            !hit_upper
        }
        OrderedIndexNode::Internal(internal) => {
            let start_ci = if is_leftmost {
                internal.lower_bound_key(lower, lower_head)
            } else {
                0
            };
            let Some(children) = internal.children.get(start_ci..) else {
                return true;
            };
            for (offset, child) in children.iter().enumerate() {
                if offset > 0
                    && let Some(u) = upper
                {
                    let sep_idx = start_ci + offset - 1;
                    if let Some(&sep_head) = internal.sep_heads.get(sep_idx) {
                        let ge_upper = if sep_head != upper_head {
                            sep_head > upper_head
                        } else if let Some(&slot) = internal.sep_slots.get(sep_idx) {
                            internal.slot_key(slot) >= u
                        } else {
                            false
                        };
                        if ge_upper {
                            return false;
                        }
                    }
                }
                if !scan_forward_node(
                    child,
                    lower,
                    lower_head,
                    upper,
                    upper_head,
                    is_leftmost && offset == 0,
                    visit,
                ) {
                    return false;
                }
            }
            true
        }
    }
}

fn scan_reverse_node<F>(
    node: &OrderedIndexNode,
    lower: &[u8],
    lower_head: u64,
    upper: Option<&[u8]>,
    upper_head: u64,
    is_rightmost: bool,
    visit: &mut F,
) -> bool
where
    F: FnMut(&[u8], &[u8], &[u8]) -> bool,
{
    match node {
        OrderedIndexNode::Leaf(leaf) => {
            let end = if is_rightmost {
                match upper {
                    Some(u) => leaf.lower_bound(u),
                    None => leaf.len(),
                }
            } else {
                leaf.len()
            };
            let (start, hit_lower) = match lower.strip_prefix(leaf.prefix.as_ref()) {
                None => {
                    if lower > leaf.prefix.as_ref() {
                        return false;
                    }
                    (0, false)
                }
                Some(l_suf) => {
                    let s = leaf.lower_bound_suffix(l_suf);
                    (s, s > 0)
                }
            };
            if start < end
                && let Some(slots) = leaf.slots.get(start..end)
            {
                let prefix = leaf.prefix.as_ref();
                for &slot in slots.iter().rev() {
                    if !visit(
                        prefix,
                        slice_arena(&leaf.arena, slot.key_off, slot.key_len),
                        slice_arena(&leaf.arena, slot.pk_off, slot.pk_len),
                    ) {
                        return false;
                    }
                }
            }
            !hit_lower
        }
        OrderedIndexNode::Internal(internal) => {
            let max_ci = internal.children.len().saturating_sub(1);
            let last_ci = if is_rightmost {
                match upper {
                    Some(u) => internal.lower_bound_key(u, upper_head).min(max_ci),
                    None => max_ci,
                }
            } else {
                max_ci
            };
            let Some(children) = internal.children.get(..=last_ci) else {
                return true;
            };
            for (ci, child) in children.iter().enumerate().rev() {
                if ci < last_ci
                    && let Some(&sep_head) = internal.sep_heads.get(ci)
                {
                    let lt_lower = if sep_head != lower_head {
                        sep_head < lower_head
                    } else if let Some(&slot) = internal.sep_slots.get(ci) {
                        internal.slot_key(slot) < lower
                    } else {
                        false
                    };
                    if lt_lower {
                        return false;
                    }
                }
                if !scan_reverse_node(
                    child,
                    lower,
                    lower_head,
                    upper,
                    upper_head,
                    is_rightmost && ci == last_ci,
                    visit,
                ) {
                    return false;
                }
            }
            true
        }
    }
}

#[cfg(test)]
impl OrderedIndexMap {
    #[inline(always)]
    pub(super) fn len(&self) -> usize {
        self.total_entries
    }

    #[inline(always)]
    pub(super) fn is_empty(&self) -> bool {
        self.total_entries == 0
    }

    #[inline(always)]
    pub(super) fn height(&self) -> u8 {
        self.height
    }

    pub(super) fn leaf_count(&self) -> usize {
        self.root.as_ref().map_or(0, |r| r.leaf_count())
    }
}

impl OrderedIndexMap {

    #[inline]
    fn probe_path(
        &self,
        idx_key: &[u8],
        pk_bytes: &[u8],
        path: &mut [usize; MAX_TREE_HEIGHT],
    ) -> Option<(usize, Result<usize, usize>)> {
        let mut cur = self.root.as_deref()?;
        let idx_head = pack_head_u64(idx_key);
        let mut depth = 0usize;
        loop {
            match cur {
                OrderedIndexNode::Leaf(leaf) => {
                    return Some((depth, leaf.search_key_pk(idx_key, pk_bytes)));
                }
                OrderedIndexNode::Internal(internal) => {
                    let ci = internal.upper_bound_key_pk(idx_key, idx_head, pk_bytes);
                    let slot = path.get_mut(depth)?;
                    *slot = ci;
                    depth += 1;
                    cur = internal.children.get(ci)?.as_ref();
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn insert_empty_cold(&mut self, idx_key: &[u8], pk_bytes: &[u8]) {
        self.root = Some(Arc::new(OrderedIndexNode::Leaf(
            OrderedIndexLeaf::from_single_cold(idx_key, pk_bytes),
        )));
        self.total_entries = 1;
        self.height = 1;
    }

    pub fn insert(&mut self, idx_key: &[u8], pk_bytes: &[u8]) {
        if self.root.is_none() {
            self.insert_empty_cold(idx_key, pk_bytes);
            return;
        }
        let mut path = [0usize; MAX_TREE_HEIGHT];
        let Some((depth, Err(insert_pos))) = self.probe_path(idx_key, pk_bytes, &mut path) else {
            return;
        };
        let Some(path_slice) = path.get(..depth) else {
            return;
        };

        let Some(mut cur) = self.root.as_mut() else {
            return;
        };
        for &ci in path_slice {
            let OrderedIndexNode::Internal(internal) = Arc::make_mut(cur) else {
                return;
            };
            let Some(next) = internal.children.get_mut(ci) else {
                return;
            };
            cur = next;
        }
        let OrderedIndexNode::Leaf(leaf) = Arc::make_mut(cur) else {
            return;
        };
        leaf.insert_at(insert_pos, idx_key, pk_bytes);
        self.total_entries += 1;
        if leaf.len() > LEAF_MAX_ENTRIES {
            self.split_leaf_cold(path_slice);
        }
    }

    #[cold]
    #[inline(never)]
    fn split_leaf_cold(&mut self, path: &[usize]) {
        let Some(root) = self.root.as_mut() else {
            return;
        };
        if let Some((sep_key, sep_pk, right_root)) = split_node_cold(root, path) {
            let Some(left_root) = self.root.take() else {
                return;
            };
            let mut arena = Vec::with_capacity(sep_key.len() + sep_pk.len());
            let head = pack_head_u64(&sep_key);
            let slot = append_arena(&mut arena, &sep_key, &sep_pk);
            let new_root = OrderedIndexInternal {
                sep_heads: vec![head],
                sep_slots: vec![slot],
                arena,
                children: vec![left_root, right_root],
                dead_bytes: 0,
            };
            self.root = Some(Arc::new(OrderedIndexNode::Internal(new_root)));
            self.height = self.height.saturating_add(1);
        }
    }

    pub fn remove(&mut self, idx_key: &[u8], pk_bytes: &[u8]) {
        if self.root.is_none() {
            return;
        }
        let mut path = [0usize; MAX_TREE_HEIGHT];
        let Some((depth, Ok(remove_pos))) = self.probe_path(idx_key, pk_bytes, &mut path) else {
            return;
        };
        let Some(path_slice) = path.get(..depth) else {
            return;
        };

        let Some(mut cur) = self.root.as_mut() else {
            return;
        };
        for &ci in path_slice {
            let OrderedIndexNode::Internal(internal) = Arc::make_mut(cur) else {
                return;
            };
            let Some(next) = internal.children.get_mut(ci) else {
                return;
            };
            cur = next;
        }
        let OrderedIndexNode::Leaf(leaf) = Arc::make_mut(cur) else {
            return;
        };
        leaf.remove_at(remove_pos);
        self.total_entries = self.total_entries.saturating_sub(1);
        let leaf_len = leaf.len();
        if depth == 0 {
            if leaf_len == 0 {
                self.root = None;
                self.height = 0;
            }
        } else if leaf_len <= LEAF_MERGE_THRESHOLD {
            self.merge_or_rebalance_cold(path_slice);
        }
    }

    #[cold]
    #[inline(never)]
    fn merge_or_rebalance_cold(&mut self, path: &[usize]) {
        let Some(root) = self.root.as_mut() else {
            return;
        };
        rebalance_path_cold(root, path);
        if let Some(root_arc) = self.root.as_ref()
            && let OrderedIndexNode::Internal(root_int) = root_arc.as_ref()
            && root_int.children.len() == 1
        {
            let sole = Arc::clone(&root_int.children[0]);
            self.root = Some(sole);
            self.height = self.height.saturating_sub(1);
        }
    }

    pub fn scan_range_entries<F>(
        &self,
        lower: &[u8],
        upper: Option<&[u8]>,
        reverse: bool,
        mut visit: F,
    ) where
        F: FnMut(&[u8], &[u8], &[u8]) -> bool,
    {
        let Some(root) = self.root.as_deref() else {
            return;
        };
        if let Some(u) = upper
            && lower >= u
        {
            return;
        }
        let lower_head = pack_head_u64(lower);
        let upper_head = upper.map_or(0, pack_head_u64);
        if !reverse {
            scan_forward_node(root, lower, lower_head, upper, upper_head, true, &mut visit);
        } else {
            scan_reverse_node(root, lower, lower_head, upper, upper_head, true, &mut visit);
        }
    }

    pub fn scan_range_pks<F>(&self, lower: &[u8], upper: Option<&[u8]>, reverse: bool, mut visit: F)
    where
        F: FnMut(&[u8]) -> bool,
    {
        self.scan_range_entries(lower, upper, reverse, |_, _, pk| visit(pk));
    }
}
