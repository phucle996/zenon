pub(crate) mod lut;
pub(crate) mod owner;
pub(crate) mod pool;

use zenon_core::{NamespaceId, RowLockMode};

use crate::advisory::{AdvisoryTable, ProducerTable};
use crate::row::RowTable;
use crate::WaiterId;

use self::lut::Lut;
use self::pool::{HolderPool, WaiterPool};

pub(crate) const NONE_IDX: u32 = u32::MAX;
pub(crate) const FIB_64: u64 = 0x9E37_79B9_7F4A_7C15;

pub(crate) const WAITER_IDX_MASK: u64 = (1u64 << 20) - 1;
pub(crate) const REGION_IDX_MASK: u64 = (1u64 << 18) - 1;
pub(crate) const WAITER_GEN_MASK: u32 = (1u32 << 26) - 1;

pub(crate) const ROW_LUT_INIT_CAP: usize = 256;
pub(crate) const ADV_LUT_INIT_CAP: usize = 64;
pub(crate) const HOLDER_POOL_INIT_CAP: usize = 32;
pub(crate) const WAITER_POOL_INIT_CAP: usize = 32;

#[inline(always)]
pub(crate) const fn mix_u64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline(always)]
pub(crate) const fn mix_advisory_key(key: u64) -> u64 {
    let m = key.wrapping_mul(FIB_64);
    m ^ (m >> 32)
}

#[inline(always)]
pub(crate) fn pack_pk_u128(pk: &[u8]) -> u128 {
    match pk.len() {
        8 => {
            let mut b = [0u8; 8];
            b.copy_from_slice(pk);
            u64::from_le_bytes(b) as u128
        }
        16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(pk);
            u128::from_le_bytes(b)
        }
        4 => {
            let mut b = [0u8; 4];
            b.copy_from_slice(pk);
            u32::from_le_bytes(b) as u128
        }
        _ => pack_pk_u128_var_cold(pk),
    }
}

#[cold]
#[inline(never)]
fn pack_pk_u128_var_cold(pk: &[u8]) -> u128 {
    let mut b = [0u8; 16];
    let n = pk.len().min(16);
    b[..n].copy_from_slice(&pk[..n]);
    u128::from_le_bytes(b)
}

#[inline(always)]
pub(crate) const fn mix_row_inline(table_id: u32, pk_len: u16, pk: u128) -> u64 {
    let lo = pk as u64;
    let hi = (pk >> 64) as u64;
    let meta = (table_id as u64) | ((pk_len as u64) << 32);
    mix_u64(lo ^ hi.wrapping_mul(FIB_64) ^ meta.wrapping_mul(0x517C_C1B7_2722_0A95))
}

#[inline]
pub(crate) fn mix_row_bytes(table_id: u32, pk: &[u8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64 ^ (table_id as u64).wrapping_mul(FIB_64);
    for &b in pk {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    mix_u64(h)
}

#[inline(always)]
pub(crate) const fn pack_waiter_id(region_idx: u32, waiter_idx: u32, epoch: u32) -> WaiterId {
    let g = ((epoch & WAITER_GEN_MASK) as u64) << 38;
    let r = ((region_idx as u64) & REGION_IDX_MASK) << 20;
    let w = (waiter_idx as u64) & WAITER_IDX_MASK;
    WaiterId(g | r | w)
}

#[inline(always)]
pub(crate) const fn unpack_waiter_id(id: WaiterId) -> (u32, u32, u32) {
    let raw = id.0;
    let waiter_idx = (raw & WAITER_IDX_MASK) as u32;
    let region_idx = ((raw >> 20) & REGION_IDX_MASK) as u32;
    let epoch = (raw >> 38) as u32;
    (region_idx, waiter_idx, epoch)
}

#[inline(always)]
pub(crate) const fn mode_from_u8(raw: u8) -> RowLockMode {
    if raw == RowLockMode::Exclusive as u8 {
        RowLockMode::Exclusive
    } else {
        RowLockMode::Shared
    }
}

pub(crate) struct NsLockRegion {
    pub(crate) ns_id: NamespaceId,
    pub(crate) row: RowTable,
    pub(crate) advisory: AdvisoryTable,
    pub(crate) holders: HolderPool,
    pub(crate) waiters: WaiterPool,
    pub(crate) producers: ProducerTable,
}

impl NsLockRegion {
    pub(crate) fn new(ns_id: NamespaceId) -> Self {
        Self {
            ns_id,
            row: RowTable::with_capacity(ROW_LUT_INIT_CAP),
            advisory: AdvisoryTable::with_capacity(ADV_LUT_INIT_CAP),
            holders: HolderPool::with_capacity(HOLDER_POOL_INIT_CAP),
            waiters: WaiterPool::with_capacity(WAITER_POOL_INIT_CAP),
            producers: ProducerTable::new(),
        }
    }

    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        self.row.live() == 0 && self.advisory.live() == 0
    }

    #[inline(always)]
    pub(crate) fn maybe_reset_pools(&mut self) {
        if self.is_empty() {
            self.holders.reset_if_empty(HOLDER_POOL_INIT_CAP);
            self.waiters.reset_if_empty(WAITER_POOL_INIT_CAP);
        }
    }
}

pub(crate) struct NsDir {
    lut: Lut,
    regions: Vec<Option<Box<NsLockRegion>>>,
    free_head: Vec<u32>,
}

impl NsDir {
    pub(crate) fn new() -> Self {
        Self {
            lut: Lut::with_capacity(16),
            regions: Vec::with_capacity(16),
            free_head: Vec::new(),
        }
    }

    #[inline(always)]
    pub(crate) fn active_count(&self) -> usize {
        self.lut.live() as usize
    }

    #[inline(always)]
    pub(crate) fn lookup(&self, ns_id: NamespaceId) -> Option<u32> {
        if self.lut.live() == 0 {
            return None;
        }
        let h = mix_u64(ns_id.0 as u64);
        self.lut.find(h, |idx| {
            self.regions[idx as usize]
                .as_ref()
                .is_some_and(|r| r.ns_id == ns_id)
        })
    }

    #[inline(always)]
    pub(crate) fn get(&self, region_idx: u32) -> Option<&NsLockRegion> {
        self.regions.get(region_idx as usize)?.as_deref()
    }

    #[inline(always)]
    pub(crate) fn get_mut(&mut self, region_idx: u32) -> Option<&mut NsLockRegion> {
        self.regions.get_mut(region_idx as usize)?.as_deref_mut()
    }

    #[inline(always)]
    pub(crate) fn ensure_mut(&mut self, ns_id: NamespaceId) -> (u32, &mut NsLockRegion) {
        let idx = self.ensure(ns_id);
        let reg = match self.regions[idx as usize].as_deref_mut() {
            Some(r) => r,
            None => unreachable!(),
        };
        (idx, reg)
    }

    #[inline(always)]
    pub(crate) fn ensure(&mut self, ns_id: NamespaceId) -> u32 {
        if let Some(idx) = self.lookup(ns_id) {
            return idx;
        }
        self.alloc_region_cold(ns_id)
    }

    #[cold]
    #[inline(never)]
    fn alloc_region_cold(&mut self, ns_id: NamespaceId) -> u32 {
        if self.lut.needs_rehash() {
            let regions = &self.regions;
            self.lut.rehash(|emit| {
                for (i, slot) in regions.iter().enumerate() {
                    if let Some(r) = slot.as_deref() {
                        emit(mix_u64(r.ns_id.0 as u64), i as u32);
                    }
                }
            });
        }
        let region = Box::new(NsLockRegion::new(ns_id));
        let idx = if let Some(free_idx) = self.free_head.pop() {
            self.regions[free_idx as usize] = Some(region);
            free_idx
        } else {
            let idx = self.regions.len() as u32;
            debug_assert!((idx as u64) <= REGION_IDX_MASK);
            self.regions.push(Some(region));
            idx
        };
        self.lut.insert_unique(mix_u64(ns_id.0 as u64), idx);
        idx
    }

    pub(crate) fn remove(&mut self, ns_id: NamespaceId) -> Option<(u32, Box<NsLockRegion>)> {
        let idx = self.lookup(ns_id)?;
        self.lut.remove_slot(mix_u64(ns_id.0 as u64), idx);
        let region = self.regions[idx as usize].take()?;
        self.free_head.push(idx);
        Some((idx, region))
    }

    #[inline(always)]
    pub(crate) fn iter_live(&self) -> impl Iterator<Item = (u32, &NsLockRegion)> {
        self.regions
            .iter()
            .enumerate()
            .filter_map(|(i, r)| r.as_deref().map(|reg| (i as u32, reg)))
    }

    #[inline(always)]
    pub(crate) fn len(&self) -> usize {
        self.regions.len()
    }
}
