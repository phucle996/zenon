pub mod lease;

pub use lease::{PeerStreamLease, TxLease};
pub(crate) use lease::TenantPermit;

use std::cell::{Cell, UnsafeCell};
use std::marker::PhantomData;
use std::mem::{align_of, size_of};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use zenon_core::AlignedBuf;

use crate::cluster::ZenonPoolKey;
use crate::resource::PoolableResource;
use crate::slab::{PageAlignedSlab, SLAB_PAGE_SIZE};

pub const MAX_CONNS_PER_BUCKET: usize = 64;

thread_local! {
    static THREAD_LANE: Cell<usize> = const { Cell::new(0) };
}

#[inline(always)]
pub fn current_thread_lane() -> usize {
    THREAD_LANE.with(Cell::get)
}

#[inline(always)]
pub fn set_current_thread_lane(lane: usize) {
    THREAD_LANE.with(|slot| slot.set(lane));
}

#[repr(align(64))]
#[derive(Debug, Default)]
pub struct LaneMetrics {
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub releases: AtomicU64,
    pub evictions: AtomicU64,
    pub poisoned_drops: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LaneMetricsSnapshot {
    pub hits: u64,
    pub misses: u64,
    pub releases: u64,
    pub evictions: u64,
    pub poisoned_drops: u64,
}

impl LaneMetrics {
    #[inline]
    pub fn snapshot(&self) -> LaneMetricsSnapshot {
        LaneMetricsSnapshot {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            releases: self.releases.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            poisoned_drops: self.poisoned_drops.load(Ordering::Relaxed),
        }
    }
}

struct ConnBlock<R> {
    slots: [Option<R>; MAX_CONNS_PER_BUCKET],
}

struct SubPoolPage<R> {
    buf: AlignedBuf,
    _marker: PhantomData<ConnBlock<R>>,
}

// SAFETY: `SubPoolPage<R>` uniquely owns its backing `AlignedBuf` and initialized `ConnBlock<R>`.
unsafe impl<R: Send> Send for SubPoolPage<R> {}
// SAFETY: Shared references never mutate the backing `AlignedBuf` without external synchronization.
unsafe impl<R: Sync> Sync for SubPoolPage<R> {}

impl<R> SubPoolPage<R> {
    fn new() -> Self {
        assert!(align_of::<ConnBlock<R>>() <= SLAB_PAGE_SIZE);
        let num_pages = size_of::<ConnBlock<R>>().div_ceil(SLAB_PAGE_SIZE).max(1);
        let mut buf = AlignedBuf::new_zeroed(num_pages * SLAB_PAGE_SIZE, SLAB_PAGE_SIZE);
        // SAFETY: `buf` is 4096-byte aligned (`>= align_of::<ConnBlock<R>>()`), large enough, and uniquely owned.
        unsafe {
            let base = buf.as_mut_ptr().cast::<ConnBlock<R>>();
            let slots_ptr = std::ptr::addr_of_mut!((*base).slots).cast::<Option<R>>();
            for i in 0..MAX_CONNS_PER_BUCKET {
                slots_ptr.add(i).write(None);
            }
        }
        Self {
            buf,
            _marker: PhantomData,
        }
    }

    #[inline(always)]
    fn slots_mut(&mut self) -> &mut [Option<R>; MAX_CONNS_PER_BUCKET] {
        // SAFETY: `&mut self` guarantees exclusive access to the initialized `ConnBlock<R>`.
        unsafe { &mut (*self.buf.as_mut_ptr().cast::<ConnBlock<R>>()).slots }
    }
}

impl<R> Drop for SubPoolPage<R> {
    fn drop(&mut self) {
        // SAFETY: `buf` holds an initialized `ConnBlock<R>` owned exclusively until `buf` drops.
        unsafe {
            std::ptr::drop_in_place(self.buf.as_mut_ptr().cast::<ConnBlock<R>>());
        }
    }
}

struct KeyBucket<R> {
    ready_mask: u64,
    draining: bool,
    max_idle: u8,
    page: Option<SubPoolPage<R>>,
}

struct CoreTable<K, R> {
    keys: PageAlignedSlab<K>,
    buckets: PageAlignedSlab<KeyBucket<R>>,
    total_idle: usize,
    default_max_idle: u8,
}

impl<K: Eq, R: PoolableResource> CoreTable<K, R> {
    fn new(default_max_idle: usize) -> Self {
        Self {
            keys: PageAlignedSlab::with_pages(1),
            buckets: PageAlignedSlab::with_pages(1),
            total_idle: 0,
            default_max_idle: default_max_idle.clamp(1, MAX_CONNS_PER_BUCKET) as u8,
        }
    }

    #[inline]
    fn find_index(&self, key: &K) -> Option<usize> {
        self.keys.as_slice().iter().position(|k| k == key)
    }

    #[inline]
    fn ensure_bucket(&mut self, key: K) -> usize {
        if let Some(idx) = self.find_index(&key) {
            return idx;
        }
        let idx = self.keys.len();
        self.keys.push(key);
        self.buckets.push(KeyBucket {
            ready_mask: 0,
            draining: false,
            max_idle: self.default_max_idle,
            page: None,
        });
        idx
    }

    fn drain_bucket(&mut self, bucket_idx: usize, mark_draining: bool) -> usize {
        let bucket = &mut self.buckets.as_mut_slice()[bucket_idx];
        if mark_draining {
            bucket.draining = true;
        }
        let mut mask = bucket.ready_mask;
        if mask == 0 {
            return 0;
        }
        bucket.ready_mask = 0;
        let drained = mask.count_ones() as usize;
        self.total_idle -= drained;
        if let Some(page) = bucket.page.as_mut() {
            let slots = page.slots_mut();
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                if let Some(mut res) = slots[idx].take() {
                    res.close();
                }
            }
        }
        drained
    }

    fn push_warm(&mut self, key: K, mut resource: R) -> (bool, bool) {
        let bucket_idx = self.ensure_bucket(key);
        let bucket = &mut self.buckets.as_mut_slice()[bucket_idx];
        if bucket.draining {
            resource.close();
            return (false, true);
        }
        let slots = bucket.page.get_or_insert_with(SubPoolPage::new).slots_mut();

        let mut evicted_oldest = false;
        if bucket.ready_mask.count_ones() as u8 >= bucket.max_idle && bucket.ready_mask != 0 {
            let mut m = bucket.ready_mask;
            let mut evict_idx = m.trailing_zeros() as usize;
            let mut oldest_ms = slots[evict_idx]
                .as_ref()
                .map_or(u64::MAX, PoolableResource::last_used_at_ms);
            m &= m - 1;
            while m != 0 {
                let idx = m.trailing_zeros() as usize;
                m &= m - 1;
                if let Some(res) = slots[idx].as_ref()
                    && res.last_used_at_ms() < oldest_ms
                {
                    oldest_ms = res.last_used_at_ms();
                    evict_idx = idx;
                }
            }
            bucket.ready_mask &= !(1u64 << evict_idx);
            self.total_idle -= 1;
            if let Some(mut oldest) = slots[evict_idx].take() {
                oldest.close();
            }
            evicted_oldest = true;
        }

        let free_mask = !bucket.ready_mask;
        debug_assert!(free_mask != 0);
        let slot_idx = free_mask.trailing_zeros() as usize;
        slots[slot_idx] = Some(resource);
        bucket.ready_mask |= 1u64 << slot_idx;
        self.total_idle += 1;
        (true, evicted_oldest)
    }

    fn pop_ready(
        &mut self,
        key: &K,
        now_ms: u64,
        idle_timeout_ms: u64,
        max_lifetime_ms: u64,
    ) -> (Option<R>, u64) {
        let Some(bucket_idx) = self.find_index(key) else {
            return (None, 0);
        };
        let bucket = &mut self.buckets.as_mut_slice()[bucket_idx];
        if bucket.draining || bucket.ready_mask == 0 {
            return (None, 0);
        }
        let Some(page) = bucket.page.as_mut() else {
            return (None, 0);
        };
        let slots = page.slots_mut();
        let mut evicted = 0u64;

        while bucket.ready_mask != 0 {
            let idx = bucket.ready_mask.trailing_zeros() as usize;
            bucket.ready_mask &= !(1u64 << idx);
            self.total_idle -= 1;
            let Some(mut resource) = slots[idx].take() else {
                continue;
            };
            let idle_ok = now_ms.saturating_sub(resource.last_used_at_ms()) <= idle_timeout_ms;
            let life_ok = now_ms.saturating_sub(resource.created_at_ms()) <= max_lifetime_ms;
            if idle_ok && life_ok && resource.is_healthy() && resource.is_tx_clean() {
                resource.touch_at_ms(now_ms);
                return (Some(resource), evicted);
            }
            resource.close();
            evicted += 1;
        }

        (None, evicted)
    }

    fn sweep_idle(&mut self, now_ms: u64, idle_timeout_ms: u64, max_lifetime_ms: u64) -> usize {
        let mut evicted = 0usize;
        for bucket in self.buckets.as_mut_slice() {
            if bucket.ready_mask == 0 {
                continue;
            }
            let Some(page) = bucket.page.as_mut() else {
                continue;
            };
            let slots = page.slots_mut();
            let mut mask = bucket.ready_mask;
            while mask != 0 {
                let idx = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let keep = if bucket.draining {
                    false
                } else if let Some(res) = slots[idx].as_ref() {
                    let idle_ok = now_ms.saturating_sub(res.last_used_at_ms()) <= idle_timeout_ms;
                    let life_ok = now_ms.saturating_sub(res.created_at_ms()) <= max_lifetime_ms;
                    idle_ok && life_ok && res.is_healthy() && res.is_tx_clean()
                } else {
                    false
                };
                if !keep {
                    bucket.ready_mask &= !(1u64 << idx);
                    self.total_idle -= 1;
                    if let Some(mut dead) = slots[idx].take() {
                        dead.close();
                    }
                    evicted += 1;
                }
            }
        }
        evicted
    }

    fn drain_matching<F>(&mut self, mut predicate: F, mark_draining: bool) -> usize
    where
        F: FnMut(&K) -> bool,
    {
        let mut drained = 0usize;
        for i in 0..self.keys.len() {
            if predicate(&self.keys.as_slice()[i]) {
                drained += self.drain_bucket(i, mark_draining);
            }
        }
        drained
    }

    fn prewarm_deficit(&self, key: &K, target_warm: usize) -> usize {
        let capped = target_warm.min(self.default_max_idle as usize);
        let Some(idx) = self.find_index(key) else {
            return capped;
        };
        let bucket = &self.buckets.as_slice()[idx];
        if bucket.draining {
            return 0;
        }
        let target = target_warm.min(bucket.max_idle as usize);
        target.saturating_sub(bucket.ready_mask.count_ones() as usize)
    }

    fn idle_for_key(&self, key: &K) -> usize {
        self.find_index(key).map_or(0, |idx| {
            self.buckets.as_slice()[idx].ready_mask.count_ones() as usize
        })
    }

    fn is_draining(&self, key: &K) -> bool {
        self.find_index(key)
            .is_some_and(|idx| self.buckets.as_slice()[idx].draining)
    }
}

struct CoreLaneGuard<'a, K, R> {
    lock: &'a AtomicU8,
    table: &'a mut CoreTable<K, R>,
}

impl<K, R> Deref for CoreLaneGuard<'_, K, R> {
    type Target = CoreTable<K, R>;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        self.table
    }
}

impl<K, R> DerefMut for CoreLaneGuard<'_, K, R> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.table
    }
}

impl<K, R> Drop for CoreLaneGuard<'_, K, R> {
    #[inline(always)]
    fn drop(&mut self) {
        self.lock.store(0, Ordering::Release);
    }
}

#[repr(align(64))]
pub struct CoreLane<K, R> {
    lock_state: AtomicU8,
    table: UnsafeCell<CoreTable<K, R>>,
    pub metrics: LaneMetrics,
}

// SAFETY: `CoreLane<K, R>` owns `CoreTable<K, R>`, which is `Send` when `K: Send, R: Send`.
unsafe impl<K: Send, R: Send> Send for CoreLane<K, R> {}
// SAFETY: All table access is serialized by the `lock_state` Acquire/Release spinlock.
unsafe impl<K: Send, R: Send> Sync for CoreLane<K, R> {}

impl<K: Eq, R: PoolableResource> CoreLane<K, R> {
    pub fn new(max_idle_per_key: usize) -> Self {
        Self {
            lock_state: AtomicU8::new(0),
            table: UnsafeCell::new(CoreTable::new(max_idle_per_key)),
            metrics: LaneMetrics::default(),
        }
    }

    #[inline]
    fn lock(&self) -> CoreLaneGuard<'_, K, R> {
        let mut spins = 0u32;
        while self
            .lock_state
            .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spins = spins.wrapping_add(1);
            if spins & 0x3F == 0 {
                std::thread::yield_now();
            } else {
                std::hint::spin_loop();
            }
        }
        CoreLaneGuard {
            lock: &self.lock_state,
            // SAFETY: `lock_state` CAS `0 -> 1` with Acquire ordering grants exclusive access until guard drop.
            table: unsafe { &mut *self.table.get() },
        }
    }

    #[inline]
    pub fn metrics_snapshot(&self) -> LaneMetricsSnapshot {
        self.metrics.snapshot()
    }

    #[inline]
    pub fn total_idle(&self) -> usize {
        self.lock().total_idle
    }
}

pub struct CorePool<K, R> {
    lanes: Box<[CoreLane<K, R>]>,
    mask: usize,
    max_idle_per_key: usize,
}

impl<K: Eq, R: PoolableResource> CorePool<K, R> {
    pub fn new(lane_count: usize, max_idle_per_key: usize) -> Self {
        let count = lane_count.max(1).next_power_of_two();
        let capped_idle = max_idle_per_key.clamp(1, MAX_CONNS_PER_BUCKET);
        let mut lanes = Vec::with_capacity(count);
        for _ in 0..count {
            lanes.push(CoreLane::new(capped_idle));
        }
        Self {
            lanes: lanes.into_boxed_slice(),
            mask: count - 1,
            max_idle_per_key: capped_idle,
        }
    }

    #[inline(always)]
    pub fn lane_count(&self) -> usize {
        self.lanes.len()
    }

    #[inline(always)]
    pub fn lane(&self, lane: usize) -> &CoreLane<K, R> {
        // SAFETY: `self.lanes.len() == self.mask + 1` (power of two).
        unsafe { self.lanes.get_unchecked(lane & self.mask) }
    }

    #[inline(always)]
    pub fn all_lanes(&self) -> &[CoreLane<K, R>] {
        &self.lanes
    }

    #[inline(always)]
    pub fn max_idle_per_key(&self) -> usize {
        self.max_idle_per_key
    }

    pub fn ensure_bucket(&self, lane: usize, key: K) {
        self.lane(lane).lock().ensure_bucket(key);
    }

    #[inline(never)]
    pub fn try_acquire(
        &self,
        lane: usize,
        key: &K,
        now_ms: u64,
        idle_timeout_ms: u64,
        max_lifetime_ms: u64,
    ) -> Option<R> {
        let core_lane = self.lane(lane);
        let mut guard = core_lane.lock();
        let (candidate, evicted) = guard.pop_ready(key, now_ms, idle_timeout_ms, max_lifetime_ms);
        if evicted > 0 {
            let cur = core_lane.metrics.evictions.load(Ordering::Relaxed);
            core_lane
                .metrics
                .evictions
                .store(cur.wrapping_add(evicted), Ordering::Relaxed);
        }
        if candidate.is_some() {
            let cur = core_lane.metrics.hits.load(Ordering::Relaxed);
            core_lane
                .metrics
                .hits
                .store(cur.wrapping_add(1), Ordering::Relaxed);
        } else {
            let cur = core_lane.metrics.misses.load(Ordering::Relaxed);
            core_lane
                .metrics
                .misses
                .store(cur.wrapping_add(1), Ordering::Relaxed);
        }
        drop(guard);
        candidate
    }

    pub fn release_to_lane(&self, lane: usize, key: K, mut resource: R) -> bool {
        let core_lane = self.lane(lane);
        if !resource.is_healthy() || !resource.is_tx_clean() {
            resource.close();
            core_lane
                .metrics
                .poisoned_drops
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let (stored, evicted) = core_lane.lock().push_warm(key, resource);
        if evicted {
            core_lane.metrics.evictions.fetch_add(1, Ordering::Relaxed);
        }
        if stored {
            core_lane.metrics.releases.fetch_add(1, Ordering::Relaxed);
        }
        stored
    }

    #[inline]
    pub fn record_poisoned_drop(&self, lane: usize) {
        self.lane(lane)
            .metrics
            .poisoned_drops
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn mark_goaway_matching<F>(&self, predicate: F) -> usize
    where
        F: Fn(&K) -> bool,
    {
        let mut total = 0usize;
        for core_lane in self.lanes.iter() {
            let drained = core_lane.lock().drain_matching(&predicate, true);
            if drained > 0 {
                core_lane
                    .metrics
                    .evictions
                    .fetch_add(drained as u64, Ordering::Relaxed);
                total += drained;
            }
        }
        total
    }

    pub fn poison_matching<F>(&self, predicate: F) -> usize
    where
        F: Fn(&K) -> bool,
    {
        let mut total = 0usize;
        for core_lane in self.lanes.iter() {
            let drained = core_lane.lock().drain_matching(&predicate, false);
            if drained > 0 {
                core_lane
                    .metrics
                    .poisoned_drops
                    .fetch_add(drained as u64, Ordering::Relaxed);
                total += drained;
            }
        }
        total
    }

    pub fn sweep_idle(
        &self,
        lane: usize,
        now_ms: u64,
        idle_timeout_ms: u64,
        max_lifetime_ms: u64,
    ) -> usize {
        let core_lane = self.lane(lane);
        let evicted = core_lane
            .lock()
            .sweep_idle(now_ms, idle_timeout_ms, max_lifetime_ms);
        if evicted > 0 {
            core_lane
                .metrics
                .evictions
                .fetch_add(evicted as u64, Ordering::Relaxed);
        }
        evicted
    }

    pub fn prewarm_deficit(&self, lane: usize, key: &K, target_warm: usize) -> usize {
        self.lane(lane).lock().prewarm_deficit(key, target_warm)
    }

    pub fn idle_for_key(&self, lane: usize, key: &K) -> usize {
        self.lane(lane).lock().idle_for_key(key)
    }

    pub fn is_bucket_draining(&self, lane: usize, key: &K) -> bool {
        self.lane(lane).lock().is_draining(key)
    }

    pub fn total_idle(&self) -> usize {
        let mut total = 0usize;
        for core_lane in self.lanes.iter() {
            total += core_lane.total_idle();
        }
        total
    }
}

impl<R: PoolableResource> CorePool<ZenonPoolKey, R> {
    pub fn mark_goaway_for_node(&self, node_id: u32) -> usize {
        self.mark_goaway_matching(|k| k.node_id == node_id)
    }
}
