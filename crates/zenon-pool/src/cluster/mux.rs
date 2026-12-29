use std::cell::UnsafeCell;
use std::fmt;
use std::marker::PhantomData;
use std::mem::{align_of, offset_of, size_of};
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use zenon_core::AlignedBuf;

use crate::resource::PoolableResource;
use crate::slab::{PageAlignedSlab, SLAB_PAGE_SIZE};

pub const MAX_MUX_CONNS_PER_KEY: usize = 64;
pub const MAX_STREAMS_PER_CONN: u32 = 64;

#[inline(always)]
fn stream_mask_for_cap(max_streams: u32) -> u64 {
    let cap = max_streams.clamp(1, MAX_STREAMS_PER_CONN);
    if cap >= 64 {
        u64::MAX
    } else {
        (1u64 << cap) - 1
    }
}

#[repr(C, align(64))]
pub struct MuxBitmap {
    pub conn_avail_mask: AtomicU64,
    pub conn_present_mask: AtomicU64,
    pub conn_goaway_mask: AtomicU64,
    _pad: [u64; 5],
    pub stream_free_masks: [AtomicU64; MAX_MUX_CONNS_PER_KEY],
}

const _: () = assert!(offset_of!(MuxBitmap, stream_free_masks) == 64);
const _: () = assert!(size_of::<MuxBitmap>() == 64 + 64 * 8);

#[repr(C)]
struct MuxConnSlot<R> {
    resource: UnsafeCell<Option<R>>,
    last_activity_ms: AtomicU64,
    initial_stream_mask: AtomicU64,
}

#[repr(C, align(64))]
struct MuxGroupData<R> {
    bitmap: MuxBitmap,
    slots: [MuxConnSlot<R>; MAX_MUX_CONNS_PER_KEY],
}

pub(crate) struct MuxGroup<R: PoolableResource> {
    buf: AlignedBuf,
    _marker: PhantomData<MuxGroupData<R>>,
}

// SAFETY: `MuxGroup<R>` owns its backing `AlignedBuf` and contained `R` values (`R: Send + Sync`).
unsafe impl<R: PoolableResource> Send for MuxGroup<R> {}
// SAFETY: Slot lifetimes are guarded by `MuxBitmap` atomic masks (`stream_free_masks[c]` pins live guards).
unsafe impl<R: PoolableResource> Sync for MuxGroup<R> {}

impl<R: PoolableResource> Drop for MuxGroup<R> {
    fn drop(&mut self) {
        let ptr = self.buf.as_mut_ptr().cast::<MuxGroupData<R>>();
        // SAFETY: `&mut self` guarantees exclusive ownership of initialized `MuxGroupData<R>`.
        let data = unsafe { &mut *ptr };
        for slot in &mut data.slots {
            if let Some(mut res) = slot.resource.get_mut().take() {
                res.close();
            }
        }
        // SAFETY: `ptr` points to initialized `MuxGroupData<R>` dropped before `self.buf`.
        unsafe {
            std::ptr::drop_in_place(ptr);
        }
    }
}

impl<R: PoolableResource> MuxGroup<R> {
    fn new() -> Arc<Self> {
        assert!(align_of::<MuxGroupData<R>>() <= SLAB_PAGE_SIZE);
        let num_pages = size_of::<MuxGroupData<R>>().div_ceil(SLAB_PAGE_SIZE).max(1);
        let mut buf = AlignedBuf::new_zeroed(num_pages * SLAB_PAGE_SIZE, SLAB_PAGE_SIZE);
        // SAFETY: `buf` is 4096-byte aligned (`>= align_of::<MuxGroupData<R>>()`), large enough, and uniquely owned.
        unsafe {
            let base = buf.as_mut_ptr().cast::<MuxGroupData<R>>();
            std::ptr::addr_of_mut!((*base).bitmap).write(MuxBitmap {
                conn_avail_mask: AtomicU64::new(0),
                conn_present_mask: AtomicU64::new(0),
                conn_goaway_mask: AtomicU64::new(0),
                _pad: [0; 5],
                stream_free_masks: [const { AtomicU64::new(0) }; MAX_MUX_CONNS_PER_KEY],
            });
            let slots_ptr = std::ptr::addr_of_mut!((*base).slots).cast::<MuxConnSlot<R>>();
            for i in 0..MAX_MUX_CONNS_PER_KEY {
                slots_ptr.add(i).write(MuxConnSlot {
                    resource: UnsafeCell::new(None),
                    last_activity_ms: AtomicU64::new(0),
                    initial_stream_mask: AtomicU64::new(0),
                });
            }
        }
        Arc::new(Self {
            buf,
            _marker: PhantomData,
        })
    }

    #[inline(always)]
    fn data(&self) -> &MuxGroupData<R> {
        // SAFETY: `buf` holds initialized `MuxGroupData<R>` for the lifetime of `MuxGroup<R>`.
        unsafe { &*self.buf.as_ptr().cast::<MuxGroupData<R>>() }
    }

    #[inline(always)]
    pub(crate) fn slot_resource(&self, conn_idx: usize) -> &R {
        debug_assert!(conn_idx < MAX_MUX_CONNS_PER_KEY);
        // SAFETY: Caller holds a live `MuxSlotGuard` with bit cleared in `stream_free_masks[conn_idx]`,
        // preventing reclamation or mutation of `slots[conn_idx].resource`.
        unsafe {
            (*self.data().slots[conn_idx].resource.get())
                .as_ref()
                .expect("MuxSlotGuard references empty slot")
        }
    }

    #[inline]
    pub(crate) fn active_streams(&self, conn_idx: usize) -> u32 {
        let data = self.data();
        let init = data.slots[conn_idx]
            .initial_stream_mask
            .load(Ordering::Acquire);
        let free = data.bitmap.stream_free_masks[conn_idx].load(Ordering::Acquire);
        (init & !free).count_ones()
    }

    #[inline]
    pub(crate) fn mark_goaway(&self, conn_idx: usize) {
        let bit = 1u64 << conn_idx;
        let bm = &self.data().bitmap;
        bm.conn_goaway_mask.fetch_or(bit, Ordering::SeqCst);
        bm.conn_avail_mask.fetch_and(!bit, Ordering::SeqCst);
    }

    fn mark_all_goaway(&self) -> usize {
        let bm = &self.data().bitmap;
        let present = bm.conn_present_mask.load(Ordering::Acquire);
        if present == 0 {
            return 0;
        }
        let prev = bm.conn_goaway_mask.fetch_or(present, Ordering::SeqCst);
        bm.conn_avail_mask.fetch_and(!present, Ordering::SeqCst);
        (present & !prev).count_ones() as usize
    }

    #[inline]
    pub(crate) fn release_stream(&self, conn_idx: usize, stream_idx: usize) {
        let data = self.data();
        let stream_bit = 1u64 << stream_idx;
        let prev = data.bitmap.stream_free_masks[conn_idx].fetch_or(stream_bit, Ordering::AcqRel);
        if prev == 0 {
            let conn_bit = 1u64 << conn_idx;
            let goaway = data.bitmap.conn_goaway_mask.load(Ordering::SeqCst);
            let present = data.bitmap.conn_present_mask.load(Ordering::Acquire);
            if (goaway & conn_bit) == 0 && (present & conn_bit) != 0 {
                data.bitmap
                    .conn_avail_mask
                    .fetch_or(conn_bit, Ordering::SeqCst);
                if (data.bitmap.conn_goaway_mask.load(Ordering::SeqCst) & conn_bit) != 0 {
                    data.bitmap
                        .conn_avail_mask
                        .fetch_and(!conn_bit, Ordering::AcqRel);
                }
            }
        }
    }

    fn try_acquire_stream(self: Arc<Self>) -> Option<MuxSlotGuard<R>> {
        let bm = &self.data().bitmap;
        let mut avail = bm.conn_avail_mask.load(Ordering::Acquire)
            & !bm.conn_goaway_mask.load(Ordering::Acquire);

        while avail != 0 {
            let c = avail.trailing_zeros() as usize;
            avail &= avail - 1;
            let c_bit = 1u64 << c;

            let mut free = bm.stream_free_masks[c].load(Ordering::Acquire);
            loop {
                if free == 0 {
                    bm.conn_avail_mask.fetch_and(!c_bit, Ordering::AcqRel);
                    break;
                }
                let s = free.trailing_zeros() as usize;
                let next = free & !(1u64 << s);
                match bm.stream_free_masks[c].compare_exchange_weak(
                    free,
                    next,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        let goaway = (bm.conn_goaway_mask.load(Ordering::Acquire) & c_bit) != 0;
                        let healthy = self.slot_resource(c).is_healthy();
                        if goaway || !healthy {
                            if !healthy {
                                self.mark_goaway(c);
                            }
                            self.release_stream(c, s);
                            break;
                        }
                        if next == 0 {
                            bm.conn_avail_mask.fetch_and(!c_bit, Ordering::AcqRel);
                        }
                        return Some(MuxSlotGuard {
                            group: self,
                            conn_idx: c as u8,
                            stream_idx: s as u8,
                            released: false,
                        });
                    }
                    Err(actual) => free = actual,
                }
            }
        }
        None
    }

    fn insert_conn_under_lock(&self, resource: R, max_streams: u32, now_ms: u64) -> Result<u8, R> {
        if !resource.is_healthy() {
            return Err(resource);
        }
        let data = self.data();
        let bm = &data.bitmap;
        let present = bm.conn_present_mask.load(Ordering::Acquire);
        let free_conns = !present;
        if free_conns == 0 {
            return Err(resource);
        }
        let c = free_conns.trailing_zeros() as usize;
        let c_bit = 1u64 << c;
        let init_mask = stream_mask_for_cap(max_streams);

        // SAFETY: Caller holds `MuxShard` lock and bit `c` is cleared in `conn_present_mask` and `stream_free_masks[c] == 0`.
        unsafe {
            *data.slots[c].resource.get() = Some(resource);
        }
        data.slots[c]
            .last_activity_ms
            .store(now_ms, Ordering::Release);
        data.slots[c]
            .initial_stream_mask
            .store(init_mask, Ordering::Release);
        bm.conn_goaway_mask.fetch_and(!c_bit, Ordering::Release);
        bm.stream_free_masks[c].store(init_mask, Ordering::Release);
        bm.conn_present_mask.fetch_or(c_bit, Ordering::Release);
        bm.conn_avail_mask.fetch_or(c_bit, Ordering::Release);
        Ok(c as u8)
    }

    fn reclaim_draining_under_lock(&self) -> usize {
        let data = self.data();
        let bm = &data.bitmap;
        let mut draining = bm.conn_present_mask.load(Ordering::Acquire)
            & bm.conn_goaway_mask.load(Ordering::Acquire);
        let mut reclaimed = 0usize;

        while draining != 0 {
            let c = draining.trailing_zeros() as usize;
            draining &= draining - 1;
            let c_bit = 1u64 << c;
            let init = data.slots[c].initial_stream_mask.load(Ordering::Acquire);
            if init == 0 {
                continue;
            }
            bm.conn_avail_mask.fetch_and(!c_bit, Ordering::AcqRel);
            if bm.stream_free_masks[c]
                .compare_exchange(init, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                // SAFETY: `CAS(init -> 0)` proved zero active `MuxSlotGuard`s and locked out concurrent acquires;
                // `MuxShard` lock serializes all writers.
                let old = unsafe { (*data.slots[c].resource.get()).take() };
                if let Some(mut res) = old {
                    res.close();
                }
                data.slots[c]
                    .initial_stream_mask
                    .store(0, Ordering::Release);
                bm.conn_goaway_mask.fetch_and(!c_bit, Ordering::Release);
                bm.conn_present_mask.fetch_and(!c_bit, Ordering::Release);
                reclaimed += 1;
            }
        }
        reclaimed
    }

    #[inline]
    fn connection_count(&self) -> usize {
        self.data()
            .bitmap
            .conn_present_mask
            .load(Ordering::Acquire)
            .count_ones() as usize
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.data().bitmap.conn_present_mask.load(Ordering::Acquire) == 0
    }

    fn total_active_streams(&self) -> u32 {
        let mut present = self.data().bitmap.conn_present_mask.load(Ordering::Acquire);
        let mut total = 0u32;
        while present != 0 {
            let c = present.trailing_zeros() as usize;
            present &= present - 1;
            total += self.active_streams(c);
        }
        total
    }
}

pub struct MuxSlotGuard<R: PoolableResource> {
    group: Arc<MuxGroup<R>>,
    pub conn_idx: u8,
    pub stream_idx: u8,
    released: bool,
}

impl<R: PoolableResource> fmt::Debug for MuxSlotGuard<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MuxSlotGuard")
            .field("conn_idx", &self.conn_idx)
            .field("stream_idx", &self.stream_idx)
            .field("active_streams", &self.active_streams())
            .finish()
    }
}

impl<R: PoolableResource> MuxSlotGuard<R> {
    #[inline]
    pub fn active_streams(&self) -> u32 {
        self.group.active_streams(self.conn_idx as usize)
    }

    #[inline]
    pub fn mark_goaway(&self) {
        self.group.mark_goaway(self.conn_idx as usize);
    }

    #[inline]
    pub fn release(mut self) {
        if !self.released {
            self.released = true;
            self.group
                .release_stream(self.conn_idx as usize, self.stream_idx as usize);
        }
    }
}

impl<R: PoolableResource> Deref for MuxSlotGuard<R> {
    type Target = R;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        self.group.slot_resource(self.conn_idx as usize)
    }
}

impl<R: PoolableResource> Drop for MuxSlotGuard<R> {
    #[inline]
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            self.group
                .release_stream(self.conn_idx as usize, self.stream_idx as usize);
        }
    }
}

struct MuxTable<K, R: PoolableResource> {
    keys: PageAlignedSlab<K>,
    groups: PageAlignedSlab<Arc<MuxGroup<R>>>,
}

impl<K: Eq, R: PoolableResource> MuxTable<K, R> {
    fn new() -> Self {
        Self {
            keys: PageAlignedSlab::with_pages(1),
            groups: PageAlignedSlab::with_pages(1),
        }
    }

    #[inline]
    fn get(&self, key: &K) -> Option<&Arc<MuxGroup<R>>> {
        let idx = self.keys.as_slice().iter().position(|k| k == key)?;
        Some(&self.groups.as_slice()[idx])
    }

    #[inline]
    fn get_or_insert(&mut self, key: K) -> &Arc<MuxGroup<R>> {
        if let Some(idx) = self.keys.as_slice().iter().position(|k| k == &key) {
            return &self.groups.as_slice()[idx];
        }
        let idx = self.keys.len();
        self.keys.push(key);
        self.groups.push(MuxGroup::new());
        &self.groups.as_slice()[idx]
    }

    fn retain_non_empty(&mut self) {
        let mut i = 0;
        while i < self.keys.len() {
            if self.groups.as_slice()[i].is_empty() {
                self.keys.swap_remove(i);
                self.groups.swap_remove(i);
            } else {
                i += 1;
            }
        }
    }
}

struct MuxShardGuard<'a, K, R: PoolableResource> {
    lock: &'a AtomicU8,
    table: &'a mut MuxTable<K, R>,
}

impl<K, R: PoolableResource> Deref for MuxShardGuard<'_, K, R> {
    type Target = MuxTable<K, R>;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        self.table
    }
}

impl<K, R: PoolableResource> DerefMut for MuxShardGuard<'_, K, R> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.table
    }
}

impl<K, R: PoolableResource> Drop for MuxShardGuard<'_, K, R> {
    #[inline(always)]
    fn drop(&mut self) {
        self.lock.store(0, Ordering::Release);
    }
}

#[repr(align(64))]
struct MuxShard<K, R: PoolableResource> {
    lock_state: AtomicU8,
    table: UnsafeCell<MuxTable<K, R>>,
}

// SAFETY: `MuxShard<K, R>` owns `MuxTable<K, R>`, which is `Send` when `K: Send, R: PoolableResource`.
unsafe impl<K: Send, R: PoolableResource> Send for MuxShard<K, R> {}
// SAFETY: All access to `table` is serialized by `lock_state` Acquire/Release spinlock.
unsafe impl<K: Send, R: PoolableResource> Sync for MuxShard<K, R> {}

impl<K: Eq, R: PoolableResource> MuxShard<K, R> {
    fn new() -> Self {
        Self {
            lock_state: AtomicU8::new(0),
            table: UnsafeCell::new(MuxTable::new()),
        }
    }

    #[inline]
    fn lock(&self) -> MuxShardGuard<'_, K, R> {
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
        MuxShardGuard {
            lock: &self.lock_state,
            // SAFETY: `lock_state` CAS `0 -> 1` with Acquire ordering grants exclusive access until guard drop.
            table: unsafe { &mut *self.table.get() },
        }
    }
}

pub struct MultiplexedPool<K, R>
where
    K: Eq + Clone,
    R: PoolableResource,
{
    shards: Box<[MuxShard<K, R>]>,
    mask: usize,
}

impl<K, R> MultiplexedPool<K, R>
where
    K: Eq + Clone,
    R: PoolableResource,
{
    pub fn new(shard_count: usize) -> Self {
        let count = shard_count.max(1).next_power_of_two();
        let mut shards = Vec::with_capacity(count);
        for _ in 0..count {
            shards.push(MuxShard::new());
        }
        Self {
            shards: shards.into_boxed_slice(),
            mask: count - 1,
        }
    }

    #[inline(always)]
    pub fn shard_count(&self) -> usize {
        self.shards.len()
    }

    #[inline(always)]
    fn shard(&self, lane: usize) -> &MuxShard<K, R> {
        // SAFETY: `self.shards.len() == self.mask + 1` (power of two).
        unsafe { self.shards.get_unchecked(lane & self.mask) }
    }

    #[inline(never)]
    pub fn try_acquire_stream(&self, lane: usize, key: &K) -> Option<MuxSlotGuard<R>> {
        let group = {
            let guard = self.shard(lane).lock();
            Arc::clone(guard.get(key)?)
        };
        group.try_acquire_stream()
    }

    pub fn register_conn(
        &self,
        lane: usize,
        key: K,
        resource: R,
        max_streams: u32,
        now_ms: u64,
    ) -> Result<u8, R> {
        let mut guard = self.shard(lane).lock();
        let group = Arc::clone(guard.get_or_insert(key));
        match group.insert_conn_under_lock(resource, max_streams, now_ms) {
            Ok(idx) => Ok(idx),
            Err(res) => {
                if group.reclaim_draining_under_lock() > 0 {
                    group.insert_conn_under_lock(res, max_streams, now_ms)
                } else {
                    Err(res)
                }
            }
        }
    }

    #[inline]
    pub fn release_stream(&self, guard: MuxSlotGuard<R>) {
        guard.release();
    }

    pub fn mark_goaway_by_predicate<F>(&self, predicate: F) -> usize
    where
        F: Fn(&K) -> bool,
    {
        let mut marked = 0usize;
        for shard in self.shards.iter() {
            let guard = shard.lock();
            for i in 0..guard.keys.len() {
                if predicate(&guard.keys.as_slice()[i]) {
                    marked += guard.groups.as_slice()[i].mark_all_goaway();
                }
            }
        }
        marked
    }

    pub fn reclaim_draining_lane(&self, lane: usize) -> usize {
        let mut guard = self.shard(lane).lock();
        let mut reclaimed = 0usize;
        for group in guard.groups.as_slice() {
            reclaimed += group.reclaim_draining_under_lock();
        }
        guard.retain_non_empty();
        reclaimed
    }

    pub fn reclaim_draining(&self) -> usize {
        let mut reclaimed = 0usize;
        for shard in self.shards.iter() {
            let mut guard = shard.lock();
            for group in guard.groups.as_slice() {
                reclaimed += group.reclaim_draining_under_lock();
            }
            guard.retain_non_empty();
        }
        reclaimed
    }

    pub fn connection_count(&self, key: &K) -> usize {
        let mut total = 0usize;
        for shard in self.shards.iter() {
            let guard = shard.lock();
            if let Some(group) = guard.get(key) {
                total += group.connection_count();
            }
        }
        total
    }

    pub fn total_connections(&self) -> usize {
        let mut total = 0usize;
        for shard in self.shards.iter() {
            let guard = shard.lock();
            for group in guard.groups.as_slice() {
                total += group.connection_count();
            }
        }
        total
    }

    pub fn total_active_streams(&self) -> u32 {
        let mut total = 0u32;
        for shard in self.shards.iter() {
            let guard = shard.lock();
            for group in guard.groups.as_slice() {
                total += group.total_active_streams();
            }
        }
        total
    }

    pub fn goaway_mask_for_key(&self, lane: usize, key: &K) -> u64 {
        let guard = self.shard(lane).lock();
        guard.get(key).map_or(0, |g| {
            g.data().bitmap.conn_goaway_mask.load(Ordering::Acquire)
        })
    }

    pub fn avail_mask_for_key(&self, lane: usize, key: &K) -> u64 {
        let guard = self.shard(lane).lock();
        guard.get(key).map_or(0, |g| {
            g.data().bitmap.conn_avail_mask.load(Ordering::Acquire)
        })
    }
}
