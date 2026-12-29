use std::cell::UnsafeCell;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicUsize, Ordering};

const _: () = assert!(std::mem::size_of::<ProducerLine>() == 64);
const _: () = assert!(std::mem::align_of::<ProducerLine>() == 64);
const _: () = assert!(std::mem::size_of::<ConsumerLine>() == 64);
const _: () = assert!(std::mem::align_of::<ConsumerLine>() == 64);

#[repr(align(64))]
#[derive(Debug, Default)]
pub struct CachePadded<T>(pub T);

#[repr(C, align(64))]
struct ProducerLine {
    tail: AtomicUsize,
    cached_head: AtomicUsize,
}

#[repr(C, align(64))]
struct ConsumerLine {
    head: AtomicUsize,
    cached_tail: AtomicUsize,
}

pub struct SpscRing<T> {
    mask: usize,
    buf: Box<[UnsafeCell<MaybeUninit<T>>]>,
    prod: ProducerLine,
    cons: ConsumerLine,
}

// SAFETY: SpscRing transfers ownership of T across threads under single-producer single-consumer
// Acquire/Release ordering on head/tail indices.
unsafe impl<T: Send> Send for SpscRing<T> {}
// SAFETY: Producer exclusively mutates `prod` and slots at `tail`; consumer exclusively mutates
// `cons` and slots at `head`, synchronized via Acquire/Release on `prod.tail` and `cons.head`.
unsafe impl<T: Send> Sync for SpscRing<T> {}

impl<T> SpscRing<T> {
    pub fn with_capacity(min_cap: usize) -> Self {
        let cap = min_cap.max(2).next_power_of_two();
        let mut vec = Vec::with_capacity(cap);
        for _ in 0..cap {
            vec.push(UnsafeCell::new(MaybeUninit::uninit()));
        }
        Self {
            mask: cap - 1,
            buf: vec.into_boxed_slice(),
            prod: ProducerLine {
                tail: AtomicUsize::new(0),
                cached_head: AtomicUsize::new(0),
            },
            cons: ConsumerLine {
                head: AtomicUsize::new(0),
                cached_tail: AtomicUsize::new(0),
            },
        }
    }

    #[inline(always)]
    pub fn capacity(&self) -> usize {
        self.mask + 1
    }

    #[inline(always)]
    pub fn try_push(&self, val: T) -> Result<(), T> {
        let tail = self.prod.tail.load(Ordering::Relaxed);
        let cap = self.capacity();
        let cached_head = self.prod.cached_head.load(Ordering::Relaxed);
        if tail.wrapping_sub(cached_head) >= cap {
            let head = self.cons.head.load(Ordering::Acquire);
            self.prod.cached_head.store(head, Ordering::Relaxed);
            if tail.wrapping_sub(head) >= cap {
                return Err(val);
            }
        }
        // SAFETY: `self.buf.len() == self.mask + 1` (power of two), so `tail & self.mask < self.buf.len()`.
        let slot = unsafe { self.buf.get_unchecked(tail & self.mask) };
        // SAFETY: Producer exclusively owns slot at `tail` until `prod.tail` is released.
        unsafe { (*slot.get()).write(val) };
        self.prod.tail.store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    #[inline(always)]
    pub fn try_pop(&self) -> Option<T> {
        let head = self.cons.head.load(Ordering::Relaxed);
        let cached_tail = self.cons.cached_tail.load(Ordering::Relaxed);
        if head == cached_tail {
            let tail = self.prod.tail.load(Ordering::Acquire);
            self.cons.cached_tail.store(tail, Ordering::Relaxed);
            if head == tail {
                return None;
            }
        }
        // SAFETY: `self.buf.len() == self.mask + 1` (power of two), so `head & self.mask < self.buf.len()`.
        let slot = unsafe { self.buf.get_unchecked(head & self.mask) };
        // SAFETY: Consumer reads initialized slot at `head` strictly after Acquire on `prod.tail`.
        let val = unsafe { (*slot.get()).assume_init_read() };
        self.cons.head.store(head.wrapping_add(1), Ordering::Release);
        Some(val)
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        let tail = self.prod.tail.load(Ordering::Acquire);
        let head = self.cons.head.load(Ordering::Acquire);
        tail.wrapping_sub(head)
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<T> Drop for SpscRing<T> {
    fn drop(&mut self) {
        while self.try_pop().is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Proves cached head/tail SPSC FIFO ordering, full backpressure, and wraparound across epochs.
    #[test]
    fn spsc_push_pop() {
        let ring = SpscRing::with_capacity(4);
        assert_eq!(ring.capacity(), 4);
        for round in 0..3u64 {
            for i in 0..4u64 {
                assert!(ring.try_push(round * 10 + i).is_ok());
            }
            assert_eq!(ring.try_push(999), Err(999));
            for i in 0..4u64 {
                assert_eq!(ring.try_pop(), Some(round * 10 + i));
            }
            assert_eq!(ring.try_pop(), None);
        }
    }
}
