use std::any::Any;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

use zenon_core::{Result, ZenonError};

pub(super) struct RawJob {
    pub(super) func: unsafe fn(*mut ()),
    pub(super) ctx: *mut (),
}

// SAFETY: RawJob is submitted only by methods requiring `E: Send`, and the
// pointee context borrows disjoint shards and read-only slices exclusively
// until the caller blocks on worker completion.
unsafe impl Send for RawJob {}

struct WorkerState {
    job: Option<RawJob>,
    busy: bool,
    shutdown: bool,
    panicked: Option<Box<dyn Any + Send>>,
}

#[repr(align(64))]
struct WorkerSlot {
    state: Mutex<WorkerState>,
    wake_worker: Condvar,
    done_parent: Condvar,
}

pub(super) struct ShardWorkerPool {
    slots: Vec<Arc<WorkerSlot>>,
    handles: Vec<JoinHandle<()>>,
}

impl ShardWorkerPool {
    #[cold]
    #[inline(never)]
    pub(super) fn new(num_workers: usize) -> Result<Self> {
        let mut slots = Vec::with_capacity(num_workers);
        let mut handles = Vec::with_capacity(num_workers);
        for idx in 0..num_workers {
            let slot = Arc::new(WorkerSlot {
                state: Mutex::new(WorkerState {
                    job: None,
                    busy: false,
                    shutdown: false,
                    panicked: None,
                }),
                wake_worker: Condvar::new(),
                done_parent: Condvar::new(),
            });
            let worker_slot = Arc::clone(&slot);
            let handle = std::thread::Builder::new()
                .name(format!("zenon-wal-shard-{idx}"))
                .spawn(move || worker_loop(worker_slot))
                .map_err(ZenonError::Io)?;
            slots.push(slot);
            handles.push(handle);
        }
        Ok(Self { slots, handles })
    }

    #[inline]
    pub(super) fn dispatch(&self, worker_idx: usize, job: RawJob) {
        let slot = &self.slots[worker_idx];
        let mut guard = slot.state.lock().unwrap_or_else(|e| e.into_inner());
        debug_assert!(!guard.busy && guard.job.is_none());
        guard.job = Some(job);
        guard.busy = true;
        guard.panicked = None;
        slot.wake_worker.notify_one();
    }

    #[inline]
    pub(super) fn wait(&self, worker_idx: usize) -> Option<Box<dyn Any + Send>> {
        let slot = &self.slots[worker_idx];
        let mut guard = slot.state.lock().unwrap_or_else(|e| e.into_inner());
        while guard.busy {
            guard = slot
                .done_parent
                .wait(guard)
                .unwrap_or_else(|e| e.into_inner());
        }
        guard.panicked.take()
    }
}

impl Drop for ShardWorkerPool {
    fn drop(&mut self) {
        for slot in &self.slots {
            let mut guard = slot.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.shutdown = true;
            slot.wake_worker.notify_one();
        }
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

fn worker_loop(slot: Arc<WorkerSlot>) {
    let mut guard = slot.state.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        while guard.job.is_none() && !guard.shutdown {
            guard = slot
                .wake_worker
                .wait(guard)
                .unwrap_or_else(|e| e.into_inner());
        }
        if guard.shutdown && guard.job.is_none() {
            return;
        }
        let Some(job) = guard.job.take() else {
            continue;
        };
        drop(guard);

        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: DispatchGuard guarantees the parent waits for busy == false
            // before dropping the stack-allocated task context or shard borrows.
            unsafe { (job.func)(job.ctx) };
        }));

        guard = slot.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(payload) = panic_res {
            guard.panicked = Some(payload);
        }
        guard.busy = false;
        slot.done_parent.notify_one();
    }
}

pub(super) struct DispatchGuard<'a> {
    pub(super) pool: &'a ShardWorkerPool,
    pub(super) dispatched: usize,
    pub(super) waited: bool,
}

impl<'a> DispatchGuard<'a> {
    pub(super) fn wait_all(mut self) -> Option<Box<dyn Any + Send>> {
        let mut first_panic = None;
        for w in 0..self.dispatched {
            if let Some(payload) = self.pool.wait(w)
                && first_panic.is_none()
            {
                first_panic = Some(payload);
            }
        }
        self.waited = true;
        first_panic
    }
}

impl Drop for DispatchGuard<'_> {
    fn drop(&mut self) {
        if !self.waited {
            for w in 0..self.dispatched {
                let _ = self.pool.wait(w);
            }
        }
    }
}
