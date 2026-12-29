use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use ahash::RandomState;
use hashbrown::HashMap;
use zenon_core::{
    CoreId, Result, SpscRing, SubTaskDesc, SubTaskKind, TARGET_CORE_ANY, TASK_FLAG_HIGH_PRIORITY,
    Value, ZenonError, encode_key_into, pin_thread_to_core,
};

use crate::arena::{
    CHUNK_SLOT_BYTES, DEFAULT_SCRATCH_BYTES, DEFAULT_SLOTS_PER_WORKER, IsolatedWorkerArena,
};
use crate::chunk::{
    CHUNK_FLAG_EOS_ABORT, CHUNK_FLAG_EOS_OK, CHUNK_FLAG_MORE, CHUNK_FLAG_PRIORITY_OLTP,
    CHUNK_MAX_PAYLOAD, ChunkHeader, ChunkSlotRef, CreditTracker, DEFAULT_INITIAL_CREDITS,
    DrrChunkScheduler, decode_chunk_frame, encode_chunk_frame,
};
use crate::scheduler::{FuelScheduler, FuelStepOutcome};

#[derive(Debug, Clone, Copy)]
pub struct WorkerPoolConfig {
    pub num_workers: usize,
    pub slots_per_worker: u16,
    pub scratch_bytes_per_worker: usize,
    pub ring_capacity: usize,
    pub default_initial_credits: u16,
    pub pin_cores: bool,
}

impl Default for WorkerPoolConfig {
    fn default() -> Self {
        Self {
            num_workers: 2,
            slots_per_worker: DEFAULT_SLOTS_PER_WORKER,
            scratch_bytes_per_worker: DEFAULT_SCRATCH_BYTES,
            ring_capacity: 256,
            default_initial_credits: DEFAULT_INITIAL_CREDITS,
            pin_cores: true,
        }
    }
}

#[derive(Debug, Clone)]
pub enum WorkerJob {
    ByteChunks {
        chunks: Vec<Vec<u8>>,
        priority_oltp: bool,
    },
    Rows {
        rows: Vec<Vec<Value>>,
        priority_oltp: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerTask {
    pub req_id: u32,
    pub target_core: CoreId,
    pub limit_hint: Option<u64>,
    pub initial_credits: u16,
}

pub struct WorkerReq {
    pub task: WorkerTask,
    pub job: WorkerJob,
    pub cancel_flag: Arc<AtomicBool>,
    pub credits: Arc<AtomicU32>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorkerStats {
    pub chunks_emitted: u64,
    pub credit_parks: u64,
    pub slot_waits: u64,
    pub cancelled_jobs: u64,
    pub pinned_ok: bool,
}

#[repr(align(64))]
struct WorkerMetrics {
    chunks_emitted: AtomicU64,
    credit_parks: AtomicU64,
    slot_waits: AtomicU64,
    cancelled_jobs: AtomicU64,
    pinned_ok: AtomicBool,
}

impl WorkerMetrics {
    fn new() -> Self {
        Self {
            chunks_emitted: AtomicU64::new(0),
            credit_parks: AtomicU64::new(0),
            slot_waits: AtomicU64::new(0),
            cancelled_jobs: AtomicU64::new(0),
            pinned_ok: AtomicBool::new(false),
        }
    }

    fn snapshot(&self) -> WorkerStats {
        WorkerStats {
            chunks_emitted: self.chunks_emitted.load(Ordering::Acquire),
            credit_parks: self.credit_parks.load(Ordering::Acquire),
            slot_waits: self.slot_waits.load(Ordering::Acquire),
            cancelled_jobs: self.cancelled_jobs.load(Ordering::Acquire),
            pinned_ok: self.pinned_ok.load(Ordering::Acquire),
        }
    }
}

struct ActiveJob {
    req_id: u32,
    priority_oltp: bool,
    chunks: Vec<Vec<u8>>,
    next_idx: usize,
    cancel_flag: Arc<AtomicBool>,
    credits: Arc<AtomicU32>,
}

impl ActiveJob {
    fn from_req(req: WorkerReq) -> Self {
        let (chunks, priority_oltp) = match req.job {
            WorkerJob::ByteChunks {
                chunks,
                priority_oltp,
            } => (chunks, priority_oltp),
            WorkerJob::Rows {
                rows,
                priority_oltp,
            } => (
                pack_rows_into_chunks(&rows, req.task.limit_hint),
                priority_oltp,
            ),
        };
        Self {
            req_id: req.task.req_id,
            priority_oltp,
            chunks,
            next_idx: 0,
            cancel_flag: req.cancel_flag,
            credits: req.credits,
        }
    }
}

struct WorkerHandle {
    arena: Arc<IsolatedWorkerArena>,
    req_ring: Arc<SpscRing<WorkerReq>>,
    resp_ring: Arc<SpscRing<ChunkSlotRef>>,
    free_ring: Arc<SpscRing<u16>>,
    metrics: Arc<WorkerMetrics>,
    join: Option<JoinHandle<()>>,
}

struct RequestControl {
    cancel_flag: Arc<AtomicBool>,
    credits: Arc<AtomicU32>,
    max_credits: u32,
}

pub struct WorkerPool {
    workers: Vec<WorkerHandle>,
    shutdown: Arc<AtomicBool>,
    credits: CreditTracker,
    scheduler: DrrChunkScheduler,
    requests: HashMap<u32, RequestControl, RandomState>,
    default_initial_credits: u16,
}

impl WorkerPool {
    pub fn new(cfg: WorkerPoolConfig) -> Result<Self> {
        if cfg.num_workers == 0 {
            return Err(ZenonError::InvalidArg(
                "worker pool requires at least 1 worker".into(),
            ));
        }
        let online_cpus = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .max(1);
        let shutdown = Arc::new(AtomicBool::new(false));
        let ready_count = Arc::new(AtomicUsize::new(0));
        let mut workers = Vec::with_capacity(cfg.num_workers);

        for i in 0..cfg.num_workers {
            let core_id = CoreId(i as u16);
            let pin_core = CoreId((i % online_cpus) as u16);
            let arena = Arc::new(IsolatedWorkerArena::new(
                cfg.slots_per_worker,
                cfg.scratch_bytes_per_worker,
            )?);
            let req_ring = Arc::new(SpscRing::with_capacity(cfg.ring_capacity));
            let resp_ring = Arc::new(SpscRing::with_capacity(cfg.ring_capacity));
            let free_ring = Arc::new(SpscRing::with_capacity(
                (cfg.slots_per_worker as usize).max(cfg.ring_capacity),
            ));
            let metrics = Arc::new(WorkerMetrics::new());

            let w_arena = Arc::clone(&arena);
            let w_req = Arc::clone(&req_ring);
            let w_resp = Arc::clone(&resp_ring);
            let w_free = Arc::clone(&free_ring);
            let w_metrics = Arc::clone(&metrics);
            let w_shutdown = Arc::clone(&shutdown);
            let w_ready = Arc::clone(&ready_count);
            let pin_cores = cfg.pin_cores;

            let join = thread::Builder::new()
                .name(format!("zenon-worker-{i}"))
                .spawn(move || {
                    if pin_cores && pin_thread_to_core(pin_core).is_ok() {
                        w_metrics.pinned_ok.store(true, Ordering::Release);
                    }
                    w_ready.fetch_add(1, Ordering::Release);
                    worker_loop(
                        core_id, w_arena, w_req, w_resp, w_free, w_metrics, w_shutdown,
                    );
                })
                .map_err(ZenonError::Io)?;

            workers.push(WorkerHandle {
                arena,
                req_ring,
                resp_ring,
                free_ring,
                metrics,
                join: Some(join),
            });
        }

        while ready_count.load(Ordering::Acquire) < cfg.num_workers {
            thread::yield_now();
        }

        Ok(Self {
            workers,
            shutdown,
            credits: CreditTracker::new(cfg.default_initial_credits),
            scheduler: DrrChunkScheduler::new(CHUNK_SLOT_BYTES as u32),
            requests: HashMap::with_hasher(RandomState::default()),
            default_initial_credits: cfg.default_initial_credits.max(1),
        })
    }

    #[inline(always)]
    pub fn worker_count(&self) -> usize {
        self.workers.len()
    }

    pub fn arena(&self, worker_id: CoreId) -> Option<&IsolatedWorkerArena> {
        self.workers.get(worker_id.0 as usize).map(|w| &*w.arena)
    }

    pub fn worker_stats(&self, worker_id: CoreId) -> Option<WorkerStats> {
        self.workers
            .get(worker_id.0 as usize)
            .map(|w| w.metrics.snapshot())
    }

    #[inline(always)]
    pub fn credit_tracker(&self) -> &CreditTracker {
        &self.credits
    }

    pub fn dispatch_task(
        &mut self,
        task: WorkerTask,
        job: WorkerJob,
    ) -> Result<Arc<AtomicBool>> {
        let initial_credits = if task.initial_credits == 0 {
            self.default_initial_credits
        } else {
            task.initial_credits
        };
        self.credits.register(task.req_id, initial_credits);
        let ctrl = self
            .requests
            .entry(task.req_id)
            .or_insert_with(|| RequestControl {
                cancel_flag: Arc::new(AtomicBool::new(false)),
                credits: Arc::new(AtomicU32::new(initial_credits as u32)),
                max_credits: initial_credits as u32,
            });
        let cancel_flag = Arc::clone(&ctrl.cancel_flag);
        let credits = Arc::clone(&ctrl.credits);

        let worker_idx = (task.target_core.0 as usize) % self.workers.len();
        let req = WorkerReq {
            task,
            job,
            cancel_flag: Arc::clone(&cancel_flag),
            credits,
        };
        let worker = &self.workers[worker_idx];
        worker
            .req_ring
            .try_push(req)
            .map_err(|_| ZenonError::Full("worker req_ring full".into()))?;
        if let Some(join) = &worker.join {
            join.thread().unpark();
        }
        Ok(cancel_flag)
    }

    pub fn cancel_request(&mut self, req_id: u32) {
        if let Some(ctrl) = self.requests.get(&req_id) {
            ctrl.cancel_flag.store(true, Ordering::Release);
        }
        let cancelled_slots = self.scheduler.cancel_req(req_id);
        for slot in cancelled_slots {
            let _ = self.recycle_slot(slot);
        }
        self.unpark_all();
    }

    pub fn poll_responses(&mut self) -> usize {
        let mut count = 0usize;
        for w in &self.workers {
            while let Some(slot_ref) = w.resp_ring.try_pop() {
                let _ = self.credits.try_consume_credit(slot_ref.req_id);
                self.scheduler.enqueue(slot_ref);
                count += 1;
            }
        }
        count
    }

    pub fn next_scheduled_chunk(&mut self) -> Option<ChunkSlotRef> {
        self.poll_responses();
        self.scheduler.dequeue()
    }

    pub fn read_chunk_frame(&self, slot_ref: ChunkSlotRef) -> Result<(ChunkHeader, &[u8])> {
        let worker = self
            .workers
            .get(slot_ref.worker_id.0 as usize)
            .ok_or_else(|| {
                ZenonError::InvalidArg(format!("unknown worker_id {}", slot_ref.worker_id.0))
            })?;
        let slot = worker.arena.slot_slice(slot_ref.slot_id)?;
        let len = (slot_ref.frame_len as usize).min(slot.len());
        decode_chunk_frame(&slot[..len])
    }

    pub fn complete_chunk(&mut self, slot_ref: ChunkSlotRef, replenish_credit: bool) -> Result<()> {
        self.recycle_slot(slot_ref)?;
        if replenish_credit {
            self.replenish_credits(slot_ref.req_id, 1);
        }
        Ok(())
    }

    pub fn recycle_slot(&self, slot_ref: ChunkSlotRef) -> Result<()> {
        let worker = self
            .workers
            .get(slot_ref.worker_id.0 as usize)
            .ok_or_else(|| {
                ZenonError::InvalidArg(format!("unknown worker_id {}", slot_ref.worker_id.0))
            })?;
        worker
            .free_ring
            .try_push(slot_ref.slot_id)
            .map_err(|_| ZenonError::Full("worker free_ring full".into()))?;
        if let Some(join) = &worker.join {
            join.thread().unpark();
        }
        Ok(())
    }

    pub fn replenish_credits(&mut self, req_id: u32, count: u16) {
        if count == 0 {
            return;
        }
        self.credits.replenish(req_id, count);
        if let Some(ctrl) = self.requests.get(&req_id) {
            let add = count as u32;
            let max_c = ctrl.max_credits;
            let mut cur = ctrl.credits.load(Ordering::Acquire);
            loop {
                let next = cur.saturating_add(add).min(max_c);
                match ctrl.credits.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
        }
        self.unpark_all();
    }

    pub fn finish_request(&mut self, req_id: u32) {
        self.credits.unregister(req_id);
        self.requests.remove(&req_id);
    }

    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn unpark_all(&self) {
        for w in &self.workers {
            if let Some(join) = &w.join {
                join.thread().unpark();
            }
        }
    }

    fn shutdown_inner(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        for ctrl in self.requests.values() {
            ctrl.cancel_flag.store(true, Ordering::Release);
        }
        self.unpark_all();
        for w in &mut self.workers {
            if let Some(join) = w.join.take() {
                let _ = join.join();
            }
        }
    }
}

impl Drop for WorkerPool {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn worker_loop(
    worker_id: CoreId,
    arena: Arc<IsolatedWorkerArena>,
    req_ring: Arc<SpscRing<WorkerReq>>,
    resp_ring: Arc<SpscRing<ChunkSlotRef>>,
    free_ring: Arc<SpscRing<u16>>,
    metrics: Arc<WorkerMetrics>,
    shutdown: Arc<AtomicBool>,
) {
    let slot_count = arena.slot_count();
    let mut free_slots: Vec<u16> = (0..slot_count).rev().collect();
    let mut sched = FuelScheduler::with_capacity(64, 1);
    let mut jobs: Vec<Option<ActiveJob>> = Vec::with_capacity(64);
    let mut free_job_ids: Vec<u32> = Vec::new();

    loop {
        while let Some(slot_id) = free_ring.try_pop() {
            free_slots.push(slot_id);
        }
        while let Some(req) = req_ring.try_pop() {
            let job = ActiveJob::from_req(req);
            let flags = if job.priority_oltp {
                TASK_FLAG_HIGH_PRIORITY
            } else {
                0
            };
            let task_id = job.req_id as u64;
            let payload_len = job.chunks.len() as u32;
            let job_id = if let Some(reuse) = free_job_ids.pop() {
                jobs[reuse as usize] = Some(job);
                reuse
            } else {
                let id = jobs.len() as u32;
                jobs.push(Some(job));
                id
            };
            let desc = SubTaskDesc {
                task_id,
                offset: 0,
                arg0: 0,
                arg1: 0,
                sub_id: job_id,
                ns_id: 0,
                fuel_cost: 1,
                payload_len,
                source_idx: job_id,
                part_index: 0,
                part_count: 1,
                kind: SubTaskKind::SqlBatchPipeline as u8,
                flags,
                target_core: TARGET_CORE_ANY,
            };
            sched.enqueue(0, job_id, &desc);
        }

        if shutdown.load(Ordering::Acquire) {
            break;
        }

        let mut progressed = false;
        let attempts = sched.len();
        for _ in 0..attempts {
            let mut stepped_ok = false;
            if !sched.step_next(None, |slot, _q| {
                let jid = slot.sub_idx as usize;
                let Some(job) = jobs.get_mut(jid).and_then(Option::take) else {
                    return FuelStepOutcome::Completed { fuel_used: 0 };
                };
                match step_job(
                    worker_id,
                    &arena,
                    &resp_ring,
                    &mut free_slots,
                    &metrics,
                    job,
                ) {
                    StepOutcome::Done => {
                        stepped_ok = true;
                        free_job_ids.push(slot.sub_idx);
                        FuelStepOutcome::Completed { fuel_used: 1 }
                    }
                    StepOutcome::Yielded(job, made_progress) => {
                        stepped_ok = made_progress;
                        let next_work_ptr = job
                            .chunks
                            .get(job.next_idx)
                            .map_or(0, |c| c.as_ptr() as usize);
                        let cursor = job.next_idx as u64;
                        jobs[jid] = Some(job);
                        FuelStepOutcome::Yielded {
                            new_cursor: cursor,
                            fuel_used: 1,
                            next_work_ptr,
                        }
                    }
                }
            }) {
                break;
            }
            if stepped_ok {
                progressed = true;
                break;
            }
        }

        if !progressed {
            if shutdown.load(Ordering::Acquire) {
                break;
            }
            thread::park_timeout(Duration::from_micros(200));
        }
    }
}

enum StepOutcome {
    Done,
    Yielded(ActiveJob, bool),
}

fn step_job(
    worker_id: CoreId,
    arena: &IsolatedWorkerArena,
    resp_ring: &SpscRing<ChunkSlotRef>,
    free_slots: &mut Vec<u16>,
    metrics: &WorkerMetrics,
    mut job: ActiveJob,
) -> StepOutcome {
    let cancelled = job.cancel_flag.load(Ordering::Acquire);
    if !cancelled && !try_dec_credit(&job.credits) {
        metrics.credit_parks.fetch_add(1, Ordering::Relaxed);
        return StepOutcome::Yielded(job, false);
    }

    let Some(slot_id) = free_slots.pop() else {
        if !cancelled {
            job.credits.fetch_add(1, Ordering::Release);
        }
        metrics.slot_waits.fetch_add(1, Ordering::Relaxed);
        return StepOutcome::Yielded(job, false);
    };

    let chunk_seq = job.next_idx as u32;
    let priority_flag = if job.priority_oltp {
        CHUNK_FLAG_PRIORITY_OLTP
    } else {
        0
    };

    let (flags, payload, done) = if cancelled {
        metrics.cancelled_jobs.fetch_add(1, Ordering::Relaxed);
        (CHUNK_FLAG_EOS_ABORT | priority_flag, &[][..], true)
    } else if job.chunks.is_empty() {
        (CHUNK_FLAG_EOS_OK | priority_flag, &[][..], true)
    } else {
        let is_last = job.next_idx + 1 >= job.chunks.len();
        let flag = if is_last {
            CHUNK_FLAG_EOS_OK | priority_flag
        } else {
            CHUNK_FLAG_MORE | priority_flag
        };
        let slice = job.chunks[job.next_idx].as_slice();
        let clamped = &slice[..slice.len().min(CHUNK_MAX_PAYLOAD)];
        (flag, clamped, is_last)
    };

    let slot_ptr = match arena.shared_slot_ptr(slot_id) {
        Ok(ptr) => ptr,
        Err(_) => {
            free_slots.push(slot_id);
            return StepOutcome::Done;
        }
    };
    // SAFETY: `slot_id` was popped from this worker's private `free_slots` stack,
    // so no consumer or other thread accesses this slot until `resp_ring.try_push`.
    let slot_buf = unsafe { std::slice::from_raw_parts_mut(slot_ptr.as_ptr(), CHUNK_SLOT_BYTES) };

    let frame_len = match encode_chunk_frame(job.req_id, chunk_seq, flags, payload, slot_buf) {
        Ok(n) => n as u32,
        Err(_) => {
            free_slots.push(slot_id);
            return StepOutcome::Done;
        }
    };

    let slot_ref = ChunkSlotRef {
        worker_id,
        slot_id,
        req_id: job.req_id,
        chunk_seq,
        frame_len,
        flags,
    };

    if resp_ring.try_push(slot_ref).is_err() {
        free_slots.push(slot_id);
        if !cancelled {
            job.credits.fetch_add(1, Ordering::Release);
        }
        return StepOutcome::Yielded(job, false);
    }

    metrics.chunks_emitted.fetch_add(1, Ordering::Relaxed);
    job.next_idx += 1;

    if done {
        StepOutcome::Done
    } else {
        StepOutcome::Yielded(job, true)
    }
}

#[inline]
fn try_dec_credit(credits: &AtomicU32) -> bool {
    let mut cur = credits.load(Ordering::Acquire);
    while cur > 0 {
        match credits.compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
    false
}

fn pack_rows_into_chunks(rows: &[Vec<Value>], limit_hint: Option<u64>) -> Vec<Vec<u8>> {
    let take_n = match limit_hint {
        Some(lim) => (lim as usize).min(rows.len()),
        None => rows.len(),
    };
    if take_n == 0 {
        return Vec::new();
    }

    let mut chunks = Vec::new();
    let mut cur = Vec::with_capacity(CHUNK_MAX_PAYLOAD.min(4096));
    let mut row_buf = Vec::with_capacity(128);

    for row in &rows[..take_n] {
        row_buf.clear();
        encode_key_into(row, &mut row_buf);
        let entry_len = 4 + row_buf.len();
        if !cur.is_empty() && cur.len() + entry_len > CHUNK_MAX_PAYLOAD {
            chunks.push(std::mem::take(&mut cur));
            cur = Vec::with_capacity(CHUNK_MAX_PAYLOAD.min(4096));
        }
        cur.extend_from_slice(&(row_buf.len() as u32).to_le_bytes());
        cur.extend_from_slice(&row_buf);
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}
