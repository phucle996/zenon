use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use zenon_core::{BucketId, CoreId, TableId, TabletId, ZenonError};
use zenon_planner::ScatterTask;
use zenon_pool::{
    PeerStreamLease, PoolConfig, PoolMode, PoolableResource, SessionLease, TargetRole, TxLease,
    ZenonPoolKey, ZenonPoolManager,
};
use zenon_sim::SimRng;
use zenon_topology::{
    FailureDomain, NodeId, NodeInfo, ReplicaDesc, ReplicaRole, TabletTopology, TopologyEpoch,
    TopologyMode, TopologySnapshot, TopologyWatch,
};
use zenon_worker::{
    CHUNK_FLAG_EOS_ABORT, CHUNK_FLAG_EOS_OK, CHUNK_FLAG_MORE, CHUNK_FLAG_PRIORITY_OLTP,
    CHUNK_HEADER_SIZE, CHUNK_MAGIC, CHUNK_MAX_PAYLOAD, CHUNK_SLOT_BYTES, ChunkSlotRef,
    CreditTracker, DrrChunkScheduler, GUARD_PAGE_BYTES, IsolatedWorkerArena, WorkerJob, WorkerPool,
    WorkerPoolConfig, decode_chunk_frame, encode_chunk_frame,
};

fn build_tagged_payload(req_id: u32, chunk_seq: u32, len: usize) -> Vec<u8> {
    let actual_len = len.clamp(16, CHUNK_MAX_PAYLOAD);
    let mut buf = vec![((req_id.wrapping_mul(31) ^ chunk_seq) & 0xFF) as u8; actual_len];
    buf[0..4].copy_from_slice(&req_id.to_le_bytes());
    buf[4..8].copy_from_slice(&chunk_seq.to_le_bytes());
    buf[8..16].copy_from_slice(&(actual_len as u64).to_le_bytes());
    buf
}

fn verify_tagged_payload(req_id: u32, chunk_seq: u32, payload: &[u8]) {
    assert!(payload.len() >= 16);
    assert!(payload.len() <= CHUNK_MAX_PAYLOAD);
    let got_req = u32::from_le_bytes(payload[0..4].try_into().unwrap());
    let got_seq = u32::from_le_bytes(payload[4..8].try_into().unwrap());
    let got_len = u64::from_le_bytes(payload[8..16].try_into().unwrap()) as usize;
    assert_eq!(got_req, req_id);
    assert_eq!(got_seq, chunk_seq);
    assert_eq!(got_len, payload.len());
    let expected_fill = ((req_id.wrapping_mul(31) ^ chunk_seq) & 0xFF) as u8;
    assert_eq!(payload[16], expected_fill);
    assert_eq!(payload[payload.len() - 1], expected_fill);
}

#[test]
fn theorem10_credit_backpressure_and_slot_conservation() {
    let mut arena = IsolatedWorkerArena::new(32, 64 * 1024).unwrap();
    assert!(arena.has_guard_pages());
    assert_eq!(CHUNK_SLOT_BYTES, 32 * 1024);
    assert_eq!(
        arena.base_ptr() as usize - arena.front_guard_ptr() as usize,
        GUARD_PAGE_BYTES
    );
    assert_eq!(
        arena.rear_guard_ptr() as usize - arena.base_ptr() as usize,
        arena.usable_bytes()
    );

    for slot_id in 0..arena.slot_count() {
        let payload =
            build_tagged_payload(9000 + slot_id as u32, slot_id as u32, CHUNK_MAX_PAYLOAD);
        let written = encode_chunk_frame(
            9000 + slot_id as u32,
            slot_id as u32,
            CHUNK_FLAG_MORE,
            &payload,
            arena.slot_mut(slot_id).unwrap(),
        )
        .unwrap();
        assert_eq!(written, CHUNK_SLOT_BYTES);
    }
    for slot_id in 0..arena.slot_count() {
        let (hdr, payload) = decode_chunk_frame(arena.slot_slice(slot_id).unwrap()).unwrap();
        assert_eq!(hdr.magic, CHUNK_MAGIC);
        assert_eq!(hdr.req_id, 9000 + slot_id as u32);
        assert_eq!(hdr.chunk_seq, slot_id as u32);
        verify_tagged_payload(9000 + slot_id as u32, slot_id as u32, payload);
    }

    let mut rng = SimRng::new(0x5A30_0010);
    let mut direct_credits = CreditTracker::new(4);
    let mut direct_sched = DrrChunkScheduler::new(CHUNK_SLOT_BYTES as u32);
    let mut direct_limits: BTreeMap<u32, u16> = BTreeMap::new();
    let mut direct_pending_oltp = 0usize;
    let mut direct_oltp_preemptions = 0usize;
    let mut direct_heavy_dequeued = 0usize;

    for req_id in 1..=100u32 {
        let is_oltp = rng.range(100) < 35;
        let init_c = if is_oltp {
            1 + rng.range(2) as u16
        } else {
            2 + rng.range(5) as u16
        };
        direct_credits.register(req_id, init_c);
        direct_limits.insert(req_id, init_c);
        let chunks = if is_oltp { 1 } else { 4 + rng.range(4) };
        for seq in 0..chunks as u32 {
            if !direct_credits.try_consume_credit(req_id) {
                break;
            }
            let in_flight = direct_credits.in_flight(req_id);
            assert!(in_flight <= init_c);
            assert!(
                (in_flight as usize) * CHUNK_SLOT_BYTES <= (init_c as usize) * CHUNK_SLOT_BYTES
            );
            let flags = if is_oltp {
                CHUNK_FLAG_EOS_OK | CHUNK_FLAG_PRIORITY_OLTP
            } else if seq + 1 == chunks as u32 {
                CHUNK_FLAG_EOS_OK
            } else {
                CHUNK_FLAG_MORE
            };
            direct_sched.enqueue(ChunkSlotRef {
                worker_id: CoreId((req_id % 4) as u16),
                slot_id: (seq % 32) as u16,
                req_id,
                chunk_seq: seq,
                frame_len: CHUNK_SLOT_BYTES as u32,
                flags,
            });
            if is_oltp {
                direct_pending_oltp += 1;
            }
        }
        if direct_sched.len() >= 8 {
            let had_oltp = direct_sched.priority_len() > 0;
            let out = direct_sched.dequeue().unwrap();
            if had_oltp {
                assert_ne!(
                    out.flags & CHUNK_FLAG_PRIORITY_OLTP,
                    0,
                    "OLTP chunk must preempt heavy DRR stream within 1 chunk quantum"
                );
                direct_pending_oltp -= 1;
                direct_oltp_preemptions += 1;
            } else {
                direct_heavy_dequeued += 1;
            }
            let limit = direct_limits[&out.req_id];
            let avail = direct_credits.replenish(out.req_id, 1);
            assert!(avail <= limit);
            assert!(direct_credits.in_flight(out.req_id) <= limit);
        }
    }
    while let Some(out) = direct_sched.dequeue() {
        let is_oltp = (out.flags & CHUNK_FLAG_PRIORITY_OLTP) != 0;
        if direct_pending_oltp > 0 {
            assert!(is_oltp, "heavy chunk dequeued ahead of queued OLTP chunk");
            direct_pending_oltp -= 1;
            direct_oltp_preemptions += 1;
        } else {
            assert!(!is_oltp);
            direct_heavy_dequeued += 1;
        }
        direct_credits.replenish(out.req_id, 1);
    }
    assert!(direct_oltp_preemptions >= 20);
    assert!(direct_heavy_dequeued >= 100);

    const NUM_WORKERS: usize = 4;
    const SLOTS_PER_WORKER: u16 = 32;
    const TOTAL_STREAMS: u32 = 100;

    let mut pool = WorkerPool::new(WorkerPoolConfig {
        num_workers: NUM_WORKERS,
        slots_per_worker: SLOTS_PER_WORKER,
        scratch_bytes_per_worker: 32 * 1024,
        ring_capacity: 256,
        default_initial_credits: 4,
        pin_cores: true,
    })
    .unwrap();

    for w in 0..NUM_WORKERS {
        let wa = pool.arena(CoreId(w as u16)).unwrap();
        assert!(wa.has_guard_pages());
        assert_eq!(wa.slot_count(), SLOTS_PER_WORKER);
    }

    struct StreamState {
        req_id: u32,
        worker_idx: usize,
        priority_oltp: bool,
        initial_credits: u16,
        total_chunks: usize,
        next_expected_seq: u32,
        held_chunks: usize,
        peak_in_flight_bytes: usize,
        replenished_credits: usize,
        cancelled: bool,
        finished: bool,
    }

    struct PendingSendZc {
        slot_ref: ChunkSlotRef,
        hold_ticks: usize,
        is_eos: bool,
        is_abort: bool,
    }

    let mut pending_dispatch: Vec<StreamState> = Vec::with_capacity(TOTAL_STREAMS as usize);
    for req_id in 1..=TOTAL_STREAMS {
        let priority_oltp = rng.range(100) < 35;
        let worker_idx = rng.range(NUM_WORKERS);
        let initial_credits = if priority_oltp {
            1 + rng.range(2) as u16
        } else {
            2 + rng.range(5) as u16
        };
        let total_chunks = if priority_oltp {
            1 + rng.range(2)
        } else {
            (initial_credits as usize) + 2 + rng.range(4)
        };
        pending_dispatch.push(StreamState {
            req_id,
            worker_idx,
            priority_oltp,
            initial_credits,
            total_chunks,
            next_expected_seq: 0,
            held_chunks: 0,
            peak_in_flight_bytes: 0,
            replenished_credits: 0,
            cancelled: false,
            finished: false,
        });
    }

    let mut active: BTreeMap<u32, StreamState> = BTreeMap::new();
    let mut dispatch_idx = 0usize;
    let mut owned_slots = [0u64; NUM_WORKERS];
    let mut pending_zc: Vec<PendingSendZc> = Vec::new();
    let mut total_acquired_slots = 0u64;
    let mut total_recycled_slots = 0u64;
    let mut total_oltp_streams = 0usize;
    let mut total_heavy_streams = 0usize;
    let mut total_cancelled_streams = 0usize;
    let mut global_peak_ratio_checked = 0usize;

    let deadline = Instant::now() + Duration::from_secs(15);
    while dispatch_idx < pending_dispatch.len() || !active.is_empty() || !pending_zc.is_empty() {
        assert!(
            Instant::now() < deadline,
            "timed out draining 100 interleaved streams: dispatched={dispatch_idx}, active={}, pending_zc={}",
            active.len(),
            pending_zc.len()
        );

        while dispatch_idx < pending_dispatch.len() && active.len() < 16 {
            let st = &pending_dispatch[dispatch_idx];
            let mut chunks = Vec::with_capacity(st.total_chunks);
            for seq in 0..st.total_chunks {
                let len = if st.priority_oltp {
                    64 + rng.range(2048)
                } else {
                    CHUNK_MAX_PAYLOAD - rng.range(512)
                };
                chunks.push(build_tagged_payload(st.req_id, seq as u32, len));
            }
            let task = ScatterTask {
                req_id: st.req_id,
                target_core: CoreId(st.worker_idx as u16),
                tablet_id: TabletId(st.req_id as u64),
                program_id: st.req_id as u64,
                bucket_id: BucketId(st.worker_idx as u16),
                limit_hint: if st.priority_oltp { Some(1) } else { None },
                initial_credits: st.initial_credits,
            };
            pool.dispatch_scatter(
                task,
                WorkerJob::ByteChunks {
                    chunks,
                    priority_oltp: st.priority_oltp,
                },
            )
            .unwrap();
            if st.priority_oltp {
                total_oltp_streams += 1;
            } else {
                total_heavy_streams += 1;
            }
            active.insert(
                st.req_id,
                StreamState {
                    req_id: st.req_id,
                    worker_idx: st.worker_idx,
                    priority_oltp: st.priority_oltp,
                    initial_credits: st.initial_credits,
                    total_chunks: st.total_chunks,
                    next_expected_seq: 0,
                    held_chunks: 0,
                    peak_in_flight_bytes: 0,
                    replenished_credits: 0,
                    cancelled: false,
                    finished: false,
                },
            );
            dispatch_idx += 1;
        }

        pool.poll_responses();
        for st in active.values_mut() {
            let tracker_in_flight = pool.credit_tracker().in_flight(st.req_id) as usize;
            let bound_chunks = st.initial_credits as usize;
            let in_flight_bytes = tracker_in_flight * CHUNK_SLOT_BYTES;
            let max_bytes = bound_chunks * CHUNK_SLOT_BYTES;
            assert!(
                tracker_in_flight <= bound_chunks,
                "req {} exceeded credit window: in_flight={} > initial_credits={}",
                st.req_id,
                tracker_in_flight,
                bound_chunks
            );
            assert!(
                in_flight_bytes <= max_bytes,
                "req {} exceeded in-flight byte bound: {} > {}",
                st.req_id,
                in_flight_bytes,
                max_bytes
            );
            st.peak_in_flight_bytes = st.peak_in_flight_bytes.max(in_flight_bytes);
            global_peak_ratio_checked += 1;
        }

        let mut dequeued_this_tick = 0usize;
        while dequeued_this_tick < 8 {
            let Some(slot_ref) = pool.next_scheduled_chunk() else {
                break;
            };
            dequeued_this_tick += 1;

            let w = slot_ref.worker_id.0 as usize;
            assert!(w < NUM_WORKERS);
            assert!(slot_ref.slot_id < SLOTS_PER_WORKER);
            assert!(slot_ref.frame_len as usize <= CHUNK_SLOT_BYTES);
            let bit = 1u64 << slot_ref.slot_id;
            assert_eq!(
                owned_slots[w] & bit,
                0,
                "worker {} re-issued in-flight slot {} before completion",
                w,
                slot_ref.slot_id
            );
            owned_slots[w] |= bit;
            total_acquired_slots += 1;

            let (hdr, payload) = pool.read_chunk_frame(slot_ref).unwrap();
            assert_eq!(hdr.magic, CHUNK_MAGIC);
            assert_eq!(hdr.req_id, slot_ref.req_id);
            assert_eq!(hdr.chunk_seq, slot_ref.chunk_seq);
            assert_eq!(hdr.flags, slot_ref.flags);
            assert_eq!(
                CHUNK_HEADER_SIZE + payload.len(),
                slot_ref.frame_len as usize
            );

            let is_abort = (hdr.flags & CHUNK_FLAG_EOS_ABORT) != 0;
            let is_eos_ok = (hdr.flags & CHUNK_FLAG_EOS_OK) != 0;
            let is_eos = is_abort || is_eos_ok;

            let st = active.get_mut(&slot_ref.req_id).unwrap();
            if st.priority_oltp {
                assert_ne!(hdr.flags & CHUNK_FLAG_PRIORITY_OLTP, 0);
            }
            if is_abort {
                assert!(st.cancelled);
                assert!(payload.is_empty());
                assert!(hdr.chunk_seq >= st.next_expected_seq);
            } else if st.cancelled {
                assert!(hdr.chunk_seq >= st.next_expected_seq);
                verify_tagged_payload(hdr.req_id, hdr.chunk_seq, payload);
                st.next_expected_seq = hdr.chunk_seq + 1;
            } else {
                assert_eq!(hdr.chunk_seq, st.next_expected_seq);
                verify_tagged_payload(hdr.req_id, hdr.chunk_seq, payload);
                st.next_expected_seq += 1;
                if is_eos_ok {
                    assert_eq!(st.next_expected_seq as usize, st.total_chunks);
                }
            }

            st.held_chunks += 1;
            if !st.cancelled {
                assert!(
                    st.held_chunks <= st.initial_credits as usize,
                    "req {} held {} > credits {}",
                    st.req_id,
                    st.held_chunks,
                    st.initial_credits
                );
            }

            let hold_ticks = if st.priority_oltp {
                rng.range(2)
            } else {
                1 + rng.range(3)
            };
            pending_zc.push(PendingSendZc {
                slot_ref,
                hold_ticks,
                is_eos,
                is_abort,
            });

            if !st.priority_oltp
                && !st.cancelled
                && !is_eos
                && total_cancelled_streams < 10
                && (st.initial_credits as usize + st.replenished_credits) < st.total_chunks
                && rng.range(100) < 12
            {
                st.cancelled = true;
                total_cancelled_streams += 1;
                pool.cancel_request(st.req_id);
            }
        }

        let mut next_pending = Vec::with_capacity(pending_zc.len());
        let mut completed_any = false;
        for mut entry in pending_zc {
            if entry.hold_ticks > 0 {
                entry.hold_ticks -= 1;
                next_pending.push(entry);
                continue;
            }
            completed_any = true;
            let slot_ref = entry.slot_ref;
            let (hdr, payload) = pool.read_chunk_frame(slot_ref).unwrap();
            assert_eq!(hdr.req_id, slot_ref.req_id);
            assert_eq!(hdr.chunk_seq, slot_ref.chunk_seq);
            if !entry.is_abort {
                verify_tagged_payload(hdr.req_id, hdr.chunk_seq, payload);
            }

            let w = slot_ref.worker_id.0 as usize;
            let bit = 1u64 << slot_ref.slot_id;
            assert_ne!(
                owned_slots[w] & bit,
                0,
                "double-free detected on worker {} slot {}",
                w,
                slot_ref.slot_id
            );
            owned_slots[w] &= !bit;
            total_recycled_slots += 1;

            let (replenish, remove_req) = if let Some(st) = active.get_mut(&slot_ref.req_id) {
                st.held_chunks -= 1;
                if entry.is_eos {
                    st.finished = true;
                }
                let do_replenish = !entry.is_eos && !st.cancelled;
                if do_replenish {
                    st.replenished_credits += 1;
                }
                (do_replenish, st.finished && st.held_chunks == 0)
            } else {
                (false, false)
            };

            pool.complete_chunk(slot_ref, replenish).unwrap();
            if remove_req {
                pool.finish_request(slot_ref.req_id);
                active.remove(&slot_ref.req_id);
            }
        }
        pending_zc = next_pending;

        if dequeued_this_tick == 0 && !completed_any {
            thread::sleep(Duration::from_micros(250));
        }
    }

    assert_eq!(
        total_oltp_streams + total_heavy_streams,
        TOTAL_STREAMS as usize
    );
    assert!(total_oltp_streams >= 20);
    assert!(total_heavy_streams >= 40);
    assert!(total_cancelled_streams >= 1);
    assert!(global_peak_ratio_checked > 0);
    assert_eq!(owned_slots, [0u64; NUM_WORKERS]);
    assert_eq!(total_acquired_slots, total_recycled_slots);
    assert!(pool.next_scheduled_chunk().is_none());

    let heavy_req_base = 5000u32;
    for w in 0..NUM_WORKERS {
        let req_id = heavy_req_base + w as u32;
        let chunks = (0..8u32)
            .map(|seq| build_tagged_payload(req_id, seq, CHUNK_MAX_PAYLOAD))
            .collect();
        pool.dispatch_scatter(
            ScatterTask {
                req_id,
                target_core: CoreId(w as u16),
                tablet_id: TabletId(req_id as u64),
                program_id: req_id as u64,
                bucket_id: BucketId(w as u16),
                limit_hint: None,
                initial_credits: 4,
            },
            WorkerJob::ByteChunks {
                chunks,
                priority_oltp: false,
            },
        )
        .unwrap();
    }

    let wait_heavy = Instant::now() + Duration::from_secs(3);
    loop {
        pool.poll_responses();
        let all_buffered = (0..NUM_WORKERS)
            .all(|w| pool.credit_tracker().in_flight(heavy_req_base + w as u32) == 4);
        if all_buffered {
            break;
        }
        assert!(Instant::now() < wait_heavy);
        thread::sleep(Duration::from_millis(1));
    }

    let oltp_req_base = 6000u32;
    const OLTP_BURST: u32 = 8;
    for i in 0..OLTP_BURST {
        let req_id = oltp_req_base + i;
        let w = (i as usize) % NUM_WORKERS;
        pool.dispatch_scatter(
            ScatterTask {
                req_id,
                target_core: CoreId(w as u16),
                tablet_id: TabletId(req_id as u64),
                program_id: req_id as u64,
                bucket_id: BucketId(w as u16),
                limit_hint: Some(1),
                initial_credits: 1,
            },
            WorkerJob::ByteChunks {
                chunks: vec![build_tagged_payload(req_id, 0, 256)],
                priority_oltp: true,
            },
        )
        .unwrap();
    }

    let wait_oltp = Instant::now() + Duration::from_secs(3);
    loop {
        pool.poll_responses();
        let all_oltp_ready =
            (0..OLTP_BURST).all(|i| pool.credit_tracker().in_flight(oltp_req_base + i) == 1);
        if all_oltp_ready {
            break;
        }
        assert!(Instant::now() < wait_oltp);
        thread::sleep(Duration::from_millis(1));
    }

    for _ in 0..OLTP_BURST {
        let slot_ref = pool.next_scheduled_chunk().unwrap();
        assert_ne!(
            slot_ref.flags & CHUNK_FLAG_PRIORITY_OLTP,
            0,
            "OLTP burst chunk must preempt all queued 32 KiB heavy chunks"
        );
        pool.complete_chunk(slot_ref, false).unwrap();
        pool.finish_request(slot_ref.req_id);
    }

    for w in 0..NUM_WORKERS {
        pool.cancel_request(heavy_req_base + w as u32);
    }
    let mut aborted_heavy = BTreeSet::new();
    let drain_heavy = Instant::now() + Duration::from_secs(3);
    while aborted_heavy.len() < NUM_WORKERS {
        assert!(Instant::now() < drain_heavy);
        if let Some(slot_ref) = pool.next_scheduled_chunk() {
            if (slot_ref.flags & (CHUNK_FLAG_EOS_ABORT | CHUNK_FLAG_EOS_OK)) != 0 {
                aborted_heavy.insert(slot_ref.req_id);
                pool.complete_chunk(slot_ref, false).unwrap();
                pool.finish_request(slot_ref.req_id);
            } else {
                pool.complete_chunk(slot_ref, false).unwrap();
            }
        } else {
            thread::sleep(Duration::from_millis(1));
        }
    }

    let probe_base = 7000u32;
    for w in 0..NUM_WORKERS {
        let req_id = probe_base + w as u32;
        let chunks = (0..SLOTS_PER_WORKER as u32)
            .map(|seq| build_tagged_payload(req_id, seq, 64))
            .collect();
        pool.dispatch_scatter(
            ScatterTask {
                req_id,
                target_core: CoreId(w as u16),
                tablet_id: TabletId(req_id as u64),
                program_id: req_id as u64,
                bucket_id: BucketId(w as u16),
                limit_hint: None,
                initial_credits: SLOTS_PER_WORKER,
            },
            WorkerJob::ByteChunks {
                chunks,
                priority_oltp: false,
            },
        )
        .unwrap();
    }

    let mut probe_held: Vec<ChunkSlotRef> =
        Vec::with_capacity(NUM_WORKERS * SLOTS_PER_WORKER as usize);
    let mut probe_masks = [0u64; NUM_WORKERS];
    let probe_deadline = Instant::now() + Duration::from_secs(3);
    while probe_held.len() < NUM_WORKERS * SLOTS_PER_WORKER as usize {
        assert!(
            Instant::now() < probe_deadline,
            "slot leak detected: recovered {} of {} arena slots",
            probe_held.len(),
            NUM_WORKERS * SLOTS_PER_WORKER as usize
        );
        if let Some(slot_ref) = pool.next_scheduled_chunk() {
            let w = slot_ref.worker_id.0 as usize;
            let bit = 1u64 << slot_ref.slot_id;
            assert_eq!(probe_masks[w] & bit, 0, "duplicate slot_id in worker {w}");
            probe_masks[w] |= bit;
            probe_held.push(slot_ref);
        } else {
            thread::sleep(Duration::from_millis(1));
        }
    }

    let full_mask = (1u64 << SLOTS_PER_WORKER) - 1;
    for (w, &mask) in probe_masks.iter().enumerate() {
        assert_eq!(mask, full_mask, "worker {w} leaked arena slots");
    }
    for slot_ref in probe_held {
        pool.complete_chunk(slot_ref, false).unwrap();
    }
    for w in 0..NUM_WORKERS {
        pool.finish_request(probe_base + w as u32);
    }

    pool.shutdown();
}

#[derive(Debug)]
struct TrackedConn {
    id: u64,
    tenant_id: u32,
    node_id: u32,
    role: TargetRole,
    created_epoch: u64,
    healthy: AtomicBool,
    tx_clean: AtomicBool,
    reset_ok: AtomicBool,
    ever_dirty: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    close_count: Arc<AtomicU32>,
    created_ms: u64,
    last_used_ms: u64,
}

struct ConnRecord {
    ever_dirty: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
    close_count: Arc<AtomicU32>,
}

impl TrackedConn {
    fn new(
        id: u64,
        tenant_id: u32,
        node_id: u32,
        role: TargetRole,
        created_epoch: u64,
        now_ms: u64,
    ) -> (Self, ConnRecord) {
        let ever_dirty = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicBool::new(false));
        let close_count = Arc::new(AtomicU32::new(0));
        let conn = Self {
            id,
            tenant_id,
            node_id,
            role,
            created_epoch,
            healthy: AtomicBool::new(true),
            tx_clean: AtomicBool::new(true),
            reset_ok: AtomicBool::new(true),
            ever_dirty: Arc::clone(&ever_dirty),
            closed: Arc::clone(&closed),
            close_count: Arc::clone(&close_count),
            created_ms: now_ms,
            last_used_ms: now_ms,
        };
        let rec = ConnRecord {
            ever_dirty,
            closed,
            close_count,
        };
        (conn, rec)
    }
}

impl PoolableResource for TrackedConn {
    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire) && !self.closed.load(Ordering::Acquire)
    }

    fn is_tx_clean(&self) -> bool {
        self.tx_clean.load(Ordering::Acquire)
    }

    fn reset_session(&mut self) -> bool {
        self.reset_ok.load(Ordering::Acquire)
    }

    fn close(&mut self) {
        self.healthy.store(false, Ordering::Release);
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.close_count.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn created_at_ms(&self) -> u64 {
        self.created_ms
    }

    fn last_used_at_ms(&self) -> u64 {
        self.last_used_ms
    }

    fn touch_at_ms(&mut self, now_ms: u64) {
        self.last_used_ms = now_ms;
    }
}

fn build_cluster_snapshot(epoch: u64, leader: u32, dead_node: Option<u32>) -> TopologySnapshot {
    let nodes: Vec<NodeInfo> = (1..=3u32)
        .map(|id| NodeInfo {
            id: NodeId(id),
            client_addr: format!("10.0.1.{id}:5432"),
            peer_addr: format!("10.0.1.{id}:9432"),
            domain: FailureDomain::default(),
            alive: dead_node != Some(id),
        })
        .collect();
    let standby = (leader % 3) + 1;
    let tablet = TabletTopology {
        tablet_id: TabletId(1),
        table_id: TableId(1),
        bucket_id: BucketId(0),
        min_key: Vec::new(),
        max_key: Vec::new(),
        mode: TopologyMode::Quorum,
        leader: Some(NodeId(leader)),
        hot_standby: Some(NodeId(standby)),
        replicas: (1..=3u32)
            .map(|id| ReplicaDesc {
                node_id: NodeId(id),
                core_id: CoreId(0),
                role: if id == standby {
                    ReplicaRole::HotStandby
                } else {
                    ReplicaRole::Voter
                },
            })
            .collect(),
        lease_deadline_ns: 0,
        epoch: TopologyEpoch(epoch),
    };
    TopologySnapshot::build(
        TopologyEpoch(epoch),
        TopologyMode::Quorum,
        NodeId(leader),
        nodes,
        vec![tablet],
    )
}

#[test]
fn theorem10_dirty_tx_lease_non_leakage_and_failover_drain() {
    let cfg = PoolConfig {
        max_idle_per_key: 8,
        idle_timeout_ms: 5_000,
        max_lifetime_ms: 30_000,
        max_conns_per_tenant: 16,
        max_streams_per_conn: 4,
        prewarm_per_lane: 2,
    };
    let mgr = ZenonPoolManager::<TrackedConn>::new(4, cfg);

    let mut epoch = 1u64;
    let mut leader = 1u32;
    let watch = TopologyWatch::new(build_cluster_snapshot(epoch, leader, None));
    let init_report = mgr.sync_topology(&watch);
    assert!(init_report.epoch_advanced);
    assert_eq!(init_report.new_epoch, TopologyEpoch(1));

    let mut rng = SimRng::new(0x5A30_0020);
    let mut now_ms = 1_000u64;
    let mut next_conn_id = 1u64;
    let mut records: BTreeMap<u64, ConnRecord> = BTreeMap::new();
    let mut active_tx: Vec<TxLease<TrackedConn>> = Vec::new();
    let mut active_sess: Vec<SessionLease<TrackedConn>> = Vec::new();
    let mut active_peer: Vec<PeerStreamLease<TrackedConn>> = Vec::new();

    let mut clean_reuses = 0usize;
    let mut dirty_drops = 0usize;
    let mut failovers = 0usize;
    let mut quota_hits = 0usize;

    for _step in 0..240 {
        now_ms += 25;
        let op = rng.range(100);

        if op < 30 {
            let tenant_id = 1 + rng.range(4) as u32;
            let lane = rng.range(4);
            let use_leader = rng.range(100) < 70;
            let (node_id, role) = if use_leader {
                (leader, TargetRole::Leader)
            } else {
                ((leader % 3) + 1, TargetRole::Voter)
            };
            let key = ZenonPoolKey::new(
                node_id,
                lane as u16,
                role,
                PoolMode::Transaction,
                tenant_id,
                1,
                epoch,
            );
            match mgr.acquire_tx(lane, &key, now_ms) {
                Ok(Some(mut lease)) => {
                    assert_eq!(lease.tenant_id, tenant_id);
                    assert_eq!(lease.node_id, node_id);
                    assert_eq!(lease.role, role);
                    assert_eq!(lease.created_epoch, epoch);
                    assert!(!lease.ever_dirty.load(Ordering::Acquire));
                    assert!(!lease.closed.load(Ordering::Acquire));
                    assert!(lease.is_healthy());
                    assert!(lease.is_tx_clean());
                    clean_reuses += 1;
                    lease.mark_in_tx();
                    active_tx.push(lease);
                }
                Ok(None) => {
                    let cid = next_conn_id;
                    next_conn_id += 1;
                    let (conn, rec) =
                        TrackedConn::new(cid, tenant_id, node_id, role, epoch, now_ms);
                    records.insert(cid, rec);
                    match mgr.wrap_tx(lane, key, conn, now_ms) {
                        Ok(mut lease) => {
                            lease.mark_in_tx();
                            active_tx.push(lease);
                        }
                        Err(ZenonError::QuotaExceeded(_)) => {
                            assert!(records[&cid].closed.load(Ordering::Acquire));
                            quota_hits += 1;
                        }
                        Err(e) => panic!("unexpected wrap_tx error: {e}"),
                    }
                }
                Err(ZenonError::QuotaExceeded(_)) => {
                    quota_hits += 1;
                }
                Err(e) => panic!("unexpected acquire_tx error: {e}"),
            }
        } else if op < 45 {
            let tenant_id = 1 + rng.range(4) as u32;
            let lane = rng.range(4);
            let key = ZenonPoolKey::new(
                leader,
                lane as u16,
                TargetRole::Leader,
                PoolMode::Session,
                tenant_id,
                1,
                epoch,
            );
            match mgr.acquire_session(lane, &key, now_ms) {
                Ok(Some(lease)) => {
                    assert_eq!(lease.tenant_id, tenant_id);
                    assert_eq!(lease.node_id, leader);
                    assert_eq!(lease.created_epoch, epoch);
                    assert!(!lease.ever_dirty.load(Ordering::Acquire));
                    assert!(!lease.closed.load(Ordering::Acquire));
                    clean_reuses += 1;
                    active_sess.push(lease);
                }
                Ok(None) => {
                    let cid = next_conn_id;
                    next_conn_id += 1;
                    let (conn, rec) =
                        TrackedConn::new(cid, tenant_id, leader, TargetRole::Leader, epoch, now_ms);
                    records.insert(cid, rec);
                    match mgr.wrap_session(lane, key, conn, now_ms) {
                        Ok(lease) => active_sess.push(lease),
                        Err(ZenonError::QuotaExceeded(_)) => {
                            assert!(records[&cid].closed.load(Ordering::Acquire));
                            quota_hits += 1;
                        }
                        Err(e) => panic!("unexpected wrap_session error: {e}"),
                    }
                }
                Err(ZenonError::QuotaExceeded(_)) => quota_hits += 1,
                Err(e) => panic!("unexpected acquire_session error: {e}"),
            }
        } else if op < 58 {
            let tenant_id = 1 + rng.range(4) as u32;
            let lane = rng.range(4);
            let key = ZenonPoolKey::new(
                leader,
                lane as u16,
                TargetRole::Leader,
                PoolMode::Transaction,
                tenant_id,
                2,
                epoch,
            );
            match mgr.acquire_peer_stream(lane, &key) {
                Ok(Some(lease)) => {
                    assert_eq!(lease.tenant_id, tenant_id);
                    assert_eq!(lease.node_id, leader);
                    assert_eq!(lease.created_epoch, epoch);
                    assert!(!lease.ever_dirty.load(Ordering::Acquire));
                    assert!(!lease.closed.load(Ordering::Acquire));
                    clean_reuses += 1;
                    active_peer.push(lease);
                }
                Ok(None) => {
                    let cid = next_conn_id;
                    next_conn_id += 1;
                    let (conn, rec) =
                        TrackedConn::new(cid, tenant_id, leader, TargetRole::Leader, epoch, now_ms);
                    records.insert(cid, rec);
                    if mgr.register_peer_conn(lane, key, conn, now_ms).is_ok()
                        && let Ok(Some(lease)) = mgr.acquire_peer_stream(lane, &key)
                    {
                        assert_eq!(lease.id, cid);
                        active_peer.push(lease);
                    }
                }
                Err(ZenonError::QuotaExceeded(_)) => quota_hits += 1,
                Err(e) => panic!("unexpected acquire_peer_stream error: {e}"),
            }
        } else if op < 76 {
            if !active_tx.is_empty() && rng.range(100) < 60 {
                let idx = rng.range(active_tx.len());
                let mut lease = active_tx.remove(idx);
                let cid = lease.id;
                let was_draining = mgr.core().is_bucket_draining(lease.lane, &lease.key);
                lease.mark_tx_clean();
                lease.set_release_time_ms(now_ms);
                drop(lease);
                if was_draining {
                    assert!(
                        records[&cid].closed.load(Ordering::Acquire),
                        "in-flight tx lease returned to draining bucket must close immediately"
                    );
                }
            } else if !active_sess.is_empty() && rng.range(100) < 50 {
                let idx = rng.range(active_sess.len());
                let mut lease = active_sess.remove(idx);
                lease.mark_tx_clean();
                lease.set_release_time_ms(now_ms);
                drop(lease);
            } else if !active_peer.is_empty() {
                let idx = rng.range(active_peer.len());
                let mut lease = active_peer.remove(idx);
                lease.mark_tx_clean();
                drop(lease);
            }
        } else if op < 92 {
            let pick = rng.range(3);
            if pick == 0 && !active_tx.is_empty() {
                let idx = rng.range(active_tx.len());
                let mut lease = active_tx.remove(idx);
                let cid = lease.id;
                lease.ever_dirty.store(true, Ordering::Release);
                match rng.range(4) {
                    0 => lease.mark_in_tx(),
                    1 => lease.mark_poisoned(),
                    2 => lease.tx_clean.store(false, Ordering::Release),
                    _ => lease.healthy.store(false, Ordering::Release),
                }
                drop(lease);
                assert!(
                    records[&cid].closed.load(Ordering::Acquire),
                    "dirty TxLease must close underlying conn immediately"
                );
                assert_eq!(records[&cid].close_count.load(Ordering::Acquire), 1);
                dirty_drops += 1;
            } else if pick == 1 && !active_sess.is_empty() {
                let idx = rng.range(active_sess.len());
                let mut lease = active_sess.remove(idx);
                let cid = lease.id;
                lease.ever_dirty.store(true, Ordering::Release);
                if rng.range(2) == 0 {
                    lease.mark_in_tx();
                } else {
                    lease.reset_ok.store(false, Ordering::Release);
                }
                drop(lease);
                assert!(
                    records[&cid].closed.load(Ordering::Acquire),
                    "dirty SessionLease must close underlying conn immediately"
                );
                assert_eq!(records[&cid].close_count.load(Ordering::Acquire), 1);
                dirty_drops += 1;
            } else if !active_peer.is_empty() {
                let idx = rng.range(active_peer.len());
                let mut lease = active_peer.remove(idx);
                let key = lease.key;
                let lane = lease.lane;
                let poisoned_id = lease.id;
                lease.ever_dirty.store(true, Ordering::Release);
                if rng.range(2) == 0 {
                    lease.mark_in_tx();
                } else {
                    lease.mark_poisoned();
                }
                drop(lease);
                assert_ne!(mgr.mux().goaway_mask_for_key(lane, &key), 0);
                if let Ok(Some(next_lease)) = mgr.acquire_peer_stream(lane, &key) {
                    assert_ne!(
                        next_lease.id, poisoned_id,
                        "poisoned peer mux conn must never be re-leased"
                    );
                    drop(next_lease);
                }
                mgr.sweep_lane(lane, now_ms);
                dirty_drops += 1;
            }
        } else {
            let old_leader = leader;
            let old_epoch = epoch;
            leader = (leader % 3) + 1;
            epoch += 1;
            let snap = build_cluster_snapshot(epoch, leader, Some(old_leader));
            watch.publish(Arc::new(snap));
            let report = mgr.sync_topology(&watch);
            assert!(report.epoch_advanced);
            assert_eq!(report.old_epoch, TopologyEpoch(old_epoch));
            assert_eq!(report.new_epoch, TopologyEpoch(epoch));
            failovers += 1;

            for tenant_id in 1..=4u32 {
                for lane in 0..4usize {
                    let dead_key = ZenonPoolKey::new(
                        old_leader,
                        lane as u16,
                        TargetRole::Leader,
                        PoolMode::Transaction,
                        tenant_id,
                        1,
                        old_epoch,
                    );
                    assert_eq!(mgr.core().idle_for_key(lane, &dead_key), 0);
                    if let Ok(got) = mgr.acquire_tx(lane, &dead_key, now_ms) {
                        assert!(
                            got.is_none(),
                            "failed-over leader bucket must yield zero idle connections"
                        );
                    }
                    let new_key = ZenonPoolKey::new(
                        leader,
                        lane as u16,
                        TargetRole::Leader,
                        PoolMode::Transaction,
                        tenant_id,
                        1,
                        epoch,
                    );
                    if let Ok(Some(l)) = mgr.acquire_tx(lane, &new_key, now_ms) {
                        assert_eq!(l.created_epoch, epoch);
                        drop(l);
                    }
                }
            }
        }

        if rng.range(100) < 15 {
            mgr.sweep_lane(rng.range(4), now_ms);
        }
    }

    drop(active_tx);
    drop(active_sess);
    drop(active_peer);

    now_ms += cfg.idle_timeout_ms + 1_000;
    for lane in 0..4usize {
        mgr.sweep_lane(lane, now_ms);
    }

    epoch += 1;
    let all_dead = TopologySnapshot::build(
        TopologyEpoch(epoch),
        TopologyMode::Quorum,
        NodeId(leader),
        (1..=3u32)
            .map(|id| NodeInfo {
                id: NodeId(id),
                client_addr: format!("10.0.1.{id}:5432"),
                peer_addr: format!("10.0.1.{id}:9432"),
                domain: FailureDomain::default(),
                alive: false,
            })
            .collect(),
        Vec::new(),
    );
    watch.publish(Arc::new(all_dead));
    let final_drain = mgr.sync_topology(&watch);
    assert!(final_drain.epoch_advanced);
    for lane in 0..4usize {
        mgr.sweep_lane(lane, now_ms);
    }

    for tenant_id in 1..=4u32 {
        assert_eq!(mgr.active_conns_for_tenant(tenant_id), 0);
    }
    let stats = mgr.stats();
    assert_eq!(stats.idle_conns, 0);
    assert_eq!(stats.mux_conns, 0);
    assert_eq!(stats.mux_active_streams, 0);

    for (cid, rec) in &records {
        assert!(
            rec.closed.load(Ordering::Acquire),
            "connection {cid} was not closed after final drain"
        );
        assert_eq!(
            rec.close_count.load(Ordering::Acquire),
            1,
            "connection {cid} closed {} times",
            rec.close_count.load(Ordering::Acquire)
        );
        if rec.ever_dirty.load(Ordering::Acquire) {
            assert!(rec.closed.load(Ordering::Acquire));
        }
    }

    assert!(clean_reuses > 0);
    assert!(dirty_drops > 0);
    assert!(failovers >= 5);
    assert!(quota_hits < 1000);
}
