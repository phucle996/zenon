use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use zenon_core::{CoreId, Lsn, RaftTerm, TabletId, TxId, pin_thread_to_core};
use zenon_wal::{
    CoreWal, LinuxKernelEnv, PerCoreRingWal, PerCoreRingWalConfig, RingRecordKind, WalConfig,
    WalRecord, WalRecordKind,
};

const HOT_TABLE_U64S: usize = 8192;
const HOT_LOOKUPS_PER_TX: usize = 64;

struct BenchArgs {
    dir: PathBuf,
    mode: String,
    conns: usize,
    duration_s: u64,
    payload_bytes: usize,
}

fn parse_args() -> BenchArgs {
    let mut args = BenchArgs {
        dir: PathBuf::from("/tmp/zenon_wal_poc_bench"),
        mode: "all".to_string(),
        conns: 16,
        duration_s: 6,
        payload_bytes: 128,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--dir" => {
                if let Some(v) = it.next() {
                    args.dir = PathBuf::from(v);
                }
            }
            "--mode" => {
                if let Some(v) = it.next() {
                    args.mode = v;
                }
            }
            "--conns" => {
                if let Some(v) = it.next() {
                    args.conns = v.parse().unwrap_or(16).max(1);
                }
            }
            "--duration" => {
                if let Some(v) = it.next() {
                    args.duration_s = v.parse().unwrap_or(6).max(1);
                }
            }
            "--payload-bytes" => {
                if let Some(v) = it.next() {
                    args.payload_bytes = v.parse().unwrap_or(128).max(8);
                }
            }
            _ => {}
        }
    }
    args
}

struct ModeStats {
    mode: &'static str,
    cores: usize,
    qd: usize,
    conns: usize,
    payload_bytes: usize,
    use_nt_store: bool,
    rwf_dsync_active: bool,
    fixed_bufs: bool,
    elapsed_s: f64,
    ops: u64,
    wal_batches: u64,
    lookup_ns_per_op: f64,
    lats_us: Vec<u64>,
}

fn percentile_us(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn print_json(mut s: ModeStats) {
    s.lats_us.sort_unstable();
    let qps = (s.ops as f64) / s.elapsed_s.max(1e-9);
    println!(
        "{{\"mode\":\"{}\",\"cores\":{},\"qd\":{},\"conns\":{},\"payload_bytes\":{},\"use_nt_store\":{},\"rwf_dsync\":{},\"fixed_bufs\":{},\"elapsed_s\":{:.3},\"ops\":{},\"qps\":{:.1},\"wal_batches\":{},\"p50_us\":{},\"p95_us\":{},\"p99_us\":{},\"p999_us\":{},\"lookup_ns_per_op\":{:.2}}}",
        s.mode,
        s.cores,
        s.qd,
        s.conns,
        s.payload_bytes,
        s.use_nt_store,
        s.rwf_dsync_active,
        s.fixed_bufs,
        s.elapsed_s,
        s.ops,
        qps,
        s.wal_batches,
        percentile_us(&s.lats_us, 0.50),
        percentile_us(&s.lats_us, 0.95),
        percentile_us(&s.lats_us, 0.99),
        percentile_us(&s.lats_us, 0.999),
        s.lookup_ns_per_op,
    );
}

struct ClientWaiter {
    done_seq: AtomicU64,
    thread: thread::Thread,
}

struct MpscTxReq {
    tx_id: u64,
    seq: u64,
    payload: Vec<u8>,
    waiter: Arc<ClientWaiter>,
}

fn reset_dir(path: &Path) {
    let _ = std::fs::remove_dir_all(path);
    std::fs::create_dir_all(path).expect("create bench dir");
}

fn num_online_cpus() -> usize {
    thread::available_parallelism().map_or(1, |n| n.get())
}

fn best_effort_pin(core_idx: usize) {
    let cpu = core_idx % num_online_cpus();
    let _ = pin_thread_to_core(CoreId(cpu as u16));
}

fn run_legacy_1writer_qd1(
    dir: &Path,
    conns: usize,
    duration_s: u64,
    payload_bytes: usize,
) -> ModeStats {
    let mode_dir = dir.join("legacy_1writer_qd1");
    reset_dir(&mode_dir);

    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<MpscTxReq>();
    let batches = Arc::new(AtomicU64::new(0));
    let writer_ready = Arc::new(AtomicBool::new(false));

    let w_stop = Arc::clone(&stop);
    let w_batches = Arc::clone(&batches);
    let w_ready = Arc::clone(&writer_ready);
    let w_dir = mode_dir.clone();

    let writer_handle = thread::spawn(move || {
        best_effort_pin(0);
        let cfg = WalConfig {
            segment_size: 64 * 1024 * 1024,
            batch_buf_size: 256 * 1024,
            gc_live_ratio_threshold: 0.5,
        };
        let env = LinuxKernelEnv::new(1).expect("linux env");
        let mut wal = CoreWal::open(env, &w_dir, cfg).expect("open core wal");
        w_ready.store(true, Ordering::Release);

        let mut pending: Vec<MpscTxReq> = Vec::with_capacity(64);
        let mut lsn = 1u64;

        loop {
            pending.clear();
            match rx.recv_timeout(Duration::from_millis(2)) {
                Ok(req) => pending.push(req),
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if w_stop.load(Ordering::Acquire) {
                        break;
                    }
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            while pending.len() < 64 {
                match rx.try_recv() {
                    Ok(req) => pending.push(req),
                    Err(_) => break,
                }
            }

            for req in &pending {
                let rec = WalRecord {
                    kind: WalRecordKind::Put,
                    tablet_id: TabletId(1),
                    raft_term: RaftTerm(1),
                    tablet_lsn: Lsn(lsn),
                    tx_id: TxId(req.tx_id),
                    payload: req.payload.clone(),
                };
                wal.append_record(&rec);
                lsn += 1;
            }
            wal.flush_group_commit(true).expect("legacy wal flush");
            w_batches.fetch_add(1, Ordering::Relaxed);

            if wal.sealed_segment_count() >= 2 {
                let _ = wal.gc_before(&[(TabletId(1), Lsn(lsn.saturating_sub(1)))]);
            }

            for req in pending.drain(..) {
                req.waiter.done_seq.store(req.seq, Ordering::Release);
                req.waiter.thread.unpark();
            }
        }
        let _ = wal.close();
    });

    while !writer_ready.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(1));
    }

    let start = Instant::now();
    let total_ops = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::with_capacity(conns);
    for tid in 0..conns {
        let c_tx = tx.clone();
        let c_stop = Arc::clone(&stop);
        let c_ops = Arc::clone(&total_ops);
        handles.push(thread::spawn(move || {
            let waiter = Arc::new(ClientWaiter {
                done_seq: AtomicU64::new(0),
                thread: thread::current(),
            });
            let template = vec![(tid as u8) ^ 0x5A; payload_bytes];
            let mut lats = Vec::with_capacity(65_536);
            let mut seq = 0u64;
            while !c_stop.load(Ordering::Relaxed) {
                seq += 1;
                let tx_id = ((tid as u64) << 40) | seq;
                let t0 = Instant::now();
                if c_tx
                    .send(MpscTxReq {
                        tx_id,
                        seq,
                        payload: template.clone(),
                        waiter: Arc::clone(&waiter),
                    })
                    .is_err()
                {
                    break;
                }
                while waiter.done_seq.load(Ordering::Acquire) < seq {
                    if c_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::park_timeout(Duration::from_millis(5));
                }
                if waiter.done_seq.load(Ordering::Acquire) >= seq {
                    let us = t0.elapsed().as_micros() as u64;
                    c_ops.fetch_add(1, Ordering::Relaxed);
                    if lats.len() < 250_000 {
                        lats.push(us);
                    }
                }
            }
            lats
        }));
    }
    drop(tx);

    thread::sleep(Duration::from_secs(duration_s));
    stop.store(true, Ordering::Release);

    let mut all_lats = Vec::new();
    for h in handles {
        all_lats.extend(h.join().unwrap_or_default());
    }
    let _ = writer_handle.join();
    let elapsed_s = start.elapsed().as_secs_f64();

    let _ = std::fs::remove_dir_all(&mode_dir);
    ModeStats {
        mode: "legacy_1writer_qd1",
        cores: 1,
        qd: 1,
        conns,
        payload_bytes,
        use_nt_store: false,
        rwf_dsync_active: false,
        fixed_bufs: true,
        elapsed_s,
        ops: total_ops.load(Ordering::Relaxed),
        wal_batches: batches.load(Ordering::Relaxed),
        lookup_ns_per_op: 0.0,
        lats_us: all_lats,
    }
}

fn run_ring_1core(
    mode_name: &'static str,
    dir: &Path,
    conns: usize,
    duration_s: u64,
    payload_bytes: usize,
    qd: usize,
) -> ModeStats {
    let mode_dir = dir.join(mode_name);
    reset_dir(&mode_dir);

    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel::<MpscTxReq>();
    let batches = Arc::new(AtomicU64::new(0));
    let writer_ready = Arc::new(AtomicBool::new(false));
    let rwf_flag = Arc::new(AtomicBool::new(false));
    let fixed_flag = Arc::new(AtomicBool::new(false));

    let w_stop = Arc::clone(&stop);
    let w_batches = Arc::clone(&batches);
    let w_ready = Arc::clone(&writer_ready);
    let w_rwf = Arc::clone(&rwf_flag);
    let w_fixed = Arc::clone(&fixed_flag);
    let w_dir = mode_dir.clone();

    let writer_handle = thread::spawn(move || {
        best_effort_pin(0);
        let cfg = PerCoreRingWalConfig {
            core_id: 0,
            num_segments: 8,
            segment_bytes: 16 * 1024 * 1024,
            queue_depth: qd,
            use_nt_store: false,
            use_rwf_dsync: true,
        };
        let mut wal = PerCoreRingWal::open(&w_dir, cfg).expect("open ring wal");
        w_rwf.store(wal.rwf_dsync_active(), Ordering::Release);
        w_fixed.store(wal.buffers_registered(), Ordering::Release);
        w_ready.store(true, Ordering::Release);

        let max_batch = if qd == 1 {
            64
        } else {
            (conns / qd).clamp(1, 16)
        };
        let mut pending: Vec<MpscTxReq> = Vec::with_capacity(max_batch);
        let mut records: Vec<RingRecordKind> = Vec::with_capacity(max_batch);
        let mut tx_ids: Vec<u64> = Vec::with_capacity(max_batch);
        let mut done_txs: Vec<u64> = Vec::with_capacity(64);
        let mut inflight_waiters: std::collections::HashMap<u64, (u64, Arc<ClientWaiter>)> =
            std::collections::HashMap::with_capacity(conns * 2);
        let mut lsn = 1u64;

        loop {
            if wal.in_flight() > 0 {
                done_txs.clear();
                wal.poll_completions_into(0, &mut done_txs)
                    .expect("poll non-blocking");
                for tid in done_txs.drain(..) {
                    if let Some((seq, waiter)) = inflight_waiters.remove(&tid) {
                        waiter.done_seq.store(seq, Ordering::Release);
                        waiter.thread.unpark();
                    }
                }
            }

            let mut submitted_any = false;
            while wal.can_submit() {
                pending.clear();
                if let Ok(req) = rx.try_recv() {
                    pending.push(req);
                } else {
                    break;
                }
                while pending.len() < max_batch {
                    match rx.try_recv() {
                        Ok(req) => pending.push(req),
                        Err(_) => break,
                    }
                }

                records.clear();
                tx_ids.clear();
                for req in pending.drain(..) {
                    let tx_id = req.tx_id;
                    records.push(RingRecordKind::Data {
                        tablet_id: 1,
                        raft_term: 1,
                        tablet_lsn: lsn,
                        hlc_ts: lsn * 10,
                        tx_id,
                        payload: req.payload,
                    });
                    tx_ids.push(tx_id);
                    inflight_waiters.insert(tx_id, (req.seq, req.waiter));
                    lsn += 1;
                }

                wal.submit_batch_async(&records, &tx_ids)
                    .expect("submit ring batch");
                w_batches.fetch_add(1, Ordering::Relaxed);
                submitted_any = true;
            }

            if wal.in_flight() > 0 && (!wal.can_submit() || !submitted_any) {
                done_txs.clear();
                wal.poll_completions_into(1, &mut done_txs)
                    .expect("poll wait 1");
                for tid in done_txs.drain(..) {
                    if let Some((seq, waiter)) = inflight_waiters.remove(&tid) {
                        waiter.done_seq.store(seq, Ordering::Release);
                        waiter.thread.unpark();
                    }
                }
                continue;
            }

            if wal.in_flight() == 0 && !submitted_any {
                if w_stop.load(Ordering::Acquire) {
                    break;
                }
                match rx.recv_timeout(Duration::from_millis(1)) {
                    Ok(req) => {
                        records.clear();
                        tx_ids.clear();
                        let tx_id = req.tx_id;
                        records.push(RingRecordKind::Data {
                            tablet_id: 1,
                            raft_term: 1,
                            tablet_lsn: lsn,
                            hlc_ts: lsn * 10,
                            tx_id,
                            payload: req.payload,
                        });
                        tx_ids.push(tx_id);
                        inflight_waiters.insert(tx_id, (req.seq, req.waiter));
                        lsn += 1;
                        wal.submit_batch_async(&records, &tx_ids)
                            .expect("submit ring batch");
                        w_batches.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        }

        if let Ok(tail) = wal.flush_all() {
            for tid in tail {
                if let Some((seq, waiter)) = inflight_waiters.remove(&tid) {
                    waiter.done_seq.store(seq, Ordering::Release);
                    waiter.thread.unpark();
                }
            }
        }
    });

    while !writer_ready.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(1));
    }

    let start = Instant::now();
    let total_ops = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::with_capacity(conns);
    for tid in 0..conns {
        let c_tx = tx.clone();
        let c_stop = Arc::clone(&stop);
        let c_ops = Arc::clone(&total_ops);
        handles.push(thread::spawn(move || {
            let waiter = Arc::new(ClientWaiter {
                done_seq: AtomicU64::new(0),
                thread: thread::current(),
            });
            let template = vec![(tid as u8) ^ 0x3C; payload_bytes];
            let mut lats = Vec::with_capacity(65_536);
            let mut seq = 0u64;
            while !c_stop.load(Ordering::Relaxed) {
                seq += 1;
                let tx_id = ((tid as u64) << 40) | seq;
                let t0 = Instant::now();
                if c_tx
                    .send(MpscTxReq {
                        tx_id,
                        seq,
                        payload: template.clone(),
                        waiter: Arc::clone(&waiter),
                    })
                    .is_err()
                {
                    break;
                }
                while waiter.done_seq.load(Ordering::Acquire) < seq {
                    if c_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::park_timeout(Duration::from_millis(5));
                }
                if waiter.done_seq.load(Ordering::Acquire) >= seq {
                    let us = t0.elapsed().as_micros() as u64;
                    c_ops.fetch_add(1, Ordering::Relaxed);
                    if lats.len() < 250_000 {
                        lats.push(us);
                    }
                }
            }
            lats
        }));
    }
    drop(tx);

    thread::sleep(Duration::from_secs(duration_s));
    stop.store(true, Ordering::Release);

    let mut all_lats = Vec::new();
    for h in handles {
        all_lats.extend(h.join().unwrap_or_default());
    }
    let _ = writer_handle.join();
    let elapsed_s = start.elapsed().as_secs_f64();

    let _ = std::fs::remove_dir_all(&mode_dir);
    ModeStats {
        mode: mode_name,
        cores: 1,
        qd,
        conns,
        payload_bytes,
        use_nt_store: false,
        rwf_dsync_active: rwf_flag.load(Ordering::Acquire),
        fixed_bufs: fixed_flag.load(Ordering::Acquire),
        elapsed_s,
        ops: total_ops.load(Ordering::Relaxed),
        wal_batches: batches.load(Ordering::Relaxed),
        lookup_ns_per_op: 0.0,
        lats_us: all_lats,
    }
}

struct ShardBenchOut {
    ops: u64,
    batches: u64,
    lookup_ops: u64,
    lookup_ns: u64,
    rwf_dsync: bool,
    fixed_bufs: bool,
    lats_us: Vec<u64>,
}

fn run_ring_4core(
    mode_name: &'static str,
    dir: &Path,
    conns: usize,
    duration_s: u64,
    payload_bytes: usize,
    use_nt_store: bool,
) -> ModeStats {
    let mode_dir = dir.join(mode_name);
    reset_dir(&mode_dir);

    let cores = 4usize;
    let qd = 8usize;
    let stop = Arc::new(AtomicBool::new(false));
    let ready_count = Arc::new(AtomicU64::new(0));
    let go = Arc::new(AtomicBool::new(false));

    let mut handles = Vec::with_capacity(cores);
    for core_idx in 0..cores {
        let local_conns = (conns / cores) + usize::from(core_idx < (conns % cores));
        let local_conns = local_conns.max(1);
        let c_stop = Arc::clone(&stop);
        let c_ready = Arc::clone(&ready_count);
        let c_go = Arc::clone(&go);
        let c_dir = mode_dir.clone();

        handles.push(thread::spawn(move || {
            best_effort_pin(core_idx);
            let cfg = PerCoreRingWalConfig {
                core_id: core_idx as u16,
                num_segments: 8,
                segment_bytes: 16 * 1024 * 1024,
                queue_depth: qd,
                use_nt_store,
                use_rwf_dsync: true,
            };
            let mut wal = PerCoreRingWal::open(&c_dir, cfg).expect("open per-core ring wal");
            let rwf_dsync = wal.rwf_dsync_active();
            let fixed_bufs = wal.buffers_registered();

            let mut hot_table = vec![0u64; HOT_TABLE_U64S];
            for (i, slot) in hot_table.iter_mut().enumerate() {
                *slot = ((i.wrapping_mul(2654435761)) & (HOT_TABLE_U64S - 1)) as u64;
            }

            c_ready.fetch_add(1, Ordering::Release);
            while !c_go.load(Ordering::Acquire) {
                thread::yield_now();
            }

            let max_batch = (local_conns / qd).clamp(1, 8);
            let mut client_pending = vec![false; local_conns];
            let mut client_start: Vec<Instant> = vec![Instant::now(); local_conns];
            let mut tx_to_client: Vec<usize> = vec![0; 1024];
            let mut ready_clients: Vec<usize> = (0..local_conns).collect();
            let mut records: Vec<RingRecordKind> = Vec::with_capacity(max_batch);
            let mut tx_ids: Vec<u64> = Vec::with_capacity(max_batch);
            let mut done_txs: Vec<u64> = Vec::with_capacity(64);
            let mut lats = Vec::with_capacity(65_536);

            let template = vec![(core_idx as u8) ^ 0xA5; payload_bytes];
            let mut lsn = 1u64;
            let mut tx_seq = 1u64;
            let mut ops = 0u64;
            let mut batches = 0u64;
            let mut lookup_ops = 0u64;
            let mut lookup_ns = 0u64;
            let mut idx = (core_idx * 997) & (HOT_TABLE_U64S - 1);
            let mut acc = 0u64;

            while !c_stop.load(Ordering::Relaxed) {
                let mut submitted = false;
                while wal.can_submit() && !ready_clients.is_empty() {
                    records.clear();
                    tx_ids.clear();
                    let take = ready_clients.len().min(max_batch);
                    let t_lkp = Instant::now();
                    for _ in 0..take {
                        let cid = ready_clients.pop().unwrap();
                        client_pending[cid] = true;
                        client_start[cid] = Instant::now();

                        for _ in 0..HOT_LOOKUPS_PER_TX {
                            let v = hot_table[idx];
                            acc = acc.wrapping_add(v);
                            idx = ((v as usize).wrapping_add(13)) & (HOT_TABLE_U64S - 1);
                        }
                        lookup_ops += HOT_LOOKUPS_PER_TX as u64;

                        let tx_id = tx_seq;
                        tx_seq += 1;
                        tx_to_client[(tx_id as usize) & 1023] = cid;

                        records.push(RingRecordKind::Data {
                            tablet_id: (core_idx as u64) + 1,
                            raft_term: 1,
                            tablet_lsn: lsn,
                            hlc_ts: lsn * 10 + (core_idx as u64),
                            tx_id,
                            payload: template.clone(),
                        });
                        tx_ids.push(tx_id);
                        lsn += 1;
                    }
                    lookup_ns += t_lkp.elapsed().as_nanos() as u64;

                    wal.submit_batch_async(&records, &tx_ids)
                        .expect("submit 4core batch");
                    batches += 1;
                    submitted = true;
                }

                let wait_min = if !wal.can_submit() || ready_clients.is_empty() || !submitted {
                    1
                } else {
                    0
                };
                if wal.in_flight() > 0 {
                    done_txs.clear();
                    wal.poll_completions_into(wait_min, &mut done_txs)
                        .expect("poll 4core completions");
                    for tid in done_txs.drain(..) {
                        let cid = tx_to_client[(tid as usize) & 1023];
                        if client_pending[cid] {
                            client_pending[cid] = false;
                            let us = client_start[cid].elapsed().as_micros() as u64;
                            ops += 1;
                            if lats.len() < 125_000 {
                                lats.push(us);
                            }
                            ready_clients.push(cid);
                        }
                    }
                }
            }

            std::hint::black_box(acc);
            if let Ok(tail) = wal.flush_all() {
                for tid in tail {
                    let cid = tx_to_client[(tid as usize) & 1023];
                    if client_pending[cid] {
                        client_pending[cid] = false;
                        ops += 1;
                    }
                }
            }

            ShardBenchOut {
                ops,
                batches,
                lookup_ops,
                lookup_ns,
                rwf_dsync,
                fixed_bufs,
                lats_us: lats,
            }
        }));
    }

    while ready_count.load(Ordering::Acquire) < cores as u64 {
        thread::sleep(Duration::from_millis(1));
    }
    let start = Instant::now();
    go.store(true, Ordering::Release);
    thread::sleep(Duration::from_secs(duration_s));
    stop.store(true, Ordering::Release);

    let mut total_ops = 0u64;
    let mut total_batches = 0u64;
    let mut total_lookup_ops = 0u64;
    let mut total_lookup_ns = 0u64;
    let mut rwf_dsync = true;
    let mut fixed_bufs = true;
    let mut all_lats = Vec::new();

    for h in handles {
        let out = h.join().expect("join core shard");
        total_ops += out.ops;
        total_batches += out.batches;
        total_lookup_ops += out.lookup_ops;
        total_lookup_ns += out.lookup_ns;
        rwf_dsync &= out.rwf_dsync;
        fixed_bufs &= out.fixed_bufs;
        all_lats.extend(out.lats_us);
    }
    let elapsed_s = start.elapsed().as_secs_f64();
    let lookup_ns_per_op = if total_lookup_ops > 0 {
        (total_lookup_ns as f64) / (total_lookup_ops as f64)
    } else {
        0.0
    };

    let _ = std::fs::remove_dir_all(&mode_dir);
    ModeStats {
        mode: mode_name,
        cores,
        qd,
        conns,
        payload_bytes,
        use_nt_store,
        rwf_dsync_active: rwf_dsync,
        fixed_bufs,
        elapsed_s,
        ops: total_ops,
        wal_batches: total_batches,
        lookup_ns_per_op,
        lats_us: all_lats,
    }
}

fn main() {
    let args = parse_args();
    let run_mode = |m: &str| args.mode == "all" || args.mode == m;

    if run_mode("legacy_1writer_qd1") {
        print_json(run_legacy_1writer_qd1(
            &args.dir,
            args.conns,
            args.duration_s,
            args.payload_bytes,
        ));
    }
    if run_mode("ring_1core_dsync_qd1") {
        print_json(run_ring_1core(
            "ring_1core_dsync_qd1",
            &args.dir,
            args.conns,
            args.duration_s,
            args.payload_bytes,
            1,
        ));
    }
    if run_mode("ring_1core_dsync_qd8") {
        print_json(run_ring_1core(
            "ring_1core_dsync_qd8",
            &args.dir,
            args.conns,
            args.duration_s,
            args.payload_bytes,
            8,
        ));
    }
    if run_mode("ring_4core_dsync_qd8_reg") {
        print_json(run_ring_4core(
            "ring_4core_dsync_qd8_reg",
            &args.dir,
            args.conns,
            args.duration_s,
            args.payload_bytes,
            false,
        ));
    }
    if run_mode("ring_4core_dsync_qd8_nt") {
        print_json(run_ring_4core(
            "ring_4core_dsync_qd8_nt",
            &args.dir,
            args.conns,
            args.duration_s,
            args.payload_bytes,
            true,
        ));
    }
}
