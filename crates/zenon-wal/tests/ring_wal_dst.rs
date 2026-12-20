use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use zenon_core::{AlignedBuf, SECTOR_SIZE};
use zenon_wal::{
    CHUNK_FLAG_FIRST, CHUNK_FLAG_LAST, InOrderCommitBarrier, MAX_WAL_CHUNK_BYTES, PendingTxHandle,
    PerCoreRingWal, PerCoreRingWalConfig, RING_FIXED_SLOTS, RING_SLOT_BUF_BYTES, RingRecordKind,
    RingSlotPool, TX_FLAG_ABORTED, TX_FLAG_DURABLE, batch_encoded_sectors,
    encode_batch_into_sectors, encode_oversized_as_chunks, recover_multi_core_hlc_ordered,
    recover_ring_slot_bytes, recover_ring_slots, recover_ring_wal_dir, recover_ring_wal_multi_core,
};

struct SplitRng(u64);

impl SplitRng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0xA076_1D64_78BD_642F)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

fn data_rec(
    tablet_id: u64,
    raft_term: u64,
    lsn: u64,
    hlc_ts: u64,
    tx_id: u64,
    payload: Vec<u8>,
) -> RingRecordKind {
    RingRecordKind::Data {
        tablet_id,
        raft_term,
        tablet_lsn: lsn,
        hlc_ts,
        tx_id,
        payload,
    }
}

#[test]
fn pg_crash_recovery_and_checkpoint_replay() {
    let slot_bytes = 16 * SECTOR_SIZE;
    let mut disk_slots: Vec<AlignedBuf> = (0..4)
        .map(|_| AlignedBuf::new_zeroed(slot_bytes, SECTOR_SIZE))
        .collect();
    let mut scratch = [0u8; SECTOR_SIZE];
    let mut pool = RingSlotPool::new(4).unwrap();
    let mut barrier = InOrderCommitBarrier::new(4);

    assert_eq!(pool.active_slot(), 0);
    assert_eq!(pool.active_gen(), 1);
    assert!(!pool.needs_tail_checkpoint());

    let mut aborted_tx = PendingTxHandle {
        tx_id: 9999,
        hlc_ts: 50,
        batch_seq: 0,
        flags: 0,
    };
    aborted_tx.mark_aborted();
    assert!(aborted_tx.is_aborted());
    assert!(!aborted_tx.is_durable());
    assert_eq!(aborted_tx.flags & TX_FLAG_ABORTED, TX_FLAG_ABORTED);

    let mut lsn = 1u64;
    let mut durable_txs = Vec::new();
    let mut freed = Vec::new();

    for slot_round in 0..3usize {
        let cur_slot = pool.active_slot();
        let cur_gen = pool.active_gen();
        let mut seq = 0u32;

        for batch_i in 0..4u32 {
            let tx_id = (slot_round as u64) * 100 + (batch_i as u64) + 1;
            let rec = data_rec(1, 1, lsn, 1000 + lsn * 10, tx_id, vec![lsn as u8; 512]);
            let mut batch = vec![rec];
            if batch_i == 3 {
                batch.push(RingRecordKind::CheckpointMarker {
                    tablet_id: 1,
                    durable_lsn: lsn,
                });
            }
            let dst_off = (seq as usize) * SECTOR_SIZE;
            let n = encode_batch_into_sectors(
                cur_gen,
                seq,
                &batch,
                &mut scratch,
                &mut disk_slots[cur_slot][dst_off..],
                slot_round % 2 == 0,
            )
            .unwrap();
            seq += (n / SECTOR_SIZE) as u32;
            pool.record_active_progress(seq, lsn);

            let h = PendingTxHandle {
                tx_id,
                hlc_ts: 1000 + lsn * 10,
                batch_seq: 0,
                flags: 0,
            };
            let bseq = barrier
                .register_in_flight(batch_i as u8, cur_slot as u8, &[h])
                .unwrap();
            barrier
                .complete_out_of_order(bseq, &mut durable_txs, &mut freed)
                .unwrap();
            lsn += 1;
        }

        if slot_round < 2 {
            let (next_slot, next_gen) = pool.acquire_next_slot().unwrap();
            assert_eq!(next_slot, slot_round + 1);
            assert_eq!(next_gen, (slot_round as u64) + 2);
        }
    }

    assert!(pool.needs_tail_checkpoint());
    for h in &durable_txs {
        assert!(h.is_durable());
        assert_eq!(h.flags & TX_FLAG_DURABLE, TX_FLAG_DURABLE);
    }

    let reclaimed = pool.reclaim_checkpointed(8);
    assert_eq!(reclaimed, 2);
    assert!(!pool.needs_tail_checkpoint());

    let (recycled_slot, new_gen) = pool.acquire_next_slot().unwrap();
    assert_eq!(recycled_slot, 0);
    assert_eq!(new_gen, 4);

    let fresh_rec = data_rec(1, 2, 100, 9000, 500, b"post-recycle-fresh".to_vec());
    let written = encode_batch_into_sectors(
        new_gen,
        0,
        std::slice::from_ref(&fresh_rec),
        &mut scratch,
        &mut disk_slots[0][..],
        true,
    )
    .unwrap();
    assert_eq!(written, SECTOR_SIZE);

    let slot0_rec = recover_ring_slot_bytes(&disk_slots[0], 1);
    assert_eq!(slot0_rec.segment_gen, 4);
    assert_eq!(slot0_rec.valid_sectors, 1);
    assert_eq!(slot0_rec.records, vec![fresh_rec.clone()]);

    let slot_slices: Vec<&[u8]> = disk_slots.iter().map(|b| &b[..]).collect();
    let full = recover_ring_slots(&slot_slices);
    assert_eq!(full.max_segment_gen, 4);

    let recovered_tx_ids: BTreeSet<u64> = full
        .records
        .iter()
        .filter_map(|r| match r {
            RingRecordKind::Data { tx_id, .. } => Some(*tx_id),
            _ => None,
        })
        .collect();
    assert!(!recovered_tx_ids.contains(&1));
    assert!(!recovered_tx_ids.contains(&2));
    assert!(!recovered_tx_ids.contains(&3));
    assert!(!recovered_tx_ids.contains(&4));
    assert!(!recovered_tx_ids.contains(&9999));
    assert!(recovered_tx_ids.contains(&500));
    assert!(recovered_tx_ids.contains(&201));
    assert!(recovered_tx_ids.contains(&204));
    assert!(full.checkpoints.iter().any(|&(t, l)| t == 1 && l == 12));
}

#[test]
fn out_of_order_nvme_sector_drop_dst_512_seeds() {
    let slot_sectors = 64usize;
    let slot_bytes = slot_sectors * SECTOR_SIZE;
    let mut disk = AlignedBuf::new_zeroed(slot_bytes, SECTOR_SIZE);
    let mut staging = AlignedBuf::new_zeroed(RING_SLOT_BUF_BYTES, SECTOR_SIZE);
    let mut scratch = [0u8; SECTOR_SIZE];

    struct PendingIo {
        batch_seq: u64,
        start_sector: usize,
        num_sectors: usize,
        bytes: Vec<u8>,
        tx_ids: Vec<u64>,
        persisted_on_media: bool,
    }

    for seed in 0..512u64 {
        let mut rng = SplitRng::new(seed);
        let seg_gen = (seed % 17) + 2;

        if seed % 3 == 0 {
            let stale_gen = seg_gen - 1;
            let stale = data_rec(9, 1, 999, 1, 999_999, vec![0xEE; 128]);
            for s in 0..slot_sectors {
                let off = s * SECTOR_SIZE;
                encode_batch_into_sectors(
                    stale_gen,
                    s as u32,
                    std::slice::from_ref(&stale),
                    &mut scratch,
                    &mut disk[off..off + SECTOR_SIZE],
                    false,
                )
                .unwrap();
            }
        } else {
            disk.fill(0);
        }

        let mut barrier = InOrderCommitBarrier::new(RING_FIXED_SLOTS);
        let mut inflight: Vec<PendingIo> = Vec::new();
        let mut acked_txs: BTreeMap<u64, RingRecordKind> = BTreeMap::new();
        let mut all_submitted: BTreeMap<u64, RingRecordKind> = BTreeMap::new();
        let mut durable_handles = Vec::new();
        let mut freed = Vec::new();

        let mut next_sector = 0usize;
        let mut next_tx_id = 1u64;
        let mut buf_mask = u8::MAX;

        let total_batches = 6 + rng.range(10);
        let crash_after_submits = 2 + rng.range(total_batches - 1);

        for b in 0..total_batches {
            if b == crash_after_submits {
                break;
            }
            while !barrier.can_submit() || buf_mask == 0 {
                let pick = rng.range(inflight.len());
                let io = inflight.remove(pick);
                let dst_off = io.start_sector * SECTOR_SIZE;
                disk[dst_off..dst_off + io.bytes.len()].copy_from_slice(&io.bytes);

                durable_handles.clear();
                freed.clear();
                barrier
                    .complete_out_of_order(io.batch_seq, &mut durable_handles, &mut freed)
                    .unwrap();
                for h in &durable_handles {
                    assert!(h.is_durable());
                    let rec = all_submitted.get(&h.tx_id).unwrap().clone();
                    acked_txs.insert(h.tx_id, rec);
                }
                for &(bs, _) in &freed {
                    buf_mask |= 1u8 << bs;
                }
            }

            let rec_count = 1 + rng.range(3);
            let mut batch_recs = Vec::with_capacity(rec_count);
            let mut batch_handles = Vec::with_capacity(rec_count);
            let mut batch_tx_ids = Vec::with_capacity(rec_count);
            for _ in 0..rec_count {
                let payload_len = match rng.range(4) {
                    0 => 64 + rng.range(256),
                    1 => 1500 + rng.range(1500),
                    2 => 4500 + rng.range(4000),
                    _ => 9000 + rng.range(5000),
                };
                let tx_id = next_tx_id;
                next_tx_id += 1;
                let mut payload = vec![0u8; payload_len];
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte = ((tx_id as usize).wrapping_add(i).wrapping_mul(31) & 0xFF) as u8;
                }
                let rec = data_rec(1 + (tx_id % 3), 1, tx_id, tx_id * 100, tx_id, payload);
                all_submitted.insert(tx_id, rec.clone());
                batch_recs.push(rec);
                batch_tx_ids.push(tx_id);
                batch_handles.push(PendingTxHandle {
                    tx_id,
                    hlc_ts: tx_id * 100,
                    batch_seq: 0,
                    flags: 0,
                });
            }

            let needed_sectors = batch_encoded_sectors(&batch_recs);
            if next_sector + needed_sectors > slot_sectors {
                break;
            }

            let use_nt = (seed + b as u64).is_multiple_of(2);
            let written = encode_batch_into_sectors(
                seg_gen,
                next_sector as u32,
                &batch_recs,
                &mut scratch,
                &mut staging[..],
                use_nt,
            )
            .unwrap();
            assert_eq!(written, needed_sectors * SECTOR_SIZE);

            let bs = buf_mask.trailing_zeros() as u8;
            buf_mask &= !(1u8 << bs);
            let batch_seq = barrier.register_in_flight(bs, 0, &batch_handles).unwrap();

            inflight.push(PendingIo {
                batch_seq,
                start_sector: next_sector,
                num_sectors: needed_sectors,
                bytes: staging[..written].to_vec(),
                tx_ids: batch_tx_ids,
                persisted_on_media: false,
            });
            next_sector += needed_sectors;

            if inflight.len() >= 2 && rng.range(100) < 60 {
                let pick = rng.range(inflight.len());
                let io = inflight.remove(pick);
                let dst_off = io.start_sector * SECTOR_SIZE;
                disk[dst_off..dst_off + io.bytes.len()].copy_from_slice(&io.bytes);

                durable_handles.clear();
                freed.clear();
                barrier
                    .complete_out_of_order(io.batch_seq, &mut durable_handles, &mut freed)
                    .unwrap();
                for h in &durable_handles {
                    assert!(h.is_durable());
                    let rec = all_submitted.get(&h.tx_id).unwrap().clone();
                    acked_txs.insert(h.tx_id, rec);
                }
                for &(bs, _) in &freed {
                    buf_mask |= 1u8 << bs;
                }
            }
        }

        inflight.sort_by_key(|io| io.start_sector);
        let mut first_hole_tx: Option<u64> = None;

        let inflight_len = inflight.len();
        for (i, io) in inflight.iter_mut().enumerate() {
            let mode = rng.range(4);
            let force_hole = i == 0 && inflight_len >= 2 && seed.is_multiple_of(2);
            let dst_off = io.start_sector * SECTOR_SIZE;

            if force_hole || mode == 0 {
                if first_hole_tx.is_none() {
                    first_hole_tx = Some(io.tx_ids[0]);
                }
            } else if mode == 1 {
                let partial_sectors = if io.num_sectors > 1 {
                    1 + rng.range(io.num_sectors - 1)
                } else {
                    1
                };
                disk[dst_off..dst_off + partial_sectors * SECTOR_SIZE]
                    .copy_from_slice(&io.bytes[..partial_sectors * SECTOR_SIZE]);
                if partial_sectors == io.num_sectors {
                    let used =
                        u16::from_le_bytes([disk[dst_off + 16], disk[dst_off + 17]]) as usize;
                    let tear_off = dst_off + rng.range(24 + used);
                    disk[tear_off] ^= 0xA5;
                }
                if first_hole_tx.is_none() {
                    first_hole_tx = Some(io.tx_ids[0]);
                }
            } else if mode == 2 {
                disk[dst_off..dst_off + io.bytes.len()].copy_from_slice(&io.bytes);
                let tear_sec = rng.range(io.num_sectors);
                let sec_off = dst_off + tear_sec * SECTOR_SIZE;
                let used = u16::from_le_bytes([disk[sec_off + 16], disk[sec_off + 17]]) as usize;
                let tear_off = sec_off + rng.range(24 + used);
                disk[tear_off] ^= 0x5C;
                if first_hole_tx.is_none() {
                    first_hole_tx = Some(io.tx_ids[0]);
                }
            } else {
                disk[dst_off..dst_off + io.bytes.len()].copy_from_slice(&io.bytes);
                io.persisted_on_media = true;
            }
        }

        let recovered = recover_ring_slot_bytes(&disk, seg_gen);
        let mut rec_by_tx: BTreeMap<u64, RingRecordKind> = BTreeMap::new();
        for r in &recovered.records {
            if let RingRecordKind::Data { tx_id, .. } = r {
                rec_by_tx.insert(*tx_id, r.clone());
            }
        }

        for (tx_id, expected_rec) in &acked_txs {
            let got = rec_by_tx.get(tx_id).unwrap_or_else(|| {
                panic!("seed {seed}: acknowledged TX {tx_id} lost after crash!")
            });
            assert_eq!(
                got, expected_rec,
                "seed {seed}: TX {tx_id} payload mismatch"
            );
        }

        if let Some(hole_tx) = first_hole_tx {
            for &tx_id in rec_by_tx.keys() {
                assert!(
                    tx_id < hole_tx,
                    "seed {seed}: TX {tx_id} leaked past missing/torn hole at TX {hole_tx}!"
                );
            }
        }

        let mut prev_tx = 0u64;
        for (&tx_id, rec) in &rec_by_tx {
            assert!(
                all_submitted.get(&tx_id) == Some(rec),
                "seed {seed}: corrupted or stale TX {tx_id} recovered"
            );
            assert!(
                tx_id == prev_tx + 1,
                "seed {seed}: non-contiguous strict prefix ({prev_tx} -> {tx_id})"
            );
            prev_tx = tx_id;
        }
    }
}

#[test]
fn multi_raft_truncate_and_oversized_wal_chunk() {
    let mut slot0 = AlignedBuf::new_zeroed(2 * 1024 * 1024, SECTOR_SIZE);
    let mut slot1 = AlignedBuf::new_zeroed(2 * 1024 * 1024, SECTOR_SIZE);
    let mut scratch = [0u8; SECTOR_SIZE];

    let mut off0 = 0usize;
    let mut seq0 = 0u32;

    let initial_records = vec![
        data_rec(10, 1, 1, 100, 1, b"t10-lsn1-keep".to_vec()),
        data_rec(10, 1, 2, 110, 2, b"t10-lsn2-keep".to_vec()),
        data_rec(20, 1, 1, 115, 3, b"t20-lsn1-keep".to_vec()),
        data_rec(10, 1, 3, 120, 4, b"t10-lsn3-uncommitted".to_vec()),
        data_rec(10, 1, 4, 130, 5, b"t10-lsn4-uncommitted".to_vec()),
    ];
    let n = encode_batch_into_sectors(
        1,
        seq0,
        &initial_records,
        &mut scratch,
        &mut slot0[off0..],
        true,
    )
    .unwrap();
    off0 += n;
    seq0 += (n / SECTOR_SIZE) as u32;

    let oversized_len = 1_258_291usize;
    let oversized: Vec<u8> = (0..oversized_len)
        .map(|i| ((i.wrapping_mul(131) ^ (i >> 7)) & 0xFF) as u8)
        .collect();
    let chunks = encode_oversized_as_chunks(777, 500, &oversized);
    assert_eq!(chunks.len(), oversized_len.div_ceil(MAX_WAL_CHUNK_BYTES));
    for c in &chunks {
        if let RingRecordKind::WalChunk { payload, .. } = c {
            assert!(payload.len() <= MAX_WAL_CHUNK_BYTES);
        }
    }

    let mut off1 = 0usize;
    let mut seq1 = 0u32;

    let trunc_and_new = vec![
        RingRecordKind::RaftTruncate {
            tablet_id: 10,
            new_term: 2,
            keep_lsn: 2,
            hlc_ts: 200,
        },
        data_rec(10, 2, 3, 210, 6, b"t10-lsn3-term2-committed".to_vec()),
    ];
    let n = encode_batch_into_sectors(
        2,
        seq1,
        &trunc_and_new,
        &mut scratch,
        &mut slot1[off1..],
        true,
    )
    .unwrap();
    off1 += n;
    seq1 += (n / SECTOR_SIZE) as u32;

    for (idx, chunk) in chunks.into_iter().enumerate() {
        if idx < 2 {
            let n = encode_batch_into_sectors(
                1,
                seq0,
                &[chunk],
                &mut scratch,
                &mut slot0[off0..],
                true,
            )
            .unwrap();
            off0 += n;
            seq0 += (n / SECTOR_SIZE) as u32;
        } else {
            let n = encode_batch_into_sectors(
                2,
                seq1,
                &[chunk],
                &mut scratch,
                &mut slot1[off1..],
                true,
            )
            .unwrap();
            off1 += n;
            seq1 += (n / SECTOR_SIZE) as u32;
        }
    }

    let partial_chunks = encode_oversized_as_chunks(888, 600, &vec![0xAB; 600_000]);
    assert_eq!(partial_chunks.len(), 3);
    for c in partial_chunks.into_iter().take(2) {
        let n = encode_batch_into_sectors(2, seq1, &[c], &mut scratch, &mut slot1[off1..], false)
            .unwrap();
        off1 += n;
        seq1 += (n / SECTOR_SIZE) as u32;
    }

    let recovered = recover_ring_slots(&[&slot1[..], &slot0[..]]);
    assert_eq!(recovered.max_segment_gen, 2);

    let t10_entries: Vec<(u64, u64, &[u8])> = recovered
        .records
        .iter()
        .filter_map(|r| match r {
            RingRecordKind::Data {
                tablet_id: 10,
                raft_term,
                tablet_lsn,
                payload,
                ..
            } => Some((*raft_term, *tablet_lsn, payload.as_slice())),
            _ => None,
        })
        .collect();
    assert_eq!(
        t10_entries,
        vec![
            (1, 1, b"t10-lsn1-keep".as_slice()),
            (1, 2, b"t10-lsn2-keep".as_slice()),
            (2, 3, b"t10-lsn3-term2-committed".as_slice()),
        ]
    );

    assert!(recovered.records.iter().any(|r| matches!(
        r,
        RingRecordKind::Data {
            tablet_id: 20,
            tablet_lsn: 1,
            ..
        }
    )));

    let chunk_txs: Vec<(u64, u8, &[u8])> = recovered
        .records
        .iter()
        .filter_map(|r| match r {
            RingRecordKind::WalChunk {
                tx_id,
                chunk_flags,
                payload,
                ..
            } => Some((*tx_id, *chunk_flags, payload.as_slice())),
            _ => None,
        })
        .collect();
    assert_eq!(chunk_txs.len(), 1);
    assert_eq!(chunk_txs[0].0, 777);
    assert_eq!(chunk_txs[0].1, CHUNK_FLAG_FIRST | CHUNK_FLAG_LAST);
    assert_eq!(chunk_txs[0].2, oversized.as_slice());

    let mut core_slots: Vec<Vec<Vec<u8>>> = Vec::new();
    for core in 0..4u64 {
        let mut s = AlignedBuf::new_zeroed(4 * SECTOR_SIZE, SECTOR_SIZE);
        let r0 = data_rec(
            core + 1,
            1,
            1,
            1000 + (3 - core) * 10,
            core * 10 + 1,
            vec![core as u8; 16],
        );
        let r1 = data_rec(
            core + 1,
            1,
            2,
            1000 + core * 10 + 5,
            core * 10 + 2,
            vec![core as u8; 16],
        );
        encode_batch_into_sectors(1, 0, &[r0, r1], &mut scratch, &mut s[..], true).unwrap();
        core_slots.push(vec![s[..].to_vec()]);
    }
    let merged_a = recover_ring_wal_multi_core(&core_slots);
    let mut rev_slots = core_slots.clone();
    rev_slots.reverse();
    let merged_b = recover_ring_wal_multi_core(&rev_slots);
    assert_eq!(merged_a, merged_b);
    assert_eq!(merged_a.len(), 8);

    let keys: Vec<(u64, u64)> = merged_a
        .iter()
        .map(|r| match r {
            RingRecordKind::Data { hlc_ts, tx_id, .. } => (*hlc_ts, *tx_id),
            _ => unreachable!(),
        })
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);

    let direct = recover_multi_core_hlc_ordered(vec![merged_b]);
    assert_eq!(direct, merged_a);
}

#[test]
fn linux_per_core_ring_wal_real_io_uring() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/test_ring_wal_linux");
    let _ = std::fs::remove_dir_all(&dir);

    for (run_idx, use_rwf_dsync) in [true, false].into_iter().enumerate() {
        let sub_dir = dir.join(format!("run_{run_idx}"));
        let cfg = PerCoreRingWalConfig {
            core_id: run_idx as u16,
            num_segments: 4,
            segment_bytes: 32 * 1024,
            queue_depth: RING_FIXED_SLOTS,
            use_nt_store: true,
            use_rwf_dsync,
        };
        let mut wal = PerCoreRingWal::open(&sub_dir, cfg).unwrap();
        if !use_rwf_dsync {
            assert!(!wal.rwf_dsync_active());
        }

        let mut durable_tx_ids = Vec::new();
        let mut expected_recent: BTreeMap<u64, RingRecordKind> = BTreeMap::new();

        for i in 1..=20u64 {
            while !wal.can_submit() {
                let done = wal.poll_completions(1).unwrap();
                durable_tx_ids.extend(done);
            }
            let rec = data_rec(
                1 + (i % 2),
                1,
                i,
                5000 + i * 10,
                i,
                vec![(i as u8) ^ 0x5A; 2048],
            );
            wal.submit_batch_async(std::slice::from_ref(&rec), &[i])
                .unwrap();
            expected_recent.insert(i, rec);
            if i % 8 == 0 {
                let done = wal.poll_completions(4).unwrap();
                durable_tx_ids.extend(done);
            }
        }
        let tail = wal.flush_all().unwrap();
        durable_tx_ids.extend(tail);
        assert_eq!(durable_tx_ids, (1..=20u64).collect::<Vec<_>>());
        assert!(wal.active_gen() >= 2);
        drop(wal);

        let recovered = recover_ring_wal_dir(&sub_dir, cfg.core_id, cfg.num_segments).unwrap();
        assert!(!recovered.had_torn_tail);
        assert_eq!(recovered.records.len(), 20);
        for rec in &recovered.records {
            if let RingRecordKind::Data { tx_id, .. } = rec {
                assert_eq!(expected_recent.get(tx_id), Some(rec));
            }
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}
