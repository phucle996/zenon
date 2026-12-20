use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use zenon_core::{Lsn, RaftTerm, Result, SECTOR_SIZE, TabletId, TxId, ZenonError};
use zenon_wal::{CoreWal, WalConfig, WalRecord, WalRecordKind};

use crate::env::SimulatedEnv;

const ALL_KINDS: [WalRecordKind; 9] = [
    WalRecordKind::Put,
    WalRecordKind::Delete,
    WalRecordKind::TxPrepare,
    WalRecordKind::TxStage,
    WalRecordKind::TxCommit,
    WalRecordKind::TxAbort,
    WalRecordKind::TabletSplit,
    WalRecordKind::TabletSeal,
    WalRecordKind::Checkpoint,
];

#[derive(Debug, Clone, Copy)]
pub struct WalDstConfig {
    pub steps: usize,
    pub tablet_count: u64,
    pub segment_size: u64,
    pub gc_live_ratio_threshold: f64,
}

impl Default for WalDstConfig {
    fn default() -> Self {
        Self {
            steps: 120,
            tablet_count: 4,
            segment_size: 32 * 1024,
            gc_live_ratio_threshold: 0.5,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct WalDstReport {
    pub records_appended: usize,
    pub sync_flushes: usize,
    pub async_flushes: usize,
    pub power_loss_crashes: usize,
    pub torn_sector_crashes: usize,
    pub gc_reclaimed_segments: usize,
    pub rollovers_observed: usize,
}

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

pub fn run_wal_dst(seed: u64, cfg: WalDstConfig) -> Result<WalDstReport> {
    let dir = PathBuf::from(format!("/sim/wal_dst_{seed}"));
    let wal_cfg = WalConfig {
        segment_size: cfg.segment_size,
        batch_buf_size: 64 * 1024,
        gc_live_ratio_threshold: cfg.gc_live_ratio_threshold,
    };

    let env = SimulatedEnv::new(seed);
    let mut wal = CoreWal::open(env, &dir, wal_cfg)?;
    let mut rng = SplitRng::new(seed);
    let mut report = WalDstReport::default();

    let mut tablet_next_lsn: BTreeMap<TabletId, u64> = BTreeMap::new();
    for t in 1..=cfg.tablet_count {
        tablet_next_lsn.insert(TabletId(t), 1);
    }

    let mut durable: BTreeMap<(TabletId, Lsn), WalRecord> = BTreeMap::new();
    let mut known_history: BTreeMap<(TabletId, Lsn), WalRecord> = BTreeMap::new();
    let mut pending_mem: Vec<WalRecord> = Vec::new();
    let mut flushed_unsynced: Vec<WalRecord> = Vec::new();
    let mut checkpoints: BTreeMap<TabletId, Lsn> = BTreeMap::new();
    let mut prev_seg_id = wal.active_segment_id();

    for step in 0..cfg.steps {
        wal.env_mut().advance_ns(10_000 + (rng.next_u64() % 50_000));
        let op = rng.range(100);

        if op < 55 {
            let batch_n = 1 + rng.range(5);
            for _ in 0..batch_n {
                let tid = TabletId(1 + (rng.next_u64() % cfg.tablet_count));
                let next = tablet_next_lsn.get_mut(&tid).unwrap();
                let lsn = Lsn(*next);
                *next += 1;

                let payload_len = match rng.range(6) {
                    0 => 0,
                    1 => 17 + rng.range(128),
                    2 => 512 + rng.range(1024),
                    3 => 3000 + rng.range(2000),
                    4 => 4500 + rng.range(4500),
                    _ => 64,
                };
                let mut payload = vec![0u8; payload_len];
                for byte in &mut payload {
                    *byte = rng.next_u64() as u8;
                }

                let rec = WalRecord {
                    kind: ALL_KINDS[rng.range(ALL_KINDS.len())],
                    tablet_id: tid,
                    raft_term: RaftTerm(1 + (step as u64 / 20)),
                    tablet_lsn: lsn,
                    tx_id: TxId(1 + (rng.next_u64() % 10_000)),
                    payload,
                };
                let assigned = wal.append_record(&rec);
                if assigned != lsn {
                    return Err(ZenonError::Corruption("unexpected assigned lsn".into()));
                }
                known_history.insert((tid, lsn), rec.clone());
                pending_mem.push(rec);
                report.records_appended += 1;
            }

            let do_sync = rng.range(100) < 65;
            if rng.range(100) < 88 {
                let before_seg = wal.active_segment_id();
                wal.flush_group_commit(do_sync)?;
                if wal.active_segment_id() != before_seg {
                    report.rollovers_observed += 1;
                    for rec in flushed_unsynced.drain(..) {
                        durable.insert((rec.tablet_id, rec.tablet_lsn), rec);
                    }
                }
                if do_sync {
                    report.sync_flushes += 1;
                    for rec in flushed_unsynced.drain(..) {
                        durable.insert((rec.tablet_id, rec.tablet_lsn), rec);
                    }
                    for rec in pending_mem.drain(..) {
                        durable.insert((rec.tablet_id, rec.tablet_lsn), rec);
                    }
                } else {
                    report.async_flushes += 1;
                    flushed_unsynced.append(&mut pending_mem);
                }
                if wal.active_segment_id() != prev_seg_id {
                    prev_seg_id = wal.active_segment_id();
                }
                if wal.active_offset() >= (wal_cfg.segment_size * 4) / 5
                    && !wal.has_prealloc_segment()
                {
                    return Err(ZenonError::Corruption(
                        "missing preemptive 80% prealloc segment".into(),
                    ));
                }
            }
        } else if op < 72 {
            let mut ckpts = Vec::new();
            for t in 1..=cfg.tablet_count {
                let tid = TabletId(t);
                let max_lsn = durable
                    .keys()
                    .filter(|(k_t, _)| *k_t == tid)
                    .map(|(_, l)| l.0)
                    .max()
                    .unwrap_or(0);
                if max_lsn > 2 && rng.range(100) < 70 {
                    let cut = 1 + (rng.next_u64() % (max_lsn - 1));
                    let prev = checkpoints.get(&tid).copied().unwrap_or(Lsn(0));
                    let next_ckpt = Lsn(cut.max(prev.0));
                    checkpoints.insert(tid, next_ckpt);
                    ckpts.push((tid, next_ckpt));
                }
            }
            if !ckpts.is_empty() {
                if !pending_mem.is_empty() {
                    for rec in flushed_unsynced.drain(..) {
                        durable.insert((rec.tablet_id, rec.tablet_lsn), rec);
                    }
                    for rec in pending_mem.drain(..) {
                        durable.insert((rec.tablet_id, rec.tablet_lsn), rec);
                    }
                }
                let reclaimed = wal.gc_before(&ckpts)?;
                report.gc_reclaimed_segments += reclaimed;
                prev_seg_id = wal.active_segment_id();
            }
        } else if op < 84 {
            let tid = TabletId(1 + (rng.next_u64() % cfg.tablet_count));
            let range = wal.read_tablet_range(tid, Lsn(0), Lsn(u64::MAX))?;
            for rec in &range {
                let expected = known_history.get(&(rec.tablet_id, rec.tablet_lsn));
                if expected != Some(rec) {
                    return Err(ZenonError::Corruption(
                        "live read_tablet_range mismatch".into(),
                    ));
                }
            }
        } else {
            let active_path = wal.active_segment_path().to_path_buf();
            let durable_len = wal.env().durable_file_len(&active_path).unwrap_or(0);
            let pending_len = wal.env().pending_file_len(&active_path).unwrap_or(0);
            let mut env = wal.into_env();

            if pending_len > durable_len && rng.range(100) < 60 {
                let unflushed_span = pending_len - durable_len;
                let extra_off = match rng.range(3) {
                    0 => 0,
                    1 => 512.min(unflushed_span.saturating_sub(1)),
                    _ => {
                        if unflushed_span > SECTOR_SIZE as u64 {
                            SECTOR_SIZE as u64
                        } else {
                            0
                        }
                    }
                };
                let tear_offset = durable_len + extra_off;
                env.crash_with_torn_sector(&active_path, tear_offset);
                report.torn_sector_crashes += 1;
            } else if rng.range(100) < 35 && durable_len > 0 {
                let tear_offset = durable_len;
                env.crash_with_torn_sector(&active_path, tear_offset);
                report.torn_sector_crashes += 1;
            } else {
                env.crash_power_loss();
                report.power_loss_crashes += 1;
            }

            let (recovered_wal, recovered) = CoreWal::recover(env, &dir, wal_cfg)?;
            verify_recovery(
                &recovered,
                &durable,
                &known_history,
                &checkpoints,
                cfg.tablet_count,
            )?;

            wal = recovered_wal;
            verify_tablet_index(&mut wal, &recovered, cfg.tablet_count)?;

            durable.clear();
            for rec in recovered {
                let entry = tablet_next_lsn.entry(rec.tablet_id).or_insert(1);
                if rec.tablet_lsn.0 >= *entry {
                    *entry = rec.tablet_lsn.0 + 1;
                }
                durable.insert((rec.tablet_id, rec.tablet_lsn), rec);
            }
            pending_mem.clear();
            flushed_unsynced.clear();
            prev_seg_id = wal.active_segment_id();
        }
    }

    let final_env = wal.close()?;
    let (mut final_wal, final_recovered) = CoreWal::recover(final_env, &dir, wal_cfg)?;
    for rec in flushed_unsynced.drain(..) {
        durable.insert((rec.tablet_id, rec.tablet_lsn), rec);
    }
    for rec in pending_mem.drain(..) {
        durable.insert((rec.tablet_id, rec.tablet_lsn), rec);
    }
    verify_recovery(
        &final_recovered,
        &durable,
        &known_history,
        &checkpoints,
        cfg.tablet_count,
    )?;
    verify_tablet_index(&mut final_wal, &final_recovered, cfg.tablet_count)?;

    Ok(report)
}

fn verify_recovery(
    recovered: &[WalRecord],
    durable: &BTreeMap<(TabletId, Lsn), WalRecord>,
    known_history: &BTreeMap<(TabletId, Lsn), WalRecord>,
    checkpoints: &BTreeMap<TabletId, Lsn>,
    _tablet_count: u64,
) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut rec_map: BTreeMap<(TabletId, Lsn), &WalRecord> = BTreeMap::new();

    for rec in recovered {
        let key = (rec.tablet_id, rec.tablet_lsn);
        if !seen.insert(key) {
            return Err(ZenonError::Corruption(format!(
                "duplicate recovered record {key:?}"
            )));
        }
        let Some(orig) = known_history.get(&key) else {
            return Err(ZenonError::Corruption(format!(
                "phantom recovered record {key:?}"
            )));
        };
        if orig != rec {
            return Err(ZenonError::Corruption(format!(
                "corrupted recovered record {key:?}"
            )));
        }
        rec_map.insert(key, rec);
    }

    for (key, expected) in durable {
        let ckpt = checkpoints.get(&key.0).copied().unwrap_or(Lsn(0));
        if key.1 <= ckpt {
            continue;
        }
        match rec_map.get(key) {
            Some(&got) if got == expected => {}
            Some(_) => {
                return Err(ZenonError::Corruption(format!(
                    "mismatched durable record {key:?}"
                )));
            }
            None => {
                return Err(ZenonError::Corruption(format!(
                    "lost committed record {key:?}"
                )));
            }
        }
    }

    Ok(())
}

fn verify_tablet_index(
    wal: &mut CoreWal<SimulatedEnv>,
    recovered: &[WalRecord],
    tablet_count: u64,
) -> Result<()> {
    for t in 1..=tablet_count {
        let tid = TabletId(t);
        let mut expected: Vec<&WalRecord> =
            recovered.iter().filter(|r| r.tablet_id == tid).collect();
        expected.sort_by_key(|r| r.tablet_lsn);
        let actual = wal.read_tablet_range(tid, Lsn(0), Lsn(u64::MAX))?;
        if actual.len() != expected.len() {
            return Err(ZenonError::Corruption(format!(
                "tablet {t} index len mismatch: {} != {}",
                actual.len(),
                expected.len()
            )));
        }
        for (a, e) in actual.iter().zip(expected.iter()) {
            if a != *e {
                return Err(ZenonError::Corruption(format!(
                    "tablet {t} index record mismatch at {:?}",
                    e.tablet_lsn
                )));
            }
        }
    }
    Ok(())
}
