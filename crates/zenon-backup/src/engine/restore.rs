use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use zenon_core::{
    CoreClock, Result, SubTaskDesc, SubTaskKind, TARGET_CORE_ANY, TASK_FLAG_NEEDS_IO_LANE,
    ZenonError,
};
use zenon_worker::{DEFAULT_FUEL_QUANTUM, FuelScheduler, FuelStepOutcome};

use crate::format::{BackupChunkKind, ChunkIndexEntry, decode_chunk_frame};
use crate::pitr::replay_archived_wal;
use crate::target::BackupTarget;

use super::{
    RestoreReport, RestoreRequest, chunk_object_path, read_manifest, set_sched_idle,
};

static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

struct RestoreChunkSpec<'a> {
    archive_dir: &'a str,
    backup_id: u64,
    entry: &'a ChunkIndexEntry,
}

struct RestoreFilePlan<'a> {
    rel_path: &'a str,
    kind: BackupChunkKind,
    parts: Vec<RestoreChunkSpec<'a>>,
}

pub fn run_parallel_restore(
    req: &RestoreRequest,
    target: &dyn BackupTarget,
) -> Result<RestoreReport> {
    let started_ns = CoreClock::coarse_ns();
    let workers = req.worker_threads.max(1);
    let meta = read_manifest(&req.archive_name, target)?;

    let selected: Vec<ChunkIndexEntry> = meta
        .entries
        .iter()
        .filter(|entry| match req.namespace_filter {
            None => true,
            Some(ns) => entry.ns_id == ns.0,
        })
        .cloned()
        .collect();

    for entry in &selected {
        validate_rel_path(&entry.rel_path)?;
    }

    let needs_base = selected.iter().any(|e| e.reused_from_base);
    let base_meta = if needs_base {
        let base_name = req.base_archive.as_deref().ok_or_else(|| {
            ZenonError::InvalidArg(
                "incremental restore requires base_archive for reused chunks".into(),
            )
        })?;
        Some((base_name.to_string(), read_manifest(base_name, target)?))
    } else {
        None
    };

    let mut base_sorted: Vec<&ChunkIndexEntry> = match &base_meta {
        Some((_, bm)) => bm.entries.iter().filter(|e| !e.reused_from_base).collect(),
        None => Vec::new(),
    };
    base_sorted.sort_unstable_by(|a, b| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.part_index.cmp(&b.part_index))
            .then_with(|| a.part_count.cmp(&b.part_count))
    });

    let mut indexed: Vec<(usize, &ChunkIndexEntry)> = selected.iter().enumerate().collect();
    indexed.sort_unstable_by(|(_, a), (_, b)| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.part_index.cmp(&b.part_index))
    });

    let mut file_plans: Vec<RestoreFilePlan<'_>> = Vec::new();
    let mut pos = 0usize;
    while pos < indexed.len() {
        let rel = indexed[pos].1.rel_path.as_str();
        let kind = indexed[pos].1.kind;
        let expected_count = indexed[pos].1.part_count;
        let mut parts = Vec::with_capacity(expected_count as usize);

        while pos < indexed.len() && indexed[pos].1.rel_path == rel {
            let entry = indexed[pos].1;
            let expected_part_idx = parts.len() as u32;
            if entry.part_index != expected_part_idx || entry.part_count != expected_count {
                return Err(ZenonError::Corruption(format!(
                    "discontiguous part index for {rel}"
                )));
            }
            if entry.reused_from_base {
                let (base_dir, bm) = base_meta.as_ref().ok_or_else(|| {
                    ZenonError::InvalidArg("missing base archive metadata".into())
                })?;
                let found_idx = base_sorted
                    .binary_search_by(|b| {
                        b.rel_path
                            .cmp(&entry.rel_path)
                            .then_with(|| b.part_index.cmp(&entry.part_index))
                            .then_with(|| b.part_count.cmp(&entry.part_count))
                    })
                    .map_err(|_| {
                        ZenonError::NotFound(format!(
                            "reused chunk missing from base archive: {} part {}",
                            entry.rel_path, entry.part_index
                        ))
                    })?;
                let base_entry = base_sorted[found_idx];
                if base_entry.raw_sha256 != entry.raw_sha256 || base_entry.raw_len != entry.raw_len
                {
                    return Err(ZenonError::Corruption(
                        "base archive chunk hash mismatch for incremental restore".into(),
                    ));
                }
                parts.push(RestoreChunkSpec {
                    archive_dir: base_dir.as_str(),
                    backup_id: bm.header.backup_id,
                    entry: base_entry,
                });
            } else {
                parts.push(RestoreChunkSpec {
                    archive_dir: req.archive_name.as_str(),
                    backup_id: meta.header.backup_id,
                    entry,
                });
            }
            pos += 1;
        }
        if parts.len() != expected_count as usize {
            return Err(ZenonError::Corruption(format!(
                "missing chunk parts for {rel}: expected {expected_count}, found {}",
                parts.len()
            )));
        }
        file_plans.push(RestoreFilePlan {
            rel_path: rel,
            kind,
            parts,
        });
    }

    std::fs::create_dir_all(&req.target_data_dir)?;
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = req
        .target_data_dir
        .join(format!(".zenon_restore_stage_{}_{seq}", std::process::id()));
    std::fs::create_dir_all(&stage_dir)?;

    let sub_tasks: Vec<SubTaskDesc> = file_plans
        .iter()
        .enumerate()
        .map(|(idx, fp)| SubTaskDesc {
            task_id: meta.header.backup_id,
            offset: 0,
            arg0: fp.kind as u64,
            arg1: 0,
            sub_id: idx as u32,
            ns_id: 0,
            fuel_cost: (fp.parts.len() as u32).max(1),
            payload_len: fp.parts.len() as u32,
            source_idx: idx as u32,
            part_index: 0,
            part_count: fp.parts.len() as u32,
            kind: SubTaskKind::BackupChunk as u8,
            flags: TASK_FLAG_NEEDS_IO_LANE,
            target_core: TARGET_CORE_ANY,
        })
        .collect();

    let lane_count = workers.min(file_plans.len().max(1));
    let staged_files: Mutex<Vec<(PathBuf, PathBuf)>> =
        Mutex::new(Vec::with_capacity(file_plans.len()));
    let bytes_written = AtomicU64::new(0);
    let first_err: Mutex<Option<ZenonError>> = Mutex::new(None);
    let aborted = AtomicBool::new(false);

    std::thread::scope(|scope| {
        for lane in 0..lane_count {
            let plans_ref = &file_plans;
            let tasks_ref = &sub_tasks;
            let stage_ref = &stage_dir;
            let dst_root = &req.target_data_dir;
            let staged_ref = &staged_files;
            let bytes_ref = &bytes_written;
            let err_ref = &first_err;
            let aborted_ref = &aborted;
            scope.spawn(move || {
                set_sched_idle();
                let mut sched = FuelScheduler::with_capacity(
                    plans_ref.len().div_ceil(lane_count).max(8),
                    DEFAULT_FUEL_QUANTUM,
                );
                for (idx, desc) in tasks_ref.iter().enumerate() {
                    if idx % lane_count == lane {
                        sched.enqueue(0, idx as u32, desc);
                    }
                }
                let mut local_staged = Vec::new();
                while sched.step_next(Some(tasks_ref), |slot, _quantum| {
                    if aborted_ref.load(Ordering::Acquire) {
                        return FuelStepOutcome::Completed { fuel_used: 0 };
                    }
                    let fp = &plans_ref[slot.sub_idx as usize];
                    let res = (|| -> Result<(PathBuf, PathBuf, u64)> {
                        let stage_path = stage_ref.join(fp.rel_path);
                        if let Some(parent) = stage_path.parent() {
                            std::fs::create_dir_all(parent)?;
                        }
                        let mode = match fp.kind {
                            BackupChunkKind::Identity | BackupChunkKind::BackupProfile => 0o600,
                            _ => 0o644,
                        };
                        let mut file = OpenOptions::new()
                            .create(true)
                            .write(true)
                            .truncate(true)
                            .mode(mode)
                            .open(&stage_path)?;
                        let mut written = 0u64;
                        for part in &fp.parts {
                            let obj = chunk_object_path(part.archive_dir, part.entry.chunk_id);
                            let frame = target.get_object(&obj)?;
                            let raw = decode_chunk_frame(
                                &frame,
                                part.entry,
                                part.backup_id,
                                req.aead_key,
                            )?;
                            file.write_all(&raw)?;
                            written += raw.len() as u64;
                        }
                        file.sync_all()?;
                        Ok((stage_path, dst_root.join(fp.rel_path), written))
                    })();
                    match res {
                        Ok((s_path, d_path, w)) => {
                            bytes_ref.fetch_add(w, Ordering::Relaxed);
                            local_staged.push((s_path, d_path));
                        }
                        Err(e) => {
                            aborted_ref.store(true, Ordering::Release);
                            let mut guard = err_ref.lock().unwrap_or_else(|p| p.into_inner());
                            if guard.is_none() {
                                *guard = Some(e);
                            }
                        }
                    }
                    FuelStepOutcome::Completed {
                        fuel_used: tasks_ref[slot.sub_idx as usize].fuel_cost,
                    }
                }) {}
                staged_ref
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .extend(local_staged);
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
        let _ = std::fs::remove_dir_all(&stage_dir);
        return Err(err);
    }

    struct StageDirCleanup<'a>(&'a std::path::Path);
    impl Drop for StageDirCleanup<'_> {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0);
        }
    }
    let _stage_cleanup = StageDirCleanup(&stage_dir);

    let mut staged = staged_files
        .into_inner()
        .unwrap_or_else(|p| p.into_inner());
    staged.sort_unstable_by(|a, b| a.1.cmp(&b.1));

    let mut synced_dirs: Vec<PathBuf> = Vec::new();
    for (src, dst) in &staged {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
            if synced_dirs.last().is_none_or(|p| p.as_path() != parent) {
                synced_dirs.push(parent.to_path_buf());
            }
        }
        std::fs::rename(src, dst)?;
    }
    drop(_stage_cleanup);

    synced_dirs.sort();
    synced_dirs.dedup();
    for dir in &synced_dirs {
        zenon_core::fsync_dir(dir)?;
    }
    if req.target_data_dir.exists() {
        zenon_core::fsync_dir(&req.target_data_dir)?;
    }

    let (pitr_wal_segments, pitr_records) =
        if req.pitr_to_tx.is_some() || req.pitr_to_ts_ms.is_some() {
            replay_archived_wal(target, req.aead_key, req.pitr_to_tx, req.pitr_to_ts_ms)?
        } else {
            (Vec::new(), Vec::new())
        };

    Ok(RestoreReport {
        archive_name: req.archive_name.clone(),
        restored_files: staged.len(),
        restored_chunks: selected.len() as u32,
        bytes_written: bytes_written.load(Ordering::Relaxed),
        elapsed_ms: CoreClock::coarse_ns().saturating_sub(started_ns) / 1_000_000,
        pitr_wal_segments,
        pitr_records,
    })
}

fn validate_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains("..") || rel.contains('\\') {
        return Err(ZenonError::Corruption(format!(
            "invalid relative path in backup manifest: {rel}"
        )));
    }
    Ok(())
}
