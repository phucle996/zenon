use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use zenon_core::{CoreClock, Result, ZenonError};

use crate::format::{BackupChunkKind, ChunkIndexEntry, decode_chunk_frame};
use crate::pitr::replay_archived_wal;
use crate::target::BackupTarget;

use super::{RestoreReport, RestoreRequest, read_archive_index, set_sched_idle};

static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn run_parallel_restore(
    req: &RestoreRequest,
    target: &dyn BackupTarget,
) -> Result<RestoreReport> {
    let started_ns = CoreClock::coarse_ns();
    let workers = req.worker_threads.max(1);
    let meta = read_archive_index(&req.archive_name, target)?;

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
        Some((
            base_name.to_string(),
            read_archive_index(base_name, target)?,
        ))
    } else {
        None
    };

    let mut base_lookup: HashMap<(String, u32, u32), &ChunkIndexEntry> = HashMap::new();
    if let Some((_, ref bm)) = base_meta {
        for e in &bm.entries {
            if !e.reused_from_base {
                base_lookup.insert((e.rel_path.clone(), e.part_index, e.part_count), e);
            }
        }
    }

    struct DecodeTask<'a> {
        index: usize,
        archive_name: &'a str,
        backup_id: u64,
        entry: &'a ChunkIndexEntry,
    }

    let mut tasks = Vec::with_capacity(selected.len());
    for (idx, entry) in selected.iter().enumerate() {
        if entry.reused_from_base {
            let (base_name, bm) = base_meta.as_ref().unwrap();
            let base_entry = base_lookup
                .get(&(entry.rel_path.clone(), entry.part_index, entry.part_count))
                .copied()
                .ok_or_else(|| {
                    ZenonError::NotFound(format!(
                        "reused chunk missing from base archive: {} part {}",
                        entry.rel_path, entry.part_index
                    ))
                })?;
            if base_entry.raw_sha256 != entry.raw_sha256 || base_entry.raw_len != entry.raw_len {
                return Err(ZenonError::Corruption(
                    "base archive chunk hash mismatch for incremental restore".into(),
                ));
            }
            tasks.push(DecodeTask {
                index: idx,
                archive_name: base_name.as_str(),
                backup_id: bm.header.backup_id,
                entry: base_entry,
            });
        } else {
            tasks.push(DecodeTask {
                index: idx,
                archive_name: req.archive_name.as_str(),
                backup_id: meta.header.backup_id,
                entry,
            });
        }
    }

    let lane_count = workers.min(tasks.len().max(1));
    let decoded_chunks: Mutex<Vec<(usize, Vec<u8>)>> = Mutex::new(Vec::with_capacity(tasks.len()));
    let first_err: Mutex<Option<ZenonError>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for lane in 0..lane_count {
            let tasks_ref = &tasks;
            let out_ref = &decoded_chunks;
            let err_ref = &first_err;
            scope.spawn(move || {
                set_sched_idle();
                let mut local = Vec::new();
                for (pos, task) in tasks_ref.iter().enumerate() {
                    if pos % lane_count != lane {
                        continue;
                    }
                    if err_ref.lock().unwrap().is_some() {
                        return;
                    }
                    let res = target
                        .read_range(
                            task.archive_name,
                            task.entry.file_offset,
                            task.entry.frame_len as usize,
                        )
                        .and_then(|frame| {
                            decode_chunk_frame(&frame, task.entry, task.backup_id, req.aead_key)
                        });
                    match res {
                        Ok(raw) => local.push((task.index, raw)),
                        Err(e) => {
                            let mut guard = err_ref.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(e);
                            }
                            return;
                        }
                    }
                }
                out_ref.lock().unwrap().extend(local);
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap() {
        return Err(err);
    }

    let mut payloads: Vec<Option<Vec<u8>>> = vec![None; selected.len()];
    for (idx, raw) in decoded_chunks.into_inner().unwrap() {
        payloads[idx] = Some(raw);
    }

    let mut grouped: HashMap<&str, Vec<(u32, u32, usize, BackupChunkKind)>> = HashMap::new();
    for (idx, entry) in selected.iter().enumerate() {
        grouped.entry(entry.rel_path.as_str()).or_default().push((
            entry.part_index,
            entry.part_count,
            idx,
            entry.kind,
        ));
    }

    std::fs::create_dir_all(&req.target_data_dir)?;
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_dir = req
        .target_data_dir
        .join(format!(".zenon_restore_stage_{}_{seq}", std::process::id()));
    std::fs::create_dir_all(&stage_dir)?;

    let mut staged_files: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(grouped.len());
    let mut bytes_written = 0u64;

    let stage_res: Result<()> = (|| {
        let mut sorted_paths: Vec<&str> = grouped.keys().copied().collect();
        sorted_paths.sort();

        for rel in sorted_paths {
            let parts = grouped.get_mut(rel).unwrap();
            parts.sort_by_key(|(pidx, _, _, _)| *pidx);
            let expected_count = parts[0].1;
            if parts.len() != expected_count as usize {
                return Err(ZenonError::Corruption(format!(
                    "missing chunk parts for {rel}: expected {expected_count}, found {}",
                    parts.len()
                )));
            }
            let kind = parts[0].3;
            let stage_path = stage_dir.join(rel);
            if let Some(parent) = stage_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let mode = match kind {
                BackupChunkKind::Identity | BackupChunkKind::BackupProfile => 0o600,
                _ => 0o644,
            };
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(mode)
                .open(&stage_path)?;
            for (expected_idx, (part_idx, part_count, payload_idx, _)) in parts.iter().enumerate() {
                if *part_idx != expected_idx as u32 || *part_count != expected_count {
                    return Err(ZenonError::Corruption(format!(
                        "discontiguous part index for {rel}"
                    )));
                }
                let raw = payloads[*payload_idx].as_ref().ok_or_else(|| {
                    ZenonError::Corruption("missing decoded chunk payload".into())
                })?;
                file.write_all(raw)?;
                bytes_written += raw.len() as u64;
            }
            file.sync_all()?;
            staged_files.push((stage_path, req.target_data_dir.join(rel)));
        }
        Ok(())
    })();

    if let Err(err) = stage_res {
        let _ = std::fs::remove_dir_all(&stage_dir);
        return Err(err);
    }

    for (src, dst) in &staged_files {
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::rename(src, dst)?;
    }
    let _ = std::fs::remove_dir_all(&stage_dir);

    let (pitr_wal_segments, pitr_records) =
        if req.pitr_to_tx.is_some() || req.pitr_to_ts_ms.is_some() {
            replay_archived_wal(target, req.aead_key, req.pitr_to_tx, req.pitr_to_ts_ms)?
        } else {
            (Vec::new(), Vec::new())
        };

    Ok(RestoreReport {
        archive_name: req.archive_name.clone(),
        restored_files: staged_files.len(),
        restored_chunks: selected.len() as u32,
        bytes_written,
        elapsed_ms: CoreClock::coarse_ns().saturating_sub(started_ns) / 1_000_000,
        pitr_wal_segments,
        pitr_records,
    })
}

fn validate_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains("..") || rel.contains('\\') {
        return Err(ZenonError::Corruption(format!(
            "invalid relative path in ZBK1 archive: {rel}"
        )));
    }
    Ok(())
}
