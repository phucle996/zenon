use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use zenon_core::{NamespaceId, Result, ZenonError};
use zenon_storage::{SYSTEM_NS_ID, namespace_dir};
use zenon_wal::WalRecord;

use crate::format::{
    AlignedChunkSlab, BackupChunkKind, ChunkIndexEntry, ZBK_FLAG_AES256GCM, ZBK_FLAG_INCREMENTAL,
    ZBK_FLAG_ZSTD, ZBK_FOOTER_LEN, ZBK_HEADER_LEN, ZBK_MAGIC, ZBK_VERSION, ZbkFooter, ZbkHeader,
    compute_master_sha256, decode_chunk_frame, decode_chunk_index, decode_footer, decode_header,
    encode_chunk_frame, encode_chunk_index, encode_footer, encode_header, hex_encode, sha256_bytes,
};
use crate::pitr::replay_archived_wal;
use crate::target::BackupTarget;

static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct BackupRequest {
    pub data_dir: PathBuf,
    pub backup_id: u64,
    pub base_archive: Option<String>,
    pub namespace_filter: Option<NamespaceId>,
    pub worker_threads: usize,
    pub zstd_level: i32,
    pub chunk_size_bytes: usize,
    pub aead_key: Option<[u8; 32]>,
    pub checkpoint_lsn: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupReport {
    pub backup_id: u64,
    pub archive_name: String,
    pub total_chunks: u32,
    pub reused_chunks: u32,
    pub raw_bytes: u64,
    pub archive_bytes: u64,
    pub elapsed_ms: u64,
    pub worker_threads: usize,
    pub master_sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub archive_name: String,
    pub backup_id: u64,
    pub chunk_count: u32,
    pub verified_chunks: u32,
    pub reused_chunks: u32,
    pub total_raw_bytes: u64,
    pub master_sha256_hex: String,
}

#[derive(Debug, Clone)]
pub struct RestoreRequest {
    pub archive_name: String,
    pub base_archive: Option<String>,
    pub target_data_dir: PathBuf,
    pub namespace_filter: Option<NamespaceId>,
    pub aead_key: Option<[u8; 32]>,
    pub worker_threads: usize,
    pub pitr_to_tx: Option<u64>,
    pub pitr_to_ts_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    pub archive_name: String,
    pub restored_files: usize,
    pub restored_chunks: u32,
    pub bytes_written: u64,
    pub elapsed_ms: u64,
    pub pitr_wal_segments: Vec<Vec<u8>>,
    pub pitr_records: Vec<WalRecord>,
}

struct SourceFile {
    abs_path: PathBuf,
    rel_path: String,
    ns_id: u32,
    kind: BackupChunkKind,
    file_len: u64,
}

struct ChunkJob {
    chunk_id: u32,
    ns_id: u32,
    kind: BackupChunkKind,
    part_index: u32,
    part_count: u32,
    abs_path: PathBuf,
    rel_path: String,
    file_offset: u64,
    len: usize,
}

struct ArchiveMeta {
    header: ZbkHeader,
    footer: ZbkFooter,
    entries: Vec<ChunkIndexEntry>,
}

type BaseReuseMap = HashMap<(String, u32, u32), ([u8; 32], u32)>;

pub fn run_parallel_backup(req: &BackupRequest, target: &dyn BackupTarget) -> Result<BackupReport> {
    if req.chunk_size_bytes == 0 {
        return Err(ZenonError::InvalidArg(
            "backup chunk_size_bytes must be > 0".into(),
        ));
    }
    let started = Instant::now();
    let workers = req.worker_threads.max(1);

    let (base_backup_id, base_reuse): (u64, BaseReuseMap) = match &req.base_archive {
        Some(base_name) => {
            let meta = read_archive_metadata(base_name, target)?;
            let mut map = HashMap::with_capacity(meta.entries.len());
            for entry in &meta.entries {
                if entry.kind == BackupChunkKind::PaxSegment {
                    map.insert(
                        (entry.rel_path.clone(), entry.part_index, entry.part_count),
                        (entry.raw_sha256, entry.raw_len),
                    );
                }
            }
            (meta.header.backup_id, map)
        }
        None => (0, HashMap::new()),
    };

    let sources = collect_source_files(&req.data_dir, req.namespace_filter)?;
    let mut jobs = Vec::new();
    let mut next_chunk_id = 0u32;
    let mut total_raw_bytes = 0u64;

    for src in sources {
        total_raw_bytes += src.file_len;
        let part_count_u64 = if src.file_len == 0 {
            1
        } else {
            src.file_len.div_ceil(req.chunk_size_bytes as u64)
        };
        let part_count = u32::try_from(part_count_u64)
            .map_err(|_| ZenonError::InvalidArg("file chunk count exceeds u32".into()))?;
        for part_idx in 0..part_count {
            let offset = (part_idx as u64) * (req.chunk_size_bytes as u64);
            let rem = src.file_len.saturating_sub(offset);
            let len = rem.min(req.chunk_size_bytes as u64) as usize;
            jobs.push(ChunkJob {
                chunk_id: next_chunk_id,
                ns_id: src.ns_id,
                kind: src.kind,
                part_index: part_idx,
                part_count,
                abs_path: src.abs_path.clone(),
                rel_path: src.rel_path.clone(),
                file_offset: offset,
                len,
            });
            next_chunk_id = next_chunk_id
                .checked_add(1)
                .ok_or_else(|| ZenonError::InvalidArg("backup chunk count exceeds u32".into()))?;
        }
    }

    let lane_count = workers.min(jobs.len().max(1));
    let produced: Mutex<Vec<(ChunkIndexEntry, Option<Vec<u8>>)>> =
        Mutex::new(Vec::with_capacity(jobs.len()));
    let first_err: Mutex<Option<ZenonError>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for lane in 0..lane_count {
            let jobs_ref = &jobs;
            let base_ref = &base_reuse;
            let out_ref = &produced;
            let err_ref = &first_err;
            scope.spawn(move || {
                try_set_sched_idle();
                let mut slab = AlignedChunkSlab::new(req.chunk_size_bytes + 4096);
                let mut raw_buf = Vec::with_capacity(req.chunk_size_bytes);
                let mut local_results = Vec::new();

                for job in jobs_ref {
                    if (job.chunk_id as usize) % lane_count != lane {
                        continue;
                    }
                    if err_ref.lock().unwrap().is_some() {
                        return;
                    }
                    let res = process_backup_job(
                        job,
                        base_ref,
                        req.zstd_level,
                        req.aead_key,
                        req.backup_id,
                        &mut raw_buf,
                        &mut slab,
                    );
                    match res {
                        Ok(item) => local_results.push(item),
                        Err(e) => {
                            let mut guard = err_ref.lock().unwrap();
                            if guard.is_none() {
                                *guard = Some(e);
                            }
                            return;
                        }
                    }
                }
                out_ref.lock().unwrap().extend(local_results);
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap() {
        return Err(err);
    }

    let mut items = produced.into_inner().unwrap();
    items.sort_by_key(|(entry, _)| entry.chunk_id);

    let mut flags = ZBK_FLAG_ZSTD;
    if req.aead_key.is_some() {
        flags |= ZBK_FLAG_AES256GCM;
    }
    if req.base_archive.is_some() {
        flags |= ZBK_FLAG_INCREMENTAL;
    }

    let created_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let header = ZbkHeader {
        magic: ZBK_MAGIC,
        version: ZBK_VERSION,
        flags,
        backup_id: req.backup_id,
        base_backup_id,
        created_at_ms,
        checkpoint_lsn: req.checkpoint_lsn,
        source_cores: u16::try_from(workers).unwrap_or(u16::MAX),
    };
    let header_bytes = encode_header(&header);

    let mut entries = Vec::with_capacity(items.len());
    let mut frames: Vec<Vec<u8>> = Vec::with_capacity(items.len());
    let mut cursor = ZBK_HEADER_LEN as u64;
    let mut reused_chunks = 0u32;

    for (mut entry, frame_opt) in items {
        if let Some(frame) = frame_opt {
            entry.file_offset = cursor;
            cursor += frame.len() as u64;
            frames.push(frame);
        } else {
            reused_chunks += 1;
        }
        entries.push(entry);
    }

    let index_offset = cursor;
    let index_bytes = encode_chunk_index(&entries)?;
    let master_sha256 = compute_master_sha256(&header_bytes, &index_bytes);
    let (footer_bytes, _footer) = encode_footer(
        index_offset,
        index_bytes.len() as u64,
        entries.len() as u32,
        master_sha256,
    );

    let mut parts: Vec<Vec<u8>> = Vec::with_capacity(frames.len() + 2);
    if frames.is_empty() {
        let mut single = Vec::with_capacity(ZBK_HEADER_LEN + index_bytes.len() + ZBK_FOOTER_LEN);
        single.extend_from_slice(&header_bytes);
        single.extend_from_slice(&index_bytes);
        single.extend_from_slice(&footer_bytes);
        parts.push(single);
    } else {
        let mut iter = frames.into_iter();
        let first_frame = iter.next().unwrap();
        let mut p0 = Vec::with_capacity(ZBK_HEADER_LEN + first_frame.len());
        p0.extend_from_slice(&header_bytes);
        p0.extend_from_slice(&first_frame);
        parts.push(p0);
        for frame in iter {
            parts.push(frame);
        }
        let mut tail = Vec::with_capacity(index_bytes.len() + ZBK_FOOTER_LEN);
        tail.extend_from_slice(&index_bytes);
        tail.extend_from_slice(&footer_bytes);
        parts.push(tail);
    }

    let archive_bytes: u64 = parts.iter().map(|p| p.len() as u64).sum();
    let archive_name = format!("backup_{:016x}.zbk", req.backup_id);
    target.write_single_archive(&archive_name, &parts)?;

    Ok(BackupReport {
        backup_id: req.backup_id,
        archive_name,
        total_chunks: entries.len() as u32,
        reused_chunks,
        raw_bytes: total_raw_bytes,
        archive_bytes,
        elapsed_ms: started.elapsed().as_millis() as u64,
        worker_threads: workers,
        master_sha256_hex: hex_encode(&master_sha256),
    })
}

pub fn verify_backup(
    archive_name: &str,
    aead_key: Option<[u8; 32]>,
    target: &dyn BackupTarget,
    worker_threads: usize,
) -> Result<VerifyReport> {
    let meta = read_archive_metadata(archive_name, target)?;
    let workers = worker_threads.max(1);

    let mut active_indices = Vec::with_capacity(meta.entries.len());
    let mut reused_chunks = 0u32;
    let mut total_raw_bytes = 0u64;
    for (idx, entry) in meta.entries.iter().enumerate() {
        total_raw_bytes += entry.raw_len as u64;
        if entry.reused_from_base {
            reused_chunks += 1;
        } else {
            active_indices.push(idx);
        }
    }

    let lane_count = workers.min(active_indices.len().max(1));
    let first_err: Mutex<Option<ZenonError>> = Mutex::new(None);
    let backup_id = meta.header.backup_id;
    let entries_ref = &meta.entries;
    let active_ref = &active_indices;

    std::thread::scope(|scope| {
        for lane in 0..lane_count {
            let err_ref = &first_err;
            scope.spawn(move || {
                try_set_sched_idle();
                for (pos, &entry_idx) in active_ref.iter().enumerate() {
                    if pos % lane_count != lane {
                        continue;
                    }
                    if err_ref.lock().unwrap().is_some() {
                        return;
                    }
                    let entry = &entries_ref[entry_idx];
                    let res = target
                        .read_range(archive_name, entry.file_offset, entry.frame_len as usize)
                        .and_then(|frame| decode_chunk_frame(&frame, entry, backup_id, aead_key));
                    if let Err(e) = res {
                        let mut guard = err_ref.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some(e);
                        }
                        return;
                    }
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap() {
        return Err(err);
    }

    Ok(VerifyReport {
        archive_name: archive_name.to_string(),
        backup_id: meta.header.backup_id,
        chunk_count: meta.entries.len() as u32,
        verified_chunks: active_indices.len() as u32,
        reused_chunks,
        total_raw_bytes,
        master_sha256_hex: hex_encode(&meta.footer.master_sha256),
    })
}

pub fn run_parallel_restore(
    req: &RestoreRequest,
    target: &dyn BackupTarget,
) -> Result<RestoreReport> {
    let started = Instant::now();
    let workers = req.worker_threads.max(1);
    let meta = read_archive_metadata(&req.archive_name, target)?;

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
            read_archive_metadata(base_name, target)?,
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
                try_set_sched_idle();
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
        elapsed_ms: started.elapsed().as_millis() as u64,
        pitr_wal_segments,
        pitr_records,
    })
}

fn read_archive_metadata(archive_name: &str, target: &dyn BackupTarget) -> Result<ArchiveMeta> {
    let total_len = target.object_len(archive_name)?;
    if total_len < (ZBK_HEADER_LEN + ZBK_FOOTER_LEN) as u64 {
        return Err(ZenonError::Corruption(
            "archive too small to contain ZBK1 header and footer".into(),
        ));
    }

    let footer_raw = target.read_range(
        archive_name,
        total_len - ZBK_FOOTER_LEN as u64,
        ZBK_FOOTER_LEN,
    )?;
    let footer = decode_footer(&footer_raw)?;

    let index_end = footer
        .index_offset
        .checked_add(footer.index_len)
        .ok_or_else(|| ZenonError::Corruption("ZBK1 index offset overflow".into()))?;
    if footer.index_offset < ZBK_HEADER_LEN as u64 || index_end != total_len - ZBK_FOOTER_LEN as u64
    {
        return Err(ZenonError::Corruption(
            "ZBK1 footer index bounds mismatch".into(),
        ));
    }

    let header_raw = target.read_range(archive_name, 0, ZBK_HEADER_LEN)?;
    let header = decode_header(&header_raw)?;
    let header_arr: [u8; ZBK_HEADER_LEN] = header_raw.as_slice().try_into().unwrap();

    let index_raw =
        target.read_range(archive_name, footer.index_offset, footer.index_len as usize)?;
    let calc_master = compute_master_sha256(&header_arr, &index_raw);
    if calc_master != footer.master_sha256 {
        return Err(ZenonError::Corruption(
            "ZBK1 master SHA-256 mismatch".into(),
        ));
    }

    let entries = decode_chunk_index(&index_raw)?;
    if entries.len() != footer.chunk_count as usize {
        return Err(ZenonError::Corruption(
            "ZBK1 chunk count mismatch between footer and index".into(),
        ));
    }

    Ok(ArchiveMeta {
        header,
        footer,
        entries,
    })
}

fn process_backup_job(
    job: &ChunkJob,
    base_reuse: &BaseReuseMap,
    zstd_level: i32,
    aead_key: Option<[u8; 32]>,
    backup_id: u64,
    raw_buf: &mut Vec<u8>,
    slab: &mut AlignedChunkSlab,
) -> Result<(ChunkIndexEntry, Option<Vec<u8>>)> {
    raw_buf.resize(job.len, 0);
    if job.len > 0 {
        let file = File::open(&job.abs_path)?;
        file.read_exact_at(raw_buf, job.file_offset)?;
    }

    if job.kind == BackupChunkKind::PaxSegment
        && let Some((base_sha, base_len)) =
            base_reuse.get(&(job.rel_path.clone(), job.part_index, job.part_count))
        && *base_len as usize == job.len
    {
        let raw_sha = sha256_bytes(raw_buf);
        if raw_sha == *base_sha {
            let entry = ChunkIndexEntry {
                chunk_id: job.chunk_id,
                ns_id: job.ns_id,
                kind: job.kind,
                part_index: job.part_index,
                part_count: job.part_count,
                file_offset: 0,
                frame_len: 0,
                raw_len: job.len as u32,
                zstd_len: 0,
                cipher_len: 0,
                raw_sha256: raw_sha,
                nonce: [0u8; 12],
                rel_path: job.rel_path.clone(),
                reused_from_base: true,
            };
            return Ok((entry, None));
        }
    }

    let (entry, framed) = encode_chunk_frame(
        job.chunk_id,
        job.ns_id,
        job.kind,
        job.part_index,
        job.part_count,
        job.rel_path.clone(),
        raw_buf,
        zstd_level,
        aead_key,
        backup_id,
        slab,
    )?;
    Ok((entry, Some(framed)))
}

fn collect_source_files(
    data_dir: &Path,
    namespace_filter: Option<NamespaceId>,
) -> Result<Vec<SourceFile>> {
    let mut out = Vec::new();

    if namespace_filter.is_none() {
        maybe_push_file(
            data_dir,
            "namespaces/registry.bin",
            SYSTEM_NS_ID,
            BackupChunkKind::Registry,
            &mut out,
        )?;
        maybe_push_file(
            data_dir,
            "identity.bin",
            SYSTEM_NS_ID,
            BackupChunkKind::Identity,
            &mut out,
        )?;
        maybe_push_file(
            data_dir,
            "config.lkg.bin",
            SYSTEM_NS_ID,
            BackupChunkKind::ConfigLkg,
            &mut out,
        )?;
    }

    if namespace_filter.is_none() || namespace_filter == Some(NamespaceId::SYSTEM) {
        maybe_push_file(
            data_dir,
            "namespaces/00/00/ns_00000000/backup_profiles.bin",
            SYSTEM_NS_ID,
            BackupChunkKind::BackupProfile,
            &mut out,
        )?;
    }

    match namespace_filter {
        Some(ns) => {
            let ns_path = namespace_dir(data_dir, ns.0);
            if ns_path.is_dir() {
                collect_namespace_pax_files(data_dir, &ns_path, ns.0, &mut out)?;
            }
        }
        None => {
            let ns_root = data_dir.join("namespaces");
            if ns_root.is_dir() {
                for hi_entry in std::fs::read_dir(&ns_root)? {
                    let hi_path = hi_entry?.path();
                    if !hi_path.is_dir() {
                        continue;
                    }
                    for lo_entry in std::fs::read_dir(&hi_path)? {
                        let lo_path = lo_entry?.path();
                        if !lo_path.is_dir() {
                            continue;
                        }
                        for ns_entry in std::fs::read_dir(&lo_path)? {
                            let ns_entry = ns_entry?;
                            let ns_path = ns_entry.path();
                            if !ns_path.is_dir() {
                                continue;
                            }
                            let fname = ns_entry.file_name();
                            let fname_str = fname.to_string_lossy();
                            let Some(hex_id) = fname_str.strip_prefix("ns_") else {
                                continue;
                            };
                            let Ok(ns_id) = u32::from_str_radix(hex_id, 16) else {
                                continue;
                            };
                            collect_namespace_pax_files(data_dir, &ns_path, ns_id, &mut out)?;
                        }
                    }
                }
            }
        }
    }

    out.sort_by(|a, b| {
        (a.ns_id, a.kind as u8, a.rel_path.as_str()).cmp(&(
            b.ns_id,
            b.kind as u8,
            b.rel_path.as_str(),
        ))
    });
    Ok(out)
}

fn collect_namespace_pax_files(
    data_dir: &Path,
    ns_path: &Path,
    ns_id: u32,
    out: &mut Vec<SourceFile>,
) -> Result<()> {
    let pax_dir = ns_path.join("pax");
    let scan_dirs: [&Path; 2] = [pax_dir.as_path(), ns_path];
    for dir in scan_dirs {
        if !dir.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let fname = entry.file_name();
            let s = fname.to_string_lossy();
            let kind = if s.starts_with("manifest_") && s.ends_with(".bin") {
                BackupChunkKind::PaxManifest
            } else if s.ends_with(".pax") {
                BackupChunkKind::PaxSegment
            } else {
                continue;
            };
            let rel = path
                .strip_prefix(data_dir)
                .map_err(|_| ZenonError::InvalidArg("failed to strip data_dir prefix".into()))?
                .to_string_lossy()
                .replace('\\', "/");
            let file_len = entry.metadata()?.len();
            out.push(SourceFile {
                abs_path: path,
                rel_path: rel,
                ns_id,
                kind,
                file_len,
            });
        }
    }
    Ok(())
}

fn maybe_push_file(
    data_dir: &Path,
    rel_path: &str,
    ns_id: u32,
    kind: BackupChunkKind,
    out: &mut Vec<SourceFile>,
) -> Result<()> {
    let abs_path = data_dir.join(rel_path);
    if abs_path.is_file() {
        let file_len = std::fs::metadata(&abs_path)?.len();
        out.push(SourceFile {
            abs_path,
            rel_path: rel_path.to_string(),
            ns_id,
            kind,
            file_len,
        });
    }
    Ok(())
}

fn validate_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains("..") || rel.contains('\\') {
        return Err(ZenonError::Corruption(format!(
            "invalid relative path in ZBK1 archive: {rel}"
        )));
    }
    Ok(())
}

fn try_set_sched_idle() {
    #[cfg(target_os = "linux")]
    // SAFETY: sched_param is zero-initialized and valid for SCHED_IDLE on current thread (pid 0).
    unsafe {
        let param = libc::sched_param { sched_priority: 0 };
        let _ = libc::sched_setscheduler(0, libc::SCHED_IDLE, &param);
    }
}
