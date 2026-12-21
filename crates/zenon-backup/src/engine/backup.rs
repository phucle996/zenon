use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use zenon_core::{Result, ZenonError};

use crate::format::{
    AlignedChunkSlab, BackupChunkKind, ChunkFrameSpec, ChunkIndexEntry, ZBK_FLAG_AES256GCM,
    ZBK_FLAG_INCREMENTAL, ZBK_FLAG_ZSTD, ZBK_FOOTER_LEN, ZBK_HEADER_LEN, ZBK_MAGIC, ZBK_VERSION,
    ZbkHeader, compute_master_sha256, encode_chunk_frame, encode_chunk_index, encode_footer,
    encode_header, hex_encode, sha256_bytes,
};
use crate::target::BackupTarget;

use super::{
    BackupReport, BackupRequest, collect_source_files, read_archive_index, set_sched_idle,
};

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
            let meta = read_archive_index(base_name, target)?;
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
                set_sched_idle();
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
        ChunkFrameSpec {
            chunk_id: job.chunk_id,
            ns_id: job.ns_id,
            kind: job.kind,
            part_index: job.part_index,
            part_count: job.part_count,
            rel_path: job.rel_path.clone(),
            zstd_level,
            aead_key,
            backup_id,
        },
        raw_buf,
        slab,
    )?;
    Ok((entry, Some(framed)))
}
