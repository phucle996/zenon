use std::fs::File;
use std::os::unix::fs::FileExt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use zenon_core::{CoreClock, Result, SubTaskDesc, ZenonError};
use zenon_planner::{
    BackupSourceDesc, BackupTaskInput, BaseChunkRef, TaskColdMeta, plan_backup,
};
use zenon_worker::{DEFAULT_FUEL_QUANTUM, FuelScheduler, FuelStepOutcome};

use crate::format::{
    AlignedChunkSlab, BackupChunkKind, ChunkFrameSpec, ChunkIndexEntry, ZBK_FLAG_AES256GCM,
    ZBK_FLAG_INCREMENTAL, ZBK_FLAG_ZSTD, ZBK_FOOTER_LEN, ZBK_HEADER_LEN, ZBK_MAGIC, ZBK_VERSION,
    ZbkHeader, compute_master_sha256, encode_chunk_frame, encode_chunk_index, encode_footer,
    encode_header, hex_encode, sha256_bytes,
};
use crate::target::BackupTarget;

use super::{
    BackupReport, BackupRequest, chunk_object_path, collect_source_files, manifest_object_path,
    read_manifest, set_sched_idle,
};

pub fn run_parallel_backup(req: &BackupRequest, target: &dyn BackupTarget) -> Result<BackupReport> {
    if req.chunk_size_bytes == 0 {
        return Err(ZenonError::InvalidArg(
            "backup chunk_size_bytes must be > 0".into(),
        ));
    }
    let started_ns = CoreClock::coarse_ns();
    let workers = req.worker_threads.max(1);

    let (base_backup_id, base_chunks) = match &req.base_archive {
        Some(base_dir) => {
            let meta = read_manifest(base_dir, target)?;
            let mut refs = Vec::with_capacity(meta.entries.len());
            for entry in &meta.entries {
                if entry.kind == BackupChunkKind::PaxSegment {
                    refs.push(BaseChunkRef {
                        rel_path: entry.rel_path.clone().into_boxed_str(),
                        part_index: entry.part_index,
                        part_count: entry.part_count,
                        raw_sha256: entry.raw_sha256,
                        raw_len: entry.raw_len,
                        source_backup_id: meta.header.backup_id,
                        source_chunk_id: entry.chunk_id,
                    });
                }
            }
            (meta.header.backup_id, refs)
        }
        None => (0, Vec::new()),
    };

    let source_files = collect_source_files(&req.data_dir, req.namespace_filter)?;
    let sources: Vec<BackupSourceDesc> = source_files
        .iter()
        .map(|s| BackupSourceDesc {
            ns_id: s.ns_id,
            kind_tag: s.kind as u8,
            rel_path: s.rel_path.clone().into_boxed_str(),
            file_len: s.file_len,
        })
        .collect();

    let plan = plan_backup(BackupTaskInput {
        task_id: req.backup_id,
        backup_id: req.backup_id,
        base_backup_id,
        chunk_size_bytes: req.chunk_size_bytes,
        worker_lanes: u16::try_from(workers).unwrap_or(u16::MAX),
        sources,
        base_chunks,
    })?;

    let TaskColdMeta::Backup(cold) = &plan.cold else {
        return Err(ZenonError::InvalidArg("expected BackupPlanCold".into()));
    };

    let archive_name = format!("backup_{:016x}", req.backup_id);
    let lane_count = workers.min(plan.sub_tasks.len().max(1));
    let entries_out: Mutex<Vec<ChunkIndexEntry>> =
        Mutex::new(Vec::with_capacity(plan.sub_tasks.len()));
    let first_err: Mutex<Option<ZenonError>> = Mutex::new(None);
    let aborted = AtomicBool::new(false);
    let uploaded_chunk_bytes = AtomicU64::new(0);

    std::thread::scope(|scope| {
        for lane in 0..lane_count {
            let sub_tasks = &plan.sub_tasks;
            let cold_ref = cold;
            let data_dir = &req.data_dir;
            let archive_dir = &archive_name;
            let out_ref = &entries_out;
            let err_ref = &first_err;
            let aborted_ref = &aborted;
            let uploaded_ref = &uploaded_chunk_bytes;
            scope.spawn(move || {
                set_sched_idle();
                let mut sched = FuelScheduler::with_capacity(
                    sub_tasks.len().div_ceil(lane_count).max(8),
                    DEFAULT_FUEL_QUANTUM,
                );
                for (idx, desc) in sub_tasks.iter().enumerate() {
                    if idx % lane_count == lane {
                        sched.enqueue(0, idx as u32, desc);
                    }
                }
                let mut slab = AlignedChunkSlab::new(req.chunk_size_bytes + 4096);
                let mut raw_buf = Vec::with_capacity(req.chunk_size_bytes);
                let mut local_entries = Vec::new();

                while sched.step_next(Some(sub_tasks), |slot, _quantum| {
                    if aborted_ref.load(Ordering::Acquire) {
                        return FuelStepOutcome::Completed { fuel_used: 0 };
                    }
                    let desc = &sub_tasks[slot.sub_idx as usize];
                    let res = stream_backup_chunk(
                        StreamChunkCtx {
                            desc,
                            cold: cold_ref,
                            data_dir,
                            archive_dir,
                            req,
                            target,
                        },
                        &mut raw_buf,
                        &mut slab,
                    );
                    match res {
                        Ok((entry, written_bytes)) => {
                            if written_bytes > 0 {
                                uploaded_ref.fetch_add(written_bytes, Ordering::Relaxed);
                            }
                            local_entries.push(entry);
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
                        fuel_used: desc.fuel_cost,
                    }
                }) {}

                out_ref
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .extend(local_entries);
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
        return Err(err);
    }

    let mut entries = entries_out.into_inner().unwrap_or_else(|p| p.into_inner());
    entries.sort_unstable_by_key(|e| e.chunk_id);
    let reused_chunks = entries.iter().filter(|e| e.reused_from_base).count() as u32;

    let mut flags = ZBK_FLAG_ZSTD;
    if req.aead_key.is_some() {
        flags |= ZBK_FLAG_AES256GCM;
    }
    if req.base_archive.is_some() {
        flags |= ZBK_FLAG_INCREMENTAL;
    }

    let header = ZbkHeader {
        magic: ZBK_MAGIC,
        version: ZBK_VERSION,
        flags,
        backup_id: req.backup_id,
        base_backup_id,
        created_at_ms: CoreClock::wall_ms(),
        checkpoint_lsn: req.checkpoint_lsn,
        source_cores: u16::try_from(workers).unwrap_or(u16::MAX),
    };
    let header_bytes = encode_header(&header);
    let index_bytes = encode_chunk_index(&entries)?;
    let master_sha256 = compute_master_sha256(&header_bytes, &index_bytes);
    let (footer_bytes, _footer) = encode_footer(
        ZBK_HEADER_LEN as u64,
        index_bytes.len() as u64,
        entries.len() as u32,
        master_sha256,
    );

    let mut manifest = Vec::with_capacity(ZBK_HEADER_LEN + index_bytes.len() + ZBK_FOOTER_LEN);
    manifest.extend_from_slice(&header_bytes);
    manifest.extend_from_slice(&index_bytes);
    manifest.extend_from_slice(&footer_bytes);
    let manifest_len = manifest.len() as u64;

    target.put_object(&manifest_object_path(&archive_name), &manifest)?;

    Ok(BackupReport {
        backup_id: req.backup_id,
        archive_name,
        total_chunks: entries.len() as u32,
        reused_chunks,
        raw_bytes: cold.total_raw_bytes,
        archive_bytes: uploaded_chunk_bytes.load(Ordering::Relaxed) + manifest_len,
        elapsed_ms: CoreClock::coarse_ns().saturating_sub(started_ns) / 1_000_000,
        worker_threads: workers,
        master_sha256_hex: hex_encode(&master_sha256),
    })
}

struct StreamChunkCtx<'a> {
    desc: &'a SubTaskDesc,
    cold: &'a zenon_planner::BackupPlanCold,
    data_dir: &'a std::path::Path,
    archive_dir: &'a str,
    req: &'a BackupRequest,
    target: &'a dyn BackupTarget,
}

fn stream_backup_chunk(
    ctx: StreamChunkCtx<'_>,
    raw_buf: &mut Vec<u8>,
    slab: &mut AlignedChunkSlab,
) -> Result<(ChunkIndexEntry, u64)> {
    let desc = ctx.desc;
    let src = &ctx.cold.sources[desc.source_idx as usize];
    let kind = BackupChunkKind::from_u8(desc.arg0 as u8)?;
    let len = desc.payload_len as usize;

    raw_buf.resize(len, 0);
    if len > 0 {
        let abs_path = ctx.data_dir.join(src.rel_path.as_ref());
        let file = File::open(&abs_path)?;
        file.read_exact_at(raw_buf, desc.offset)?;
    }

    if kind == BackupChunkKind::PaxSegment
        && let Some(base_ref) = &ctx.cold.base_candidates[desc.sub_id as usize]
        && base_ref.raw_len as usize == len
    {
        let raw_sha = sha256_bytes(raw_buf);
        if raw_sha == base_ref.raw_sha256 {
            let entry = ChunkIndexEntry {
                chunk_id: desc.sub_id,
                ns_id: desc.ns_id,
                kind,
                part_index: desc.part_index,
                part_count: desc.part_count,
                file_offset: base_ref.source_chunk_id as u64,
                frame_len: 0,
                raw_len: desc.payload_len,
                zstd_len: 0,
                cipher_len: 0,
                raw_sha256: raw_sha,
                nonce: [0u8; 12],
                rel_path: src.rel_path.to_string(),
                reused_from_base: true,
            };
            return Ok((entry, 0));
        }
    }

    let (entry, framed) = encode_chunk_frame(
        ChunkFrameSpec {
            chunk_id: desc.sub_id,
            ns_id: desc.ns_id,
            kind,
            part_index: desc.part_index,
            part_count: desc.part_count,
            rel_path: src.rel_path.to_string(),
            zstd_level: ctx.req.zstd_level,
            aead_key: ctx.req.aead_key,
            backup_id: ctx.req.backup_id,
        },
        raw_buf,
        slab,
    )?;
    let frame_len = framed.len() as u64;
    let obj_path = chunk_object_path(ctx.archive_dir, entry.chunk_id);
    ctx.target.put_object(&obj_path, &framed)?;
    Ok((entry, frame_len))
}
