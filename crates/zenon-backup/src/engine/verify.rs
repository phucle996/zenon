use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use zenon_core::{
    Result, SubTaskDesc, SubTaskKind, TARGET_CORE_ANY, TASK_FLAG_NEEDS_IO_LANE,
    TASK_FLAG_READ_ONLY, ZenonError,
};
use zenon_worker::{DEFAULT_FUEL_QUANTUM, FuelScheduler, FuelStepOutcome};

use crate::format::{decode_chunk_frame, hex_encode};
use crate::target::BackupTarget;

use super::{VerifyReport, chunk_object_path, read_manifest, set_sched_idle};

pub fn verify_backup(
    archive_name: &str,
    aead_key: Option<[u8; 32]>,
    target: &dyn BackupTarget,
    worker_threads: usize,
) -> Result<VerifyReport> {
    let meta = read_manifest(archive_name, target)?;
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

    let sub_tasks: Vec<SubTaskDesc> = active_indices
        .iter()
        .enumerate()
        .map(|(i, &entry_idx)| SubTaskDesc {
            task_id: meta.header.backup_id,
            offset: 0,
            arg0: entry_idx as u64,
            arg1: 0,
            sub_id: i as u32,
            ns_id: meta.entries[entry_idx].ns_id,
            fuel_cost: (meta.entries[entry_idx].frame_len.div_ceil(4096)).max(1),
            payload_len: meta.entries[entry_idx].frame_len,
            source_idx: entry_idx as u32,
            part_index: meta.entries[entry_idx].part_index,
            part_count: meta.entries[entry_idx].part_count,
            kind: SubTaskKind::BackupChunk as u8,
            flags: TASK_FLAG_READ_ONLY | TASK_FLAG_NEEDS_IO_LANE,
            target_core: TARGET_CORE_ANY,
        })
        .collect();

    let lane_count = workers.min(sub_tasks.len().max(1));
    let first_err: Mutex<Option<ZenonError>> = Mutex::new(None);
    let aborted = AtomicBool::new(false);
    let backup_id = meta.header.backup_id;
    let entries_ref = &meta.entries;
    let tasks_ref = &sub_tasks;

    std::thread::scope(|scope| {
        for lane in 0..lane_count {
            let err_ref = &first_err;
            let aborted_ref = &aborted;
            scope.spawn(move || {
                set_sched_idle();
                let mut sched = FuelScheduler::with_capacity(
                    tasks_ref.len().div_ceil(lane_count).max(8),
                    DEFAULT_FUEL_QUANTUM,
                );
                for (i, desc) in tasks_ref.iter().enumerate() {
                    if i % lane_count == lane {
                        sched.enqueue(0, i as u32, desc);
                    }
                }
                while sched.step_next(Some(tasks_ref), |slot, _quantum| {
                    if aborted_ref.load(Ordering::Acquire) {
                        return FuelStepOutcome::Completed { fuel_used: 0 };
                    }
                    let desc = &tasks_ref[slot.sub_idx as usize];
                    let entry = &entries_ref[desc.source_idx as usize];
                    let obj = chunk_object_path(archive_name, entry.chunk_id);
                    let res = target
                        .get_object(&obj)
                        .and_then(|frame| decode_chunk_frame(&frame, entry, backup_id, aead_key));
                    if let Err(e) = res {
                        aborted_ref.store(true, Ordering::Release);
                        let mut guard = err_ref.lock().unwrap_or_else(|p| p.into_inner());
                        if guard.is_none() {
                            *guard = Some(e);
                        }
                    }
                    FuelStepOutcome::Completed {
                        fuel_used: desc.fuel_cost,
                    }
                }) {}
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap_or_else(|p| p.into_inner()) {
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
