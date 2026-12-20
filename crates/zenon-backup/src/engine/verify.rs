use std::sync::Mutex;

use zenon_core::{Result, ZenonError};

use crate::format::{decode_chunk_frame, hex_encode};
use crate::target::BackupTarget;

use super::{VerifyReport, read_archive_index, set_sched_idle};

pub fn verify_backup(
    archive_name: &str,
    aead_key: Option<[u8; 32]>,
    target: &dyn BackupTarget,
    worker_threads: usize,
) -> Result<VerifyReport> {
    let meta = read_archive_index(archive_name, target)?;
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
                set_sched_idle();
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
