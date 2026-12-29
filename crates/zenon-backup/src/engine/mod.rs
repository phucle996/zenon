mod backup;
mod restore;
mod verify;

use std::path::{Path, PathBuf};

use zenon_core::{NamespaceId, Result, ZenonError};
use zenon_storage::{SYSTEM_NS_ID, namespace_dir};
use zenon_wal::WalRecord;

use crate::format::{
    BackupChunkKind, ChunkIndexEntry, ZBK_FOOTER_LEN, ZBK_HEADER_LEN, ZbkFooter, ZbkHeader,
    compute_master_sha256, decode_chunk_index, decode_footer, decode_header,
};
use crate::target::BackupTarget;

pub use backup::run_parallel_backup;
pub use restore::run_parallel_restore;
pub use verify::verify_backup;

pub const MANIFEST_FILE_NAME: &str = "manifest.zbm";

#[inline]
pub fn manifest_object_path(archive_dir: &str) -> String {
    format!("{archive_dir}/{MANIFEST_FILE_NAME}")
}

#[inline]
pub fn chunk_object_path(archive_dir: &str, chunk_id: u32) -> String {
    format!("{archive_dir}/chunk_{chunk_id:06}.zbc")
}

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

pub(crate) struct SourceFile {
    pub(crate) rel_path: String,
    pub(crate) ns_id: u32,
    pub(crate) kind: BackupChunkKind,
    pub(crate) file_len: u64,
}

pub(crate) struct ArchiveMeta {
    pub(crate) header: ZbkHeader,
    pub(crate) footer: ZbkFooter,
    pub(crate) entries: Vec<ChunkIndexEntry>,
}

pub(crate) fn read_manifest(archive_dir: &str, target: &dyn BackupTarget) -> Result<ArchiveMeta> {
    let manifest_raw = target.get_object(&manifest_object_path(archive_dir))?;
    if manifest_raw.len() < ZBK_HEADER_LEN + ZBK_FOOTER_LEN {
        return Err(ZenonError::Corruption(
            "backup manifest too small to contain header and footer".into(),
        ));
    }

    let footer_start = manifest_raw.len() - ZBK_FOOTER_LEN;
    let footer = decode_footer(&manifest_raw[footer_start..])?;
    let index_end = footer
        .index_offset
        .checked_add(footer.index_len)
        .ok_or_else(|| ZenonError::Corruption("manifest index offset overflow".into()))?;
    if footer.index_offset != ZBK_HEADER_LEN as u64 || index_end != footer_start as u64 {
        return Err(ZenonError::Corruption(
            "manifest footer index bounds mismatch".into(),
        ));
    }

    let header_slice = &manifest_raw[..ZBK_HEADER_LEN];
    let header = decode_header(header_slice)?;
    let header_arr: [u8; ZBK_HEADER_LEN] = header_slice
        .try_into()
        .map_err(|_| ZenonError::Corruption("invalid manifest header length".into()))?;

    let index_raw = &manifest_raw[ZBK_HEADER_LEN..footer_start];
    let calc_master = compute_master_sha256(&header_arr, index_raw);
    if calc_master != footer.master_sha256 {
        return Err(ZenonError::Corruption(
            "manifest master SHA-256 mismatch".into(),
        ));
    }

    let entries = decode_chunk_index(index_raw)?;
    if entries.len() != footer.chunk_count as usize {
        return Err(ZenonError::Corruption(
            "manifest chunk count mismatch between footer and index".into(),
        ));
    }

    Ok(ArchiveMeta {
        header,
        footer,
        entries,
    })
}

pub(crate) fn collect_source_files(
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
            rel_path: rel_path.to_string(),
            ns_id,
            kind,
            file_len,
        });
    }
    Ok(())
}

pub(crate) fn set_sched_idle() {
    #[cfg(target_os = "linux")]
    // SAFETY: sched_param is zero-initialized and valid for SCHED_IDLE on current thread (pid 0).
    unsafe {
        let param = libc::sched_param { sched_priority: 0 };
        let _ = libc::sched_setscheduler(0, libc::SCHED_IDLE, &param);
    }
}
