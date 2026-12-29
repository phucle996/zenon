pub mod engine;
pub mod format;
pub mod pitr;
pub mod profile;
pub mod target;

#[cfg(test)]
mod tests;

pub use engine::{
    BackupReport, BackupRequest, MANIFEST_FILE_NAME, RestoreReport, RestoreRequest, VerifyReport,
    chunk_object_path, manifest_object_path, run_parallel_backup, run_parallel_restore,
    verify_backup,
};
pub use format::{
    AlignedChunkSlab, BackupChunkKind, ChunkFrameSpec, ChunkIndexEntry, ZBK_END_MAGIC,
    ZBK_FLAG_AES256GCM, ZBK_FLAG_INCREMENTAL, ZBK_FLAG_ZSTD, ZBK_FOOTER_LEN, ZBK_HEADER_LEN,
    ZBK_MAGIC, ZBK_VERSION, ZbkFooter, ZbkHeader, compute_master_sha256, decode_chunk_frame,
    decode_chunk_index, decode_footer, decode_header, encode_chunk_frame, encode_chunk_index,
    encode_footer, encode_header, hex_encode, nt_stage_backup_chunk_asm, sha256_bytes,
    zbk_parse_footer_asm,
};
pub use pitr::{
    CoreWalArchiveQueue, PitrArchiveGap, PitrGapReason, WalArchiveEntry, WalArchiveHeader,
    ZWAL_MAGIC, ZWAL_VERSION, collect_pitr_wal_segments, decode_wal_archive_segment,
    decode_wal_archive_with_header, encode_wal_archive_segment, replay_archived_wal,
};
pub use profile::{
    BackupProfile, BackupProfileRegistry, BackupTargetKind, DEFAULT_ARCHIVE_MAX_RAM_BYTES,
    DEFAULT_ARCHIVE_TIMEOUT_MS, DEFAULT_CHUNK_SIZE_BYTES, RedactedBackupProfile, ZBP_MAGIC,
    ZBP_VERSION, decode_profiles_bin, encode_profiles_bin, profile_registry_path,
};
pub use target::{BackupTarget, LocalFsTarget, S3Target, TargetBackend};
