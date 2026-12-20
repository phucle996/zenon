pub mod btree;
pub mod buffer_pool;
pub mod namespace;
pub mod page;
pub mod pax;
pub mod pax_store;
pub mod snapshot;
pub mod tablet;
pub mod undo;

pub use btree::{HotBTree, HotRowEntry};
pub use buffer_pool::{BufferPool, FrameMeta};
pub use namespace::{
    ActiveNamespaceSlot, DEFAULT_NS_ID, LocalSnapshotInfo, NS_REGISTRY_MAGIC, NS_REGISTRY_VERSION,
    NamespaceLifecycleManager, NamespaceMeta, NamespaceQuota, NamespaceRegistry, NamespaceState,
    SYSTEM_NS_ID, check_quota_ram_asm, decode_registry_bin, encode_registry_bin, namespace_dir,
    namespace_fanout_bucket_asm,
};
pub use page::{
    PAGE_FLAG_ALL_VISIBLE, PAGE_HEADER_SIZE, PAGE_MAGIC, PAGE_PAYLOAD_MAX, PAGE_VERSION,
    PageHeader, PageKind, seal_checksum, verify_checksum,
};
pub use pax::{
    ColdDeltaOverlay, ColdPaxPage, ColdPaxTablet, HotSealRow, LOCAL_REPACK_DEAD_THRESHOLD,
    PAX_PAGE_ROWS, PaxColumn, hash_bytes_u64,
};
pub use pax_store::{
    MANIFEST_MAGIC, MANIFEST_VERSION, PAX_FILE_MAGIC, PAX_FILE_VERSION, PaxDiskStore, PaxManifest,
    PaxManifestEntry, decode_cold_pax_tablet, decode_manifest, encode_cold_pax_tablet,
    encode_manifest,
};
pub use snapshot::{CowSnapshotManifest, TableSnapshotEntry, TabletSnapshotEntry};
pub use tablet::{
    BucketRangeTable, COALESCE_FILL_THRESHOLD, DEFAULT_MAX_TABLET_PAGES, DecodedWalDelete,
    DecodedWalPut, PRE_SPLIT_FILL_THRESHOLD, RangeEntry, TableStore, Tablet,
    decode_wal_delete_payload, decode_wal_put_payload, encode_wal_delete_payload,
    encode_wal_put_payload,
};
pub use undo::{RowVersionMeta, Snapshot, UNDO_PTR_NONE, UndoLog, UndoRecord};

#[cfg(test)]
mod tests;
