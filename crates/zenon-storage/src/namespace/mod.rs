pub mod lifecycle;
pub mod registry;
pub mod snapshot;

use std::path::{Path, PathBuf};

pub use lifecycle::{ActiveNamespaceSlot, NamespaceLifecycleManager};
pub use registry::{
    DEFAULT_NS_ID, NS_REGISTRY_MAGIC, NS_REGISTRY_VERSION, NamespaceMeta, NamespaceQuota,
    NamespaceRegistry, NamespaceState, SYSTEM_NS_ID, check_quota_ram_asm, decode_registry_bin,
    encode_registry_bin,
};
pub use snapshot::LocalSnapshotInfo;

const REGISTRY_DIR_NAME: &str = "namespaces";

#[inline(always)]
pub const fn namespace_fanout_bucket_asm(ns_id: u32) -> (u8, u8) {
    (((ns_id >> 8) & 0xff) as u8, (ns_id & 0xff) as u8)
}

#[inline]
pub fn namespace_dir(base_dir: &Path, ns_id: u32) -> PathBuf {
    let (hi, lo) = namespace_fanout_bucket_asm(ns_id);
    base_dir.join(format!(
        "{REGISTRY_DIR_NAME}/{hi:02x}/{lo:02x}/ns_{ns_id:08x}"
    ))
}
