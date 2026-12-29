pub mod lifecycle;
pub mod registry;
pub mod snapshot;

pub use lifecycle::{ActiveNamespaceSlot, NamespaceLifecycleManager};
pub use registry::{
    DEFAULT_NS_ID, NS_REGISTRY_MAGIC, NS_REGISTRY_VERSION, NamespaceMeta, NamespaceQuota,
    NamespaceRegistry, NamespaceState, SYSTEM_NS_ID, check_quota_ram_asm, decode_registry_bin,
    encode_registry_bin,
};
pub use snapshot::LocalSnapshotInfo;
pub(crate) use zenon_core::NAMESPACES_DIR_NAME as REGISTRY_DIR_NAME;
pub use zenon_core::{namespace_dir, namespace_fanout_bucket_asm};
