mod claim;
mod dag;
mod dedup;
mod persist;
mod schema;
mod slab;
mod store;
#[cfg(test)]
mod tests;

pub use dag::validate_rule_no_cycle;
pub use persist::{
    BoxWalPush, decode_wal_box_ack, decode_wal_box_push, encode_wal_box_ack, encode_wal_box_push,
};
pub use schema::{
    BOX_WAL_TABLET_TAG, BoxOpKind, BoxRuleAction, BoxRuleDef, BoxRuleTrigger, BoxSchema,
    DEFAULT_BOX_LEASE_MS, DEFAULT_BOX_MAX_RAM_BYTES, DEFAULT_NS_BOX_RAM_BYTES, wal_box_tablet_id,
};
pub use slab::{
    BOX_RECORD_HEADER_SIZE, BOX_SLAB_TARGET_BYTES, BoxRecordHeader, BoxRecordOwned,
    retention_window_ms,
};
pub use store::{BoxClaimReq, BoxPushInput, BoxStats, BoxStore};
