pub mod barrier;
pub mod broker;
pub mod cluster;
mod cluster_recover;
#[cfg(test)]
mod cluster_tests;
pub mod io_ring;
pub mod recovery;
pub mod sector;
mod worker_pool;

use zenon_core::SECTOR_SIZE;

pub use barrier::{InOrderCommitBarrier, PendingTxHandle, RingSlotPool, RingWalSlotState};
pub use broker::{
    MAX_WAL_READERS, SavedWalReaderCheckpoint, WalChangeOp, WalChangeRecord, WalPollOutcome,
    WalReaderId, WalReaderKind, WalReaderPolicy, WalReaderSpec, WalRingBroker,
};
pub use cluster::{
    PART_WAL_ENV_MAGIC, PART_WAL_TAG_COMMIT, PART_WAL_TAG_PREPARE, PART_WAL_TAG_SINGLE,
    PartitionedWalCluster, PreparedMultiShardBatch, RecoveredPartitionedRecord, ShardWriteItem,
};
pub use cluster_recover::recover_partitioned_hlc;
pub use io_ring::{PerCoreRingWal, PerCoreRingWalConfig};
pub use recovery::{
    RecoveredCoreWal, RecoveredSlot, recover_multi_core_hlc_ordered, recover_ring_slot_bytes,
    recover_ring_slots, recover_ring_wal_dir, recover_ring_wal_multi_core,
};
pub use sector::{
    RingRecordKind, batch_encoded_sectors, encode_batch_into_sectors, encode_oversized_as_chunks,
    nt_sfence, stream_sector_nt, stream_sector_regular,
};

pub const RING_SECTOR_MAGIC: u32 = 0x5A52_5737;
pub const RING_SECTOR_HEADER_SIZE: usize = 24;
pub const RING_SECTOR_PAYLOAD_CAP: usize = SECTOR_SIZE - RING_SECTOR_HEADER_SIZE;
pub const RING_FIXED_SLOTS: usize = 8;
pub const RING_SLOT_BUF_BYTES: usize = 512 * 1024;
pub const MAX_WAL_CHUNK_BYTES: usize = 256 * 1024;

pub const SEC_FLAG_BATCH_START: u16 = 1 << 0;
pub const SEC_FLAG_BATCH_END: u16 = 1 << 1;
pub const SEC_FLAG_HAS_TRUNCATE: u16 = 1 << 2;
pub const SEC_FLAG_HAS_CHUNK: u16 = 1 << 3;

pub const CHUNK_FLAG_FIRST: u8 = 1 << 0;
pub const CHUNK_FLAG_CONT: u8 = 1 << 1;
pub const CHUNK_FLAG_LAST: u8 = 1 << 2;

pub const TX_FLAG_DURABLE: u8 = 1 << 0;
pub const TX_FLAG_ABORTED: u8 = 1 << 1;

pub type TxDurabilityBits = u8;

const MAX_RING_SEGMENTS: usize = 64;

const REC_TAG_DATA: u8 = 1;
const REC_TAG_WAL_CHUNK: u8 = 2;
const REC_TAG_RAFT_TRUNCATE: u8 = 3;
const REC_TAG_CHECKPOINT: u8 = 4;

const REC_DATA_HDR_SIZE: usize = 45;
const REC_CHUNK_HDR_SIZE: usize = 26;
const REC_TRUNCATE_SIZE: usize = 33;
const REC_CHECKPOINT_SIZE: usize = 17;
