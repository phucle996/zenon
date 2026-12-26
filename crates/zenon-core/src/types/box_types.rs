use serde::{Deserialize, Serialize};

use super::ids::{BoxId, BoxRuleId, NamespaceId, TableId};

pub const DEFAULT_BOX_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_BOX_LEASE_MS: u64 = 30_000;
pub const BOX_WAL_TABLET_TAG: u64 = 0x4000_0000_0000_0000;

#[inline(always)]
pub const fn wal_box_tablet_id(box_id: BoxId) -> super::ids::TabletId {
    super::ids::TabletId(BOX_WAL_TABLET_TAG | (box_id.0 as u64))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum BoxMode {
    #[default]
    Queue = 0,
    Ring = 1,
    Ttl = 2,
}

impl BoxMode {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queue => "QUEUE",
            Self::Ring => "RING",
            Self::Ttl => "TTL",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[repr(u8)]
pub enum BoxOpKind {
    #[default]
    Manual = 0,
    Insert = 1,
    Update = 2,
    Delete = 3,
}

impl BoxOpKind {
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Manual),
            1 => Some(Self::Insert),
            2 => Some(Self::Update),
            3 => Some(Self::Delete),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "MANUAL",
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxSchema {
    pub id: BoxId,
    pub ns_id: NamespaceId,
    pub name: String,
    pub mode: BoxMode,
    pub ttl_ms: u64,
    pub max_bytes: u64,
    pub dedup: bool,
}

impl BoxSchema {
    #[inline(always)]
    pub const fn home_shard(&self, ns_shards: u16) -> u16 {
        crate::shard_for_u64(((self.ns_id.0 as u64) << 32) | (self.id.0 as u64), ns_shards)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BoxRuleTrigger {
    TableWrite {
        table_id: TableId,
        on_insert: bool,
        on_update: bool,
        on_delete: bool,
    },
    BoxPush {
        box_id: BoxId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BoxRuleAction {
    PushIntoBox {
        box_id: BoxId,
        key_col: Option<u16>,
        payload_col: Option<u16>,
    },
    ApplyIntoTable {
        table_id: TableId,
        on_conflict_nothing: bool,
        consume: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxRuleDef {
    pub id: BoxRuleId,
    pub ns_id: NamespaceId,
    pub name: String,
    pub trigger: BoxRuleTrigger,
    pub action: BoxRuleAction,
}
