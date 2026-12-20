use std::mem::{align_of, size_of};

use zenon_core::NamespaceId;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PoolMode {
    Transaction = 0,
    Session = 1,
    Statement = 2,
}

impl PoolMode {
    #[inline(always)]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::Transaction),
            1 => Some(Self::Session),
            2 => Some(Self::Statement),
            _ => None,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetRole {
    Leader = 0,
    Voter = 1,
    Learner = 2,
}

impl TargetRole {
    #[inline(always)]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::Leader),
            1 => Some(Self::Voter),
            2 => Some(Self::Learner),
            _ => None,
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Eq)]
pub struct ZenonPoolKey {
    pub node_id: u32,
    pub core_id: u16,
    pub role: u8,
    pub pool_mode: u8,
    pub tenant_id: u32,
    pub db_id: u32,
    pub topology_epoch: u64,
}

const _: () = assert!(size_of::<ZenonPoolKey>() == 24);
const _: () = assert!(align_of::<ZenonPoolKey>() == 8);

impl ZenonPoolKey {
    #[inline(always)]
    const fn words(&self) -> [u64; 3] {
        let w0 = (self.node_id as u64)
            | ((self.core_id as u64) << 32)
            | ((self.role as u64) << 48)
            | ((self.pool_mode as u64) << 56);
        let w1 = (self.tenant_id as u64) | ((self.db_id as u64) << 32);
        [w0, w1, self.topology_epoch]
    }
}

impl PartialEq for ZenonPoolKey {
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
        let a = self.words();
        let b = other.words();
        ((a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2])) == 0
    }
}

impl std::hash::Hash for ZenonPoolKey {
    #[inline(always)]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let w = self.words();
        state.write_u64(w[0]);
        state.write_u64(w[1]);
        state.write_u64(w[2]);
    }
}

impl ZenonPoolKey {
    #[inline(always)]
    pub const fn new(
        node_id: u32,
        core_id: u16,
        role: TargetRole,
        pool_mode: PoolMode,
        tenant_id: u32,
        db_id: u32,
        topology_epoch: u64,
    ) -> Self {
        Self {
            node_id,
            core_id,
            role: role as u8,
            pool_mode: pool_mode as u8,
            tenant_id,
            db_id,
            topology_epoch,
        }
    }

    #[inline(always)]
    pub const fn with_epoch(mut self, topology_epoch: u64) -> Self {
        self.topology_epoch = topology_epoch;
        self
    }

    #[inline(always)]
    pub const fn target_role(&self) -> Option<TargetRole> {
        TargetRole::from_u8(self.role)
    }

    #[inline(always)]
    pub const fn mode(&self) -> Option<PoolMode> {
        PoolMode::from_u8(self.pool_mode)
    }

    #[inline(always)]
    pub const fn ns_id(&self) -> NamespaceId {
        NamespaceId(self.tenant_id)
    }
}
