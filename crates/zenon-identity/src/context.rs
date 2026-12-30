use zenon_core::NamespaceId;

use crate::perm::{PermMask, ROOT_LEVEL, RoleId, UserId};

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NsOwnerEntry {
    pub owner_user_id: UserId,
    pub owner_role_id: RoleId,
    pub owner_level: u16,
    pub suspended: u8,
    pub _pad: [u8; 7],
    pub owner_mask: PermMask,
}

const _: () = assert!(std::mem::size_of::<NsOwnerEntry>() == 24);

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActorContext {
    pub user_id: UserId,
    pub tenant_id: u32,
    pub role_id: RoleId,
    pub role_level: u16,
    pub _pad: u32,
    pub base_mask: PermMask,
}

const _: () = assert!(std::mem::size_of::<ActorContext>() == 24);

impl ActorContext {
    #[inline(always)]
    pub const fn root() -> Self {
        Self {
            user_id: UserId::ROOT_USER_ID,
            tenant_id: 0,
            role_id: RoleId::ROOT_ROLE_ID,
            role_level: ROOT_LEVEL,
            _pad: 0,
            base_mask: PermMask::ALL,
        }
    }

    #[inline(always)]
    pub const fn ns_id(&self) -> NamespaceId {
        NamespaceId(self.tenant_id)
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionIdentityCache {
    pub user_id: UserId,
    pub tenant_id: u32,
    pub role_id: RoleId,
    pub role_level: u16,
    pub _pad: u32,
    pub cached_epoch: u64,
    pub base_mask: PermMask,
}

const _: () = assert!(std::mem::size_of::<SessionIdentityCache>() == 32);

impl SessionIdentityCache {
    #[inline(always)]
    pub const fn root(epoch: u64) -> Self {
        Self {
            user_id: UserId::ROOT_USER_ID,
            tenant_id: 0,
            role_id: RoleId::ROOT_ROLE_ID,
            role_level: ROOT_LEVEL,
            _pad: 0,
            cached_epoch: epoch,
            base_mask: PermMask::ALL,
        }
    }

    #[inline(always)]
    pub const fn to_actor(&self) -> ActorContext {
        ActorContext {
            user_id: self.user_id,
            tenant_id: self.tenant_id,
            role_id: self.role_id,
            role_level: self.role_level,
            _pad: 0,
            base_mask: self.base_mask,
        }
    }

    #[inline(always)]
    pub const fn ns_id(&self) -> NamespaceId {
        NamespaceId(self.tenant_id)
    }
}
