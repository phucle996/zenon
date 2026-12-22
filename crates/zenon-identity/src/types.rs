use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, Not};

use zenon_core::{NamespaceId, Result, ZenonError};

pub const NS_SCOPE_BIT: u16 = 0x8000;
pub const TENANT_SCOPE_BIT: u16 = NS_SCOPE_BIT;
pub const INDEX_MASK: u16 = 0x7FFF;
pub const ROOT_ROLE_ID: RoleId = RoleId(0);
pub const ROOT_LEVEL: u16 = u16::MAX;
pub const ROOT_USER_ID: UserId = UserId(0);

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct RoleId(pub u16);

impl RoleId {
    pub const NS_SCOPE_BIT: u16 = NS_SCOPE_BIT;
    pub const TENANT_SCOPE_BIT: u16 = TENANT_SCOPE_BIT;
    pub const INDEX_MASK: u16 = INDEX_MASK;
    pub const ROOT: Self = ROOT_ROLE_ID;
    pub const ROOT_ROLE_ID: Self = ROOT_ROLE_ID;
    pub const ROOT_LEVEL: u16 = ROOT_LEVEL;

    #[inline(always)]
    pub const fn new_global(idx: u16) -> Option<Self> {
        if idx > Self::INDEX_MASK {
            return None;
        }
        Some(Self(idx))
    }

    #[inline(always)]
    pub const fn new_namespaced(idx: u16) -> Option<Self> {
        if idx > Self::INDEX_MASK {
            return None;
        }
        Some(Self(idx | Self::NS_SCOPE_BIT))
    }

    #[inline(always)]
    pub const fn new_tenant(idx: u16) -> Option<Self> {
        Self::new_namespaced(idx)
    }

    #[inline(always)]
    pub const fn is_ns_scoped(self) -> bool {
        (self.0 & Self::NS_SCOPE_BIT) != 0
    }

    #[inline(always)]
    pub const fn is_tenant(self) -> bool {
        self.is_ns_scoped()
    }

    #[inline(always)]
    pub const fn is_global(self) -> bool {
        (self.0 & Self::NS_SCOPE_BIT) == 0
    }

    #[inline(always)]
    pub const fn slot_index(self) -> usize {
        (self.0 & Self::INDEX_MASK) as usize
    }
}

#[inline(never)]
pub fn role_id_is_ns_scoped_asm(role: RoleId) -> bool {
    role.is_ns_scoped()
}

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct UserId(pub u32);

impl UserId {
    pub const ROOT_USER_ID: Self = ROOT_USER_ID;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserNsBinding {
    pub user_id: UserId,
    pub ns_id: u32,
    pub role_id: RoleId,
}

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PermMask(pub u64);

impl PermMask {
    pub const NONE: Self = Self(0);
    pub const ALL: Self = Self(u64::MAX);

    pub const SELECT: Self = Self(1 << 0);
    pub const INSERT: Self = Self(1 << 1);
    pub const UPDATE: Self = Self(1 << 2);
    pub const DELETE: Self = Self(1 << 3);
    pub const TRUNCATE: Self = Self(1 << 4);
    pub const COPY: Self = Self(1 << 5);
    pub const EXPLAIN: Self = Self(1 << 6);
    pub const USE_INDEX: Self = Self(1 << 7);
    pub const USE_ROLLUP: Self = Self(1 << 8);
    pub const READ_REPLICA: Self = Self(1 << 9);
    pub const ANALYZE: Self = Self(1 << 10);
    pub const PERF: Self = Self(1 << 11);
    pub const WATCH: Self = Self(1 << 12);
    pub const LISTEN: Self = Self(1 << 13);
    pub const NOTIFY: Self = Self(1 << 14);

    pub const CREATE_TABLE: Self = Self(1 << 16);
    pub const DROP_TABLE: Self = Self(1 << 17);
    pub const ALTER_TABLE: Self = Self(1 << 18);
    pub const CREATE_INDEX: Self = Self(1 << 19);
    pub const DROP_INDEX: Self = Self(1 << 20);
    pub const CREATE_ROLLUP: Self = Self(1 << 21);
    pub const CREATE_SNAPSHOT: Self = Self(1 << 22);

    pub const CREATE_USER: Self = Self(1 << 32);
    pub const DROP_USER: Self = Self(1 << 33);
    pub const CREATE_ROLE: Self = Self(1 << 34);
    pub const DROP_ROLE: Self = Self(1 << 35);
    pub const GRANT_PERM: Self = Self(1 << 36);
    pub const REVOKE_PERM: Self = Self(1 << 37);
    pub const RESET_PASSWORD: Self = Self(1 << 38);
    pub const VIEW_AUDIT: Self = Self(1 << 39);
    pub const USER_ADMIN: Self = Self(1 << 40);
    pub const BACKUP_ADMIN: Self = Self(1 << 41);

    pub const VIEW_TOPOLOGY: Self = Self(1 << 48);
    pub const TRANSFER_LEADER: Self = Self(1 << 49);
    pub const MANAGE_REPLICAS: Self = Self(1 << 50);
    pub const MANAGE_QUOTA: Self = Self(1 << 51);
    pub const SEAL_TABLET: Self = Self(1 << 52);
    pub const MAINTENANCE: Self = Self(1 << 53);
    pub const PEER_REPLICATE: Self = Self(1 << 54);
    pub const SYSTEM_ADMIN: Self = Self(1 << 55);

    #[inline(always)]
    pub const fn contains_all(self, req: Self) -> bool {
        (req.0 & !self.0) == 0
    }

    #[inline(always)]
    pub const fn is_subset_of(self, superset: Self) -> bool {
        (self.0 & !superset.0) == 0
    }

    pub fn from_name(name: &str) -> Option<Self> {
        const TABLE: [(&str, PermMask); 42] = [
            ("NONE", PermMask::NONE),
            ("ALL", PermMask::ALL),
            ("SELECT", PermMask::SELECT),
            ("INSERT", PermMask::INSERT),
            ("UPDATE", PermMask::UPDATE),
            ("DELETE", PermMask::DELETE),
            ("TRUNCATE", PermMask::TRUNCATE),
            ("COPY", PermMask::COPY),
            ("EXPLAIN", PermMask::EXPLAIN),
            ("USE_INDEX", PermMask::USE_INDEX),
            ("USE_ROLLUP", PermMask::USE_ROLLUP),
            ("READ_REPLICA", PermMask::READ_REPLICA),
            ("ANALYZE", PermMask::ANALYZE),
            ("PERF", PermMask::PERF),
            ("WATCH", PermMask::WATCH),
            ("LISTEN", PermMask::LISTEN),
            ("NOTIFY", PermMask::NOTIFY),
            ("CREATE_TABLE", PermMask::CREATE_TABLE),
            ("DROP_TABLE", PermMask::DROP_TABLE),
            ("ALTER_TABLE", PermMask::ALTER_TABLE),
            ("CREATE_INDEX", PermMask::CREATE_INDEX),
            ("DROP_INDEX", PermMask::DROP_INDEX),
            ("CREATE_ROLLUP", PermMask::CREATE_ROLLUP),
            ("CREATE_SNAPSHOT", PermMask::CREATE_SNAPSHOT),
            ("CREATE_USER", PermMask::CREATE_USER),
            ("DROP_USER", PermMask::DROP_USER),
            ("CREATE_ROLE", PermMask::CREATE_ROLE),
            ("DROP_ROLE", PermMask::DROP_ROLE),
            ("GRANT_PERM", PermMask::GRANT_PERM),
            ("REVOKE_PERM", PermMask::REVOKE_PERM),
            ("RESET_PASSWORD", PermMask::RESET_PASSWORD),
            ("VIEW_AUDIT", PermMask::VIEW_AUDIT),
            ("USER_ADMIN", PermMask::USER_ADMIN),
            ("BACKUP_ADMIN", PermMask::BACKUP_ADMIN),
            ("VIEW_TOPOLOGY", PermMask::VIEW_TOPOLOGY),
            ("TRANSFER_LEADER", PermMask::TRANSFER_LEADER),
            ("MANAGE_REPLICAS", PermMask::MANAGE_REPLICAS),
            ("MANAGE_QUOTA", PermMask::MANAGE_QUOTA),
            ("SEAL_TABLET", PermMask::SEAL_TABLET),
            ("MAINTENANCE", PermMask::MAINTENANCE),
            ("PEER_REPLICATE", PermMask::PEER_REPLICATE),
            ("SYSTEM_ADMIN", PermMask::SYSTEM_ADMIN),
        ];

        let trimmed = name.trim();
        for &(label, mask) in &TABLE {
            if label.eq_ignore_ascii_case(trimmed) {
                return Some(mask);
            }
        }
        None
    }

    pub fn parse_perm_list(names: &[String]) -> Result<Self> {
        let mut combined = Self::NONE;
        for name in names {
            let bit = Self::from_name(name)
                .ok_or_else(|| ZenonError::InvalidArg(format!("unknown permission: {name}")))?;
            combined |= bit;
        }
        Ok(combined)
    }
}

impl BitOr for PermMask {
    type Output = Self;

    #[inline(always)]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitAnd for PermMask {
    type Output = Self;

    #[inline(always)]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitOrAssign for PermMask {
    #[inline(always)]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAndAssign for PermMask {
    #[inline(always)]
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl Not for PermMask {
    type Output = Self;

    #[inline(always)]
    fn not(self) -> Self::Output {
        Self(!self.0)
    }
}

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
