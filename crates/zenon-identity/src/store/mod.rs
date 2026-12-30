mod apply;
mod governance;
mod roles;
mod session;
mod users;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use arc_swap::{ArcSwap, Guard};
use hashbrown::{Equivalent, HashMap};
use zenon_core::{NamespaceId, Result, ZenonError};

use crate::auth::{DEFAULT_SCRAM_ITERATIONS, ScramCredentialRecord, derive_scram_record};
use crate::codec::{IdentityOp, decode_identity_op, load_identity_file, save_identity_file};
use crate::context::{ActorContext, NsOwnerEntry};
use crate::perm::{PermMask, ROOT_LEVEL, RoleId, UserId};

pub use session::{check_base_perm_asm, check_base_perm_fast, check_perm_asm, check_perm_fast};

const MAX_NAME_LEN: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct NsNameKey(pub(crate) u32, pub(crate) String);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct NsNameRef<'a>(pub(crate) u32, pub(crate) &'a str);

impl Equivalent<NsNameKey> for NsNameRef<'_> {
    #[inline(always)]
    fn equivalent(&self, key: &NsNameKey) -> bool {
        self.0 == key.0 && self.1 == key.1.as_str()
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleSlot {
    pub role_id: RoleId,
    pub role_level: u16,
    pub tenant_id: u32,
    pub base_mask: PermMask,
    pub active: u8,
}

const _: () = assert!(std::mem::size_of::<RoleSlot>() == 24);

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TablePermEntry {
    pub table_mask: PermMask,
    pub tenant_id: u32,
    pub table_id: u32,
    pub role_id: RoleId,
}

const _: () = assert!(std::mem::size_of::<TablePermEntry>() == 24);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSlot {
    pub user_id: UserId,
    pub tenant_id: u32,
    pub role_id: RoleId,
    pub active: u8,
    pub username: String,
    pub scram: ScramCredentialRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibleRoleSummary {
    pub role_id: RoleId,
    pub tenant_id: u32,
    pub role_name: String,
    pub base_mask: PermMask,
}

impl VisibleRoleSummary {
    #[inline(always)]
    pub const fn ns_id(&self) -> NamespaceId {
        NamespaceId(self.tenant_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibleUserSummary {
    pub user_id: UserId,
    pub tenant_id: u32,
    pub role_id: RoleId,
    pub username: String,
}

impl VisibleUserSummary {
    #[inline(always)]
    pub const fn ns_id(&self) -> NamespaceId {
        NamespaceId(self.tenant_id)
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct NamespaceIdentity {
    pub(crate) owner: Option<NsOwnerEntry>,
    pub(crate) next_role_idx: u16,
    pub(crate) roles: Vec<Option<RoleSlot>>,
    pub(crate) role_names_by_id: Vec<Option<String>>,
}

impl NamespaceIdentity {
    #[inline(always)]
    pub(super) fn role_slot(&self, role_id: RoleId) -> Option<RoleSlot> {
        let slot = (*self.roles.get(role_id.slot_index())?)?;
        (slot.active != 0).then_some(slot)
    }

    #[inline(always)]
    pub(super) fn role_name(&self, role_id: RoleId) -> &str {
        self.role_names_by_id
            .get(role_id.slot_index())
            .and_then(|s| s.as_deref())
            .unwrap_or("")
    }

    #[inline(always)]
    pub(super) fn owner_ceiling(&self, ns_id: u32) -> PermMask {
        if ns_id == 0 {
            return PermMask::ALL;
        }
        self.owner.map_or(PermMask::ALL, |o| o.owner_mask)
    }

    #[inline(always)]
    pub(super) fn is_suspended(&self, ns_id: u32) -> bool {
        ns_id != 0 && self.owner.is_some_and(|o| o.suspended != 0)
    }
}

#[derive(Debug, Clone)]
pub struct IdentitySnapshot {
    pub epoch: u64,
    pub(crate) namespaces: HashMap<u32, NamespaceIdentity>,
    pub(crate) table_perms: Vec<TablePermEntry>,
    pub(crate) users: Vec<Option<UserSlot>>,
    pub(crate) username_to_id: HashMap<NsNameKey, UserId>,
    pub(crate) role_names: HashMap<NsNameKey, RoleId>,
    pub(crate) next_user_id: u32,
}

#[inline(always)]
pub(super) fn is_target_role_visible(actor: &ActorContext, target: &RoleSlot) -> bool {
    target.active != 0
        && target.tenant_id == actor.tenant_id
        && target.role_level > actor.role_level
}

pub(super) fn validate_identifier(name: &str, kind: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(ZenonError::InvalidArg(format!(
            "{kind} length must be 1..={MAX_NAME_LEN}"
        )));
    }
    Ok(())
}

impl IdentitySnapshot {
    #[inline(always)]
    pub fn role_slot(&self, role_id: RoleId, tenant_id: u32) -> Option<RoleSlot> {
        self.namespaces.get(&tenant_id)?.role_slot(role_id)
    }

    #[inline(always)]
    pub fn user_slot(&self, user_id: UserId) -> Option<&UserSlot> {
        let slot = self.users.get(user_id.0 as usize)?.as_ref()?;
        (slot.active != 0).then_some(slot)
    }

    #[inline]
    pub fn table_mask(&self, role_id: RoleId, tenant_id: u32, table_id: u32) -> Option<PermMask> {
        let key = (role_id.0, tenant_id, table_id);
        let idx = self
            .table_perms
            .binary_search_by_key(&key, |e| (e.role_id.0, e.tenant_id, e.table_id))
            .ok()?;
        self.table_perms.get(idx).map(|e| e.table_mask)
    }

    #[inline(always)]
    pub fn ns_owner(&self, ns_id: u32) -> Option<NsOwnerEntry> {
        self.namespaces.get(&ns_id)?.owner
    }

    #[inline(always)]
    pub fn ns_owner_ceiling(&self, ns_id: u32) -> PermMask {
        if ns_id == 0 {
            return PermMask::ALL;
        }
        self.namespaces
            .get(&ns_id)
            .map_or(PermMask::ALL, |ns| ns.owner_ceiling(ns_id))
    }

    #[inline(always)]
    pub fn is_ns_suspended(&self, ns_id: u32) -> bool {
        ns_id != 0
            && self
                .namespaces
                .get(&ns_id)
                .is_some_and(|ns| ns.is_suspended(ns_id))
    }

    #[inline]
    pub fn effective_mask(
        &self,
        role_id: RoleId,
        tenant_id: u32,
        table_id: Option<u32>,
    ) -> Option<PermMask> {
        let ns = self.namespaces.get(&tenant_id)?;
        let slot = ns.role_slot(role_id)?;
        let mut mask = slot.base_mask;
        if let Some(tid) = table_id
            && let Some(tmask) = self.table_mask(role_id, tenant_id, tid)
        {
            mask |= tmask;
        }
        Some(mask & ns.owner_ceiling(tenant_id))
    }

    #[inline]
    pub fn active_user_count(&self) -> usize {
        self.username_to_id.len()
    }

    #[inline]
    pub fn active_role_count(&self, ns_id: u32) -> usize {
        self.role_names
            .keys()
            .filter(|NsNameKey(tid, _)| *tid == ns_id)
            .count()
    }
}

pub struct IdentityEngine {
    snap: Arc<ArcSwap<IdentitySnapshot>>,
    write_lock: Mutex<()>,
    data_path: Option<PathBuf>,
}

impl IdentityEngine {
    pub fn new_with_root(root_password: &str, data_path: Option<PathBuf>) -> Result<Self> {
        if let Some(ref path) = data_path
            && path.exists()
        {
            let loaded = load_identity_file(path)?;
            let root_role = loaded
                .role_slot(RoleId::ROOT_ROLE_ID, 0)
                .ok_or_else(|| ZenonError::Corruption("identity.bin missing root role".into()))?;
            if root_role.role_level != ROOT_LEVEL {
                return Err(ZenonError::Corruption(
                    "identity.bin corrupted root rank".into(),
                ));
            }
            if loaded.user_slot(UserId::ROOT_USER_ID).is_none() {
                return Err(ZenonError::Corruption(
                    "identity.bin missing root user".into(),
                ));
            }
            return Ok(Self {
                snap: Arc::new(ArcSwap::from_pointee(loaded)),
                write_lock: Mutex::new(()),
                data_path,
            });
        }

        let scram = derive_scram_record(root_password, DEFAULT_SCRAM_ITERATIONS)?;
        let mut namespaces = HashMap::new();
        namespaces.insert(
            0,
            NamespaceIdentity {
                owner: None,
                next_role_idx: 1,
                roles: vec![Some(RoleSlot {
                    role_id: RoleId::ROOT_ROLE_ID,
                    role_level: ROOT_LEVEL,
                    tenant_id: 0,
                    base_mask: PermMask::ALL,
                    active: 1,
                })],
                role_names_by_id: vec![Some("root".to_owned())],
            },
        );

        let mut role_names = HashMap::new();
        role_names.insert(NsNameKey(0, "root".to_owned()), RoleId::ROOT_ROLE_ID);

        let mut username_to_id = HashMap::new();
        username_to_id.insert(NsNameKey(0, "root".to_owned()), UserId::ROOT_USER_ID);

        let snap = IdentitySnapshot {
            epoch: 1,
            namespaces,
            table_perms: Vec::new(),
            users: vec![Some(UserSlot {
                user_id: UserId::ROOT_USER_ID,
                tenant_id: 0,
                role_id: RoleId::ROOT_ROLE_ID,
                active: 1,
                username: "root".to_owned(),
                scram,
            })],
            username_to_id,
            role_names,
            next_user_id: 1,
        };

        if let Some(ref path) = data_path {
            save_identity_file(path, &snap)?;
        }

        Ok(Self {
            snap: Arc::new(ArcSwap::from_pointee(snap)),
            write_lock: Mutex::new(()),
            data_path,
        })
    }

    #[inline]
    pub fn snapshot(&self) -> Arc<IdentitySnapshot> {
        self.snap.load_full()
    }

    #[inline]
    pub fn snapshot_guard(&self) -> Guard<Arc<IdentitySnapshot>> {
        self.snap.load()
    }

    #[inline]
    pub fn epoch(&self) -> u64 {
        self.snap.load().epoch
    }

    pub(super) fn commit_locked(&self, op: IdentityOp) -> Result<u64> {
        let mut next = (**self.snap.load()).clone();
        let changed = next.apply_op_in_place(op)?;
        if !changed {
            return Ok(next.epoch);
        }
        next.epoch = next.epoch.saturating_add(1);
        if let Some(ref path) = self.data_path {
            save_identity_file(path, &next)?;
        }
        let ep = next.epoch;
        self.snap.store(Arc::new(next));
        Ok(ep)
    }

    pub fn apply_replicated_op(&self, op_bytes: &[u8]) -> Result<u64> {
        let op = decode_identity_op(op_bytes)?;
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.commit_locked(op)
    }
}
