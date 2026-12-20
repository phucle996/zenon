mod roles;
mod session;
mod users;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use arc_swap::{ArcSwap, Guard};
use hashbrown::HashMap;
use zenon_core::{NamespaceId, Result, ZenonError};

use crate::auth::{DEFAULT_SCRAM_ITERATIONS, ScramCredentialRecord, derive_scram_record};
use crate::codec::{IdentityOp, decode_identity_op, load_identity_file, save_identity_file};
use crate::types::{ActorContext, PermMask, ROOT_LEVEL, RoleId, UserId, UserNsBinding};

pub use session::{check_base_perm_asm, check_base_perm_fast, check_perm_asm, check_perm_fast};
pub use users::resolve_ns_binding_binary_search_asm;

const MAX_NAME_LEN: usize = 255;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleSlot {
    pub role_id: RoleId,
    pub role_level: u16,
    pub tenant_id: u32,
    pub base_mask: PermMask,
    pub active: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TablePermEntry {
    pub role_id: RoleId,
    pub tenant_id: u32,
    pub table_id: u32,
    pub table_mask: PermMask,
}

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
    pub is_tenant: bool,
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

#[derive(Debug, Clone)]
pub struct IdentitySnapshot {
    pub epoch: u64,
    pub ns_bindings: Vec<UserNsBinding>,
    pub(crate) global_roles: Vec<Option<RoleSlot>>,
    pub(crate) tenant_roles: HashMap<u32, Vec<Option<RoleSlot>>>,
    pub(crate) table_perms: Vec<TablePermEntry>,
    pub(crate) users: Vec<Option<UserSlot>>,
    pub(crate) username_to_id: HashMap<String, UserId>,
    pub(crate) global_role_names: HashMap<String, RoleId>,
    pub(crate) global_role_id_to_name: Vec<Option<String>>,
    pub(crate) tenant_role_names: HashMap<(u32, String), RoleId>,
    pub(crate) tenant_role_id_to_name: HashMap<u32, Vec<Option<String>>>,
    pub(crate) next_global_role_idx: u16,
    pub(crate) tenant_next_role_idx: HashMap<u32, u16>,
    pub(crate) next_user_id: u32,
}

#[inline(always)]
fn is_target_role_visible(actor: &ActorContext, target: &RoleSlot) -> bool {
    if target.active == 0 {
        return false;
    }
    if target.role_level >= actor.role_level {
        return false;
    }
    if actor.role_id.is_global() {
        return true;
    }
    target.role_id.is_tenant() && target.tenant_id == actor.tenant_id
}

#[inline(always)]
fn normalize_role_tenant(role_id: RoleId, tenant_id: u32) -> u32 {
    if role_id.is_global() { 0 } else { tenant_id }
}

fn validate_identifier(name: &str, kind: &str) -> Result<()> {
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
        let idx = role_id.slot_index();
        let slot = if role_id.is_global() {
            *self.global_roles.get(idx)?
        } else {
            *self.tenant_roles.get(&tenant_id)?.get(idx)?
        }?;
        if slot.active == 0 {
            return None;
        }
        Some(slot)
    }

    #[inline(always)]
    pub fn user_slot(&self, user_id: UserId) -> Option<&UserSlot> {
        let slot = self.users.get(user_id.0 as usize)?.as_ref()?;
        if slot.active == 0 {
            return None;
        }
        Some(slot)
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

    #[inline]
    pub fn effective_mask(
        &self,
        role_id: RoleId,
        tenant_id: u32,
        table_id: Option<u32>,
    ) -> Option<PermMask> {
        let lookup_tenant = normalize_role_tenant(role_id, tenant_id);
        let slot = self.role_slot(role_id, lookup_tenant)?;
        let mut mask = slot.base_mask;
        if let Some(tid) = table_id
            && let Some(tmask) = self.table_mask(role_id, slot.tenant_id, tid)
        {
            mask |= tmask;
        }
        Some(mask)
    }

    #[inline]
    pub fn active_user_count(&self) -> usize {
        self.username_to_id.len()
    }

    #[inline]
    pub fn active_global_role_count(&self) -> usize {
        self.global_role_names.len()
    }

    fn apply_op_in_place(&mut self, op: IdentityOp) -> Result<bool> {
        match op {
            IdentityOp::CreateRole {
                role_id,
                tenant_id,
                role_level,
                base_mask,
                role_name,
            } => {
                if role_id == RoleId::ROOT_ROLE_ID || role_level == RoleId::ROOT_LEVEL {
                    return Err(ZenonError::AuthFailed("cannot overwrite root role".into()));
                }
                let norm_tenant = normalize_role_tenant(role_id, tenant_id);
                let idx = role_id.slot_index();
                let next_idx = u16::try_from(idx + 1).unwrap_or(RoleId::INDEX_MASK);

                if role_id.is_global() {
                    if let Some(Some(existing)) = self.global_roles.get(idx)
                        && existing.active != 0
                    {
                        let same_name = self
                            .global_role_id_to_name
                            .get(idx)
                            .and_then(|s| s.as_deref())
                            == Some(role_name.as_str());
                        if same_name && existing.role_level == role_level {
                            return Ok(false);
                        }
                        return Err(ZenonError::DuplicateKey("role slot already active".into()));
                    }
                    if self.global_roles.len() <= idx {
                        self.global_roles.resize(idx + 1, None);
                        self.global_role_id_to_name.resize(idx + 1, None);
                    }
                    self.global_roles[idx] = Some(RoleSlot {
                        role_id,
                        role_level,
                        tenant_id: 0,
                        base_mask,
                        active: 1,
                    });
                    self.global_role_names.insert(role_name.clone(), role_id);
                    self.global_role_id_to_name[idx] = Some(role_name);
                    self.next_global_role_idx = self.next_global_role_idx.max(next_idx);
                    Ok(true)
                } else {
                    if let Some(Some(existing)) =
                        self.tenant_roles.get(&norm_tenant).and_then(|v| v.get(idx))
                        && existing.active != 0
                    {
                        let same_name = self
                            .tenant_role_id_to_name
                            .get(&norm_tenant)
                            .and_then(|v| v.get(idx))
                            .and_then(|s| s.as_deref())
                            == Some(role_name.as_str());
                        if same_name && existing.role_level == role_level {
                            return Ok(false);
                        }
                        return Err(ZenonError::DuplicateKey("role slot already active".into()));
                    }
                    let slots = self.tenant_roles.entry(norm_tenant).or_default();
                    let names = self.tenant_role_id_to_name.entry(norm_tenant).or_default();
                    if slots.len() <= idx {
                        slots.resize(idx + 1, None);
                        names.resize(idx + 1, None);
                    }
                    slots[idx] = Some(RoleSlot {
                        role_id,
                        role_level,
                        tenant_id: norm_tenant,
                        base_mask,
                        active: 1,
                    });
                    self.tenant_role_names
                        .insert((norm_tenant, role_name.clone()), role_id);
                    names[idx] = Some(role_name);
                    let entry = self.tenant_next_role_idx.entry(norm_tenant).or_insert(0);
                    *entry = (*entry).max(next_idx);
                    Ok(true)
                }
            }
            IdentityOp::DropRole { role_id, tenant_id } => {
                if role_id == RoleId::ROOT_ROLE_ID {
                    return Err(ZenonError::AuthFailed("root role cannot be dropped".into()));
                }
                let norm_tenant = normalize_role_tenant(role_id, tenant_id);
                let idx = role_id.slot_index();
                if role_id.is_global() {
                    let Some(Some(slot)) = self.global_roles.get_mut(idx) else {
                        return Ok(false);
                    };
                    if slot.active == 0 {
                        return Ok(false);
                    }
                    slot.active = 0;
                    if let Some(Some(name)) = self.global_role_id_to_name.get(idx) {
                        self.global_role_names.remove(name);
                    }
                } else {
                    let Some(Some(slot)) = self
                        .tenant_roles
                        .get_mut(&norm_tenant)
                        .and_then(|v| v.get_mut(idx))
                    else {
                        return Ok(false);
                    };
                    if slot.active == 0 {
                        return Ok(false);
                    }
                    slot.active = 0;
                    if let Some(Some(name)) = self
                        .tenant_role_id_to_name
                        .get(&norm_tenant)
                        .and_then(|v| v.get(idx))
                    {
                        self.tenant_role_names
                            .remove(&(norm_tenant, name.to_owned()));
                    }
                }
                self.table_perms
                    .retain(|e| !(e.role_id == role_id && e.tenant_id == norm_tenant));
                Ok(true)
            }
            IdentityOp::GrantPerm {
                role_id,
                tenant_id,
                table_id,
                mask,
            } => {
                let norm_tenant = normalize_role_tenant(role_id, tenant_id);
                let idx = role_id.slot_index();
                let slot = if role_id.is_global() {
                    self.global_roles.get_mut(idx).and_then(|s| s.as_mut())
                } else {
                    self.tenant_roles
                        .get_mut(&norm_tenant)
                        .and_then(|v| v.get_mut(idx))
                        .and_then(|s| s.as_mut())
                }
                .filter(|s| s.active != 0)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;

                match table_id {
                    None => {
                        slot.base_mask |= mask;
                    }
                    Some(tid) => {
                        if mask.0 != 0 {
                            let key = (role_id.0, norm_tenant, tid);
                            match self.table_perms.binary_search_by_key(&key, |e| {
                                (e.role_id.0, e.tenant_id, e.table_id)
                            }) {
                                Ok(pos) => self.table_perms[pos].table_mask |= mask,
                                Err(pos) => self.table_perms.insert(
                                    pos,
                                    TablePermEntry {
                                        role_id,
                                        tenant_id: norm_tenant,
                                        table_id: tid,
                                        table_mask: mask,
                                    },
                                ),
                            }
                        }
                    }
                }
                Ok(true)
            }
            IdentityOp::RevokePerm {
                role_id,
                tenant_id,
                table_id,
                mask,
            } => {
                if role_id == RoleId::ROOT_ROLE_ID {
                    return Err(ZenonError::AuthFailed(
                        "root role cannot be downgraded".into(),
                    ));
                }
                let norm_tenant = normalize_role_tenant(role_id, tenant_id);
                let idx = role_id.slot_index();
                let slot = if role_id.is_global() {
                    self.global_roles.get_mut(idx).and_then(|s| s.as_mut())
                } else {
                    self.tenant_roles
                        .get_mut(&norm_tenant)
                        .and_then(|v| v.get_mut(idx))
                        .and_then(|s| s.as_mut())
                }
                .filter(|s| s.active != 0)
                .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;

                match table_id {
                    None => {
                        slot.base_mask &= !mask;
                    }
                    Some(tid) => {
                        let key = (role_id.0, norm_tenant, tid);
                        if let Ok(pos) = self
                            .table_perms
                            .binary_search_by_key(&key, |e| (e.role_id.0, e.tenant_id, e.table_id))
                        {
                            self.table_perms[pos].table_mask &= !mask;
                            if self.table_perms[pos].table_mask.0 == 0 {
                                self.table_perms.remove(pos);
                            }
                        }
                    }
                }
                Ok(true)
            }
            IdentityOp::CreateUser {
                user_id,
                tenant_id,
                role_id,
                username,
                scram,
            } => {
                if user_id == UserId::ROOT_USER_ID {
                    return Err(ZenonError::AuthFailed("cannot overwrite root user".into()));
                }
                let idx = user_id.0 as usize;
                if let Some(Some(existing)) = self.users.get(idx)
                    && existing.active != 0
                {
                    if existing.username == username && existing.role_id == role_id {
                        return Ok(false);
                    }
                    return Err(ZenonError::DuplicateKey("user slot already active".into()));
                }
                if self.users.len() <= idx {
                    self.users.resize(idx + 1, None);
                }
                self.username_to_id.insert(username.clone(), user_id);
                self.users[idx] = Some(UserSlot {
                    user_id,
                    tenant_id,
                    role_id,
                    active: 1,
                    username,
                    scram,
                });
                self.upsert_ns_binding(user_id, tenant_id, role_id);
                self.next_user_id = self.next_user_id.max(user_id.0.saturating_add(1));
                Ok(true)
            }
            IdentityOp::DropUser { user_id } => {
                if user_id == UserId::ROOT_USER_ID {
                    return Err(ZenonError::AuthFailed("root user cannot be dropped".into()));
                }
                let idx = user_id.0 as usize;
                let Some(Some(user)) = self.users.get_mut(idx) else {
                    return Ok(false);
                };
                if user.active == 0 {
                    return Ok(false);
                }
                user.active = 0;
                self.username_to_id.remove(&user.username);
                self.ns_bindings.retain(|b| b.user_id != user_id);
                Ok(true)
            }
            IdentityOp::ResetPassword { user_id, scram } => {
                if user_id == UserId::ROOT_USER_ID {
                    return Err(ZenonError::AuthFailed(
                        "root password cannot be reset via op".into(),
                    ));
                }
                let idx = user_id.0 as usize;
                let user = self
                    .users
                    .get_mut(idx)
                    .and_then(|u| u.as_mut())
                    .filter(|u| u.active != 0)
                    .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
                user.scram = scram;
                Ok(true)
            }
            IdentityOp::BindUserNamespace {
                user_id,
                ns_id,
                role_id,
            } => {
                if role_id == RoleId::ROOT_ROLE_ID && user_id != UserId::ROOT_USER_ID {
                    return Err(ZenonError::AuthFailed(
                        "cannot bind root role to non-root user".into(),
                    ));
                }
                if self.user_slot(user_id).is_none() {
                    return Err(ZenonError::NotFound("user not found".into()));
                }
                let norm_tenant = normalize_role_tenant(role_id, ns_id);
                if self.role_slot(role_id, norm_tenant).is_none() {
                    return Err(ZenonError::NotFound("role not found".into()));
                }
                Ok(self.upsert_ns_binding(user_id, ns_id, role_id))
            }
            IdentityOp::UnbindUserNamespace { user_id, ns_id } => {
                if user_id == UserId::ROOT_USER_ID && ns_id == 0 {
                    return Err(ZenonError::AuthFailed(
                        "cannot unbind root from system namespace".into(),
                    ));
                }
                let key = (user_id.0, ns_id);
                match self
                    .ns_bindings
                    .binary_search_by_key(&key, |b| (b.user_id.0, b.ns_id))
                {
                    Ok(pos) => {
                        self.ns_bindings.remove(pos);
                        Ok(true)
                    }
                    Err(_) => Ok(false),
                }
            }
            IdentityOp::PurgeNamespaceBindings { ns_id } => {
                if ns_id == 0 {
                    return Err(ZenonError::AuthFailed(
                        "cannot purge system namespace bindings".into(),
                    ));
                }
                let before = self.ns_bindings.len();
                self.ns_bindings.retain(|b| b.ns_id != ns_id);
                Ok(self.ns_bindings.len() != before)
            }
        }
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
        let mut global_role_names = HashMap::new();
        global_role_names.insert("root".to_owned(), RoleId::ROOT_ROLE_ID);

        let mut username_to_id = HashMap::new();
        username_to_id.insert("root".to_owned(), UserId::ROOT_USER_ID);

        let snap = IdentitySnapshot {
            epoch: 1,
            ns_bindings: vec![
                UserNsBinding {
                    user_id: UserId::ROOT_USER_ID,
                    ns_id: 0,
                    role_id: RoleId::ROOT_ROLE_ID,
                },
                UserNsBinding {
                    user_id: UserId::ROOT_USER_ID,
                    ns_id: 1,
                    role_id: RoleId::ROOT_ROLE_ID,
                },
            ],
            global_roles: vec![Some(RoleSlot {
                role_id: RoleId::ROOT_ROLE_ID,
                role_level: ROOT_LEVEL,
                tenant_id: 0,
                base_mask: PermMask::ALL,
                active: 1,
            })],
            tenant_roles: HashMap::new(),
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
            global_role_names,
            global_role_id_to_name: vec![Some("root".to_owned())],
            tenant_role_names: HashMap::new(),
            tenant_role_id_to_name: HashMap::new(),
            next_global_role_idx: 1,
            tenant_next_role_idx: HashMap::new(),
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

    fn commit_locked(&self, op: IdentityOp) -> Result<u64> {
        let current = self.snap.load_full();
        let mut next = (*current).clone();
        let mutated = next.apply_op_in_place(op)?;
        if !mutated {
            return Ok(current.epoch);
        }
        next.epoch = current.epoch.saturating_add(1);
        let new_epoch = next.epoch;
        if let Some(ref path) = self.data_path {
            save_identity_file(path, &next)?;
        }
        self.snap.store(Arc::new(next));
        Ok(new_epoch)
    }

    pub fn apply_op_local(&self, op: IdentityOp) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.commit_locked(op)
    }

    pub fn apply_replicated_op(&self, op_bytes: &[u8]) -> Result<u64> {
        let op = decode_identity_op(op_bytes)?;
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.commit_locked(op)
    }
}
