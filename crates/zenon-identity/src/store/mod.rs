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
use crate::types::{ActorContext, NsOwnerEntry, PermMask, ROOT_LEVEL, RoleId, UserId};

pub use session::{check_base_perm_asm, check_base_perm_fast, check_perm_asm, check_perm_fast};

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
    pub(crate) roles: HashMap<u32, Vec<Option<RoleSlot>>>,
    pub(crate) table_perms: Vec<TablePermEntry>,
    pub(crate) users: Vec<Option<UserSlot>>,
    pub(crate) username_to_id: HashMap<(u32, String), UserId>,
    pub(crate) role_names: HashMap<(u32, String), RoleId>,
    pub(crate) role_id_to_name: HashMap<u32, Vec<Option<String>>>,
    pub(crate) next_role_idx: HashMap<u32, u16>,
    pub(crate) ns_owners: HashMap<u32, NsOwnerEntry>,
    pub(crate) next_user_id: u32,
}

#[inline(always)]
fn is_target_role_visible(actor: &ActorContext, target: &RoleSlot) -> bool {
    target.active != 0
        && target.tenant_id == actor.tenant_id
        && target.role_level < actor.role_level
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
        let slot = *self.roles.get(&tenant_id)?.get(role_id.slot_index())?;
        let slot = slot?;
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

    #[inline(always)]
    pub fn ns_owner(&self, ns_id: u32) -> Option<NsOwnerEntry> {
        self.ns_owners.get(&ns_id).copied()
    }

    #[inline(always)]
    pub fn ns_owner_ceiling(&self, ns_id: u32) -> PermMask {
        if ns_id == 0 {
            return PermMask::ALL;
        }
        self.ns_owners
            .get(&ns_id)
            .map_or(PermMask::ALL, |o| o.owner_mask)
    }

    #[inline(always)]
    pub fn is_ns_suspended(&self, ns_id: u32) -> bool {
        ns_id != 0 && self.ns_owners.get(&ns_id).is_some_and(|o| o.suspended != 0)
    }

    #[inline]
    pub fn effective_mask(
        &self,
        role_id: RoleId,
        tenant_id: u32,
        table_id: Option<u32>,
    ) -> Option<PermMask> {
        let slot = self.role_slot(role_id, tenant_id)?;
        let mut mask = slot.base_mask;
        if let Some(tid) = table_id
            && let Some(tmask) = self.table_mask(role_id, tenant_id, tid)
        {
            mask |= tmask;
        }
        Some(mask & self.ns_owner_ceiling(tenant_id))
    }

    #[inline]
    pub fn active_user_count(&self) -> usize {
        self.username_to_id.len()
    }

    #[inline]
    pub fn active_role_count(&self, ns_id: u32) -> usize {
        self.role_names
            .keys()
            .filter(|(tid, _)| *tid == ns_id)
            .count()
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
                if (tenant_id == 0 && role_id == RoleId::ROOT_ROLE_ID)
                    || role_level == RoleId::ROOT_LEVEL
                {
                    return Err(ZenonError::AuthFailed("cannot overwrite root role".into()));
                }
                let idx = role_id.slot_index();
                let next_idx = u16::try_from(idx + 1).unwrap_or(u16::MAX);
                if let Some(Some(existing)) = self.roles.get(&tenant_id).and_then(|v| v.get(idx))
                    && existing.active != 0
                {
                    let same_name = self
                        .role_id_to_name
                        .get(&tenant_id)
                        .and_then(|v| v.get(idx))
                        .and_then(|s| s.as_deref())
                        == Some(role_name.as_str());
                    if same_name && existing.role_level == role_level {
                        return Ok(false);
                    }
                    return Err(ZenonError::DuplicateKey("role slot already active".into()));
                }
                let slots = self.roles.entry(tenant_id).or_default();
                let names = self.role_id_to_name.entry(tenant_id).or_default();
                if slots.len() <= idx {
                    slots.resize(idx + 1, None);
                    names.resize(idx + 1, None);
                }
                slots[idx] = Some(RoleSlot {
                    role_id,
                    role_level,
                    tenant_id,
                    base_mask,
                    active: 1,
                });
                self.role_names
                    .insert((tenant_id, role_name.clone()), role_id);
                names[idx] = Some(role_name);
                let entry = self.next_role_idx.entry(tenant_id).or_insert(0);
                *entry = (*entry).max(next_idx);
                Ok(true)
            }
            IdentityOp::DropRole { role_id, tenant_id } => {
                if tenant_id == 0 && role_id == RoleId::ROOT_ROLE_ID {
                    return Err(ZenonError::AuthFailed("root role cannot be dropped".into()));
                }
                let idx = role_id.slot_index();
                let Some(Some(slot)) = self.roles.get_mut(&tenant_id).and_then(|v| v.get_mut(idx))
                else {
                    return Ok(false);
                };
                if slot.active == 0 {
                    return Ok(false);
                }
                slot.active = 0;
                if let Some(Some(name)) = self
                    .role_id_to_name
                    .get(&tenant_id)
                    .and_then(|v| v.get(idx))
                {
                    self.role_names.remove(&(tenant_id, name.to_owned()));
                }
                self.table_perms
                    .retain(|e| !(e.role_id == role_id && e.tenant_id == tenant_id));
                Ok(true)
            }
            IdentityOp::GrantPerm {
                role_id,
                tenant_id,
                table_id,
                mask,
            } => {
                let idx = role_id.slot_index();
                let slot = self
                    .roles
                    .get_mut(&tenant_id)
                    .and_then(|v| v.get_mut(idx))
                    .and_then(|s| s.as_mut())
                    .filter(|s| s.active != 0)
                    .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;

                match table_id {
                    None => {
                        slot.base_mask |= mask;
                    }
                    Some(tid) => {
                        if mask.0 != 0 {
                            let key = (role_id.0, tenant_id, tid);
                            match self.table_perms.binary_search_by_key(&key, |e| {
                                (e.role_id.0, e.tenant_id, e.table_id)
                            }) {
                                Ok(pos) => self.table_perms[pos].table_mask |= mask,
                                Err(pos) => self.table_perms.insert(
                                    pos,
                                    TablePermEntry {
                                        role_id,
                                        tenant_id,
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
                if tenant_id == 0 && role_id == RoleId::ROOT_ROLE_ID {
                    return Err(ZenonError::AuthFailed(
                        "root role cannot be downgraded".into(),
                    ));
                }
                let idx = role_id.slot_index();
                let slot = self
                    .roles
                    .get_mut(&tenant_id)
                    .and_then(|v| v.get_mut(idx))
                    .and_then(|s| s.as_mut())
                    .filter(|s| s.active != 0)
                    .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;

                match table_id {
                    None => {
                        slot.base_mask &= !mask;
                    }
                    Some(tid) => {
                        let key = (role_id.0, tenant_id, tid);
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
                    if existing.username == username
                        && existing.tenant_id == tenant_id
                        && existing.role_id == role_id
                    {
                        return Ok(false);
                    }
                    return Err(ZenonError::DuplicateKey("user slot already active".into()));
                }
                if self.users.len() <= idx {
                    self.users.resize(idx + 1, None);
                }
                self.username_to_id
                    .insert((tenant_id, username.clone()), user_id);
                self.users[idx] = Some(UserSlot {
                    user_id,
                    tenant_id,
                    role_id,
                    active: 1,
                    username,
                    scram,
                });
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
                self.username_to_id
                    .remove(&(user.tenant_id, user.username.clone()));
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
            IdentityOp::TransferNamespaceOwner {
                user_id,
                old_role_id,
                target_ns_id,
                new_role_id,
                role_level,
                base_mask,
                role_name,
            } => {
                if target_ns_id == 0 {
                    return Err(ZenonError::InvalidArg(
                        "cannot transfer owner into system namespace".into(),
                    ));
                }
                if user_id == UserId::ROOT_USER_ID {
                    return Err(ZenonError::AuthFailed(
                        "root user cannot be transferred out of system namespace".into(),
                    ));
                }
                let u_idx = user_id.0 as usize;
                let Some(Some(user)) = self.users.get(u_idx) else {
                    return Err(ZenonError::NotFound("owner user not found".into()));
                };
                if user.active == 0 {
                    return Err(ZenonError::NotFound("owner user not found".into()));
                }
                if user.tenant_id == target_ns_id && user.role_id == new_role_id {
                    return Ok(false);
                }
                if self.ns_owners.contains_key(&target_ns_id) {
                    return Err(ZenonError::AuthFailed(
                        "namespace already has an owner".into(),
                    ));
                }
                if user.tenant_id != 0 {
                    return Err(ZenonError::AuthFailed(
                        "owner user already belongs to a namespace".into(),
                    ));
                }

                let r_idx = new_role_id.slot_index();
                let next_idx = u16::try_from(r_idx + 1).unwrap_or(u16::MAX);
                let slots = self.roles.entry(target_ns_id).or_default();
                let names = self.role_id_to_name.entry(target_ns_id).or_default();
                if slots.len() <= r_idx {
                    slots.resize(r_idx + 1, None);
                    names.resize(r_idx + 1, None);
                }
                slots[r_idx] = Some(RoleSlot {
                    role_id: new_role_id,
                    role_level,
                    tenant_id: target_ns_id,
                    base_mask,
                    active: 1,
                });
                self.role_names
                    .insert((target_ns_id, role_name.clone()), new_role_id);
                names[r_idx] = Some(role_name);
                let entry = self.next_role_idx.entry(target_ns_id).or_insert(0);
                *entry = (*entry).max(next_idx);

                let user = self.users[u_idx].as_mut().expect("checked above");
                self.username_to_id.remove(&(0, user.username.clone()));
                self.username_to_id
                    .insert((target_ns_id, user.username.clone()), user_id);
                user.tenant_id = target_ns_id;
                user.role_id = new_role_id;
                self.ns_owners.insert(
                    target_ns_id,
                    NsOwnerEntry {
                        owner_user_id: user_id,
                        owner_role_id: new_role_id,
                        owner_level: role_level,
                        suspended: 0,
                        _pad: [0; 7],
                        owner_mask: base_mask,
                    },
                );

                self.cleanup_unused_staging_role(old_role_id);
                Ok(true)
            }
            IdentityOp::PurgeNamespace { ns_id } => {
                if ns_id == 0 {
                    return Err(ZenonError::AuthFailed(
                        "cannot purge system namespace".into(),
                    ));
                }
                let mut changed = false;
                for user in self.users.iter_mut().flatten() {
                    if user.active != 0 && user.tenant_id == ns_id {
                        user.active = 0;
                        self.username_to_id.remove(&(ns_id, user.username.clone()));
                        changed = true;
                    }
                }
                if self.ns_owners.remove(&ns_id).is_some() {
                    changed = true;
                }
                if self.roles.remove(&ns_id).is_some() {
                    changed = true;
                }
                if self.role_id_to_name.remove(&ns_id).is_some() {
                    changed = true;
                }
                if self.next_role_idx.remove(&ns_id).is_some() {
                    changed = true;
                }
                let before_names = self.role_names.len();
                self.role_names.retain(|(tid, _), _| *tid != ns_id);
                if self.role_names.len() != before_names {
                    changed = true;
                }
                let before_tp = self.table_perms.len();
                self.table_perms.retain(|e| e.tenant_id != ns_id);
                if self.table_perms.len() != before_tp {
                    changed = true;
                }
                Ok(changed)
            }
            IdentityOp::ReassignNamespaceOwner {
                ns_id,
                old_owner_user_id,
                old_owner_role_id,
                new_owner_user_id,
                old_staging_role_id,
                new_role_id,
                role_level,
                base_mask,
                role_name,
            } => {
                if ns_id == 0 {
                    return Err(ZenonError::InvalidArg(
                        "cannot reassign owner of system namespace".into(),
                    ));
                }
                if new_owner_user_id == UserId::ROOT_USER_ID
                    || old_owner_user_id == UserId::ROOT_USER_ID
                {
                    return Err(ZenonError::AuthFailed(
                        "root user cannot participate in owner reassignment".into(),
                    ));
                }
                let Some(&current_owner) = self.ns_owners.get(&ns_id) else {
                    return Err(ZenonError::NotFound("namespace owner not found".into()));
                };
                if current_owner.owner_user_id == new_owner_user_id
                    && current_owner.owner_role_id == new_role_id
                {
                    return Ok(false);
                }
                let new_u_idx = new_owner_user_id.0 as usize;
                let Some(Some(new_user)) = self.users.get(new_u_idx) else {
                    return Err(ZenonError::NotFound("new owner user not found".into()));
                };
                if new_user.active == 0 || new_user.tenant_id != 0 {
                    return Err(ZenonError::AuthFailed(
                        "new owner user must be active in system namespace".into(),
                    ));
                }

                let old_u_idx = old_owner_user_id.0 as usize;
                if let Some(Some(old_user)) = self.users.get_mut(old_u_idx)
                    && old_user.active != 0
                {
                    old_user.active = 0;
                    self.username_to_id
                        .remove(&(old_user.tenant_id, old_user.username.clone()));
                }
                let old_r_idx = old_owner_role_id.slot_index();
                if let Some(Some(old_slot)) = self
                    .roles
                    .get_mut(&ns_id)
                    .and_then(|v| v.get_mut(old_r_idx))
                {
                    old_slot.active = 0;
                }
                if let Some(Some(old_name)) = self
                    .role_id_to_name
                    .get(&ns_id)
                    .and_then(|v| v.get(old_r_idx))
                {
                    self.role_names.remove(&(ns_id, old_name.to_owned()));
                }
                self.table_perms
                    .retain(|e| !(e.role_id == old_owner_role_id && e.tenant_id == ns_id));

                let r_idx = new_role_id.slot_index();
                let next_idx = u16::try_from(r_idx + 1).unwrap_or(u16::MAX);
                let slots = self.roles.entry(ns_id).or_default();
                let names = self.role_id_to_name.entry(ns_id).or_default();
                if slots.len() <= r_idx {
                    slots.resize(r_idx + 1, None);
                    names.resize(r_idx + 1, None);
                }
                slots[r_idx] = Some(RoleSlot {
                    role_id: new_role_id,
                    role_level,
                    tenant_id: ns_id,
                    base_mask,
                    active: 1,
                });
                self.role_names
                    .insert((ns_id, role_name.clone()), new_role_id);
                names[r_idx] = Some(role_name);
                let entry = self.next_role_idx.entry(ns_id).or_insert(0);
                *entry = (*entry).max(next_idx);

                let new_user = self.users[new_u_idx].as_mut().expect("checked above");
                self.username_to_id.remove(&(0, new_user.username.clone()));
                self.username_to_id
                    .insert((ns_id, new_user.username.clone()), new_owner_user_id);
                new_user.tenant_id = ns_id;
                new_user.role_id = new_role_id;

                self.ns_owners.insert(
                    ns_id,
                    NsOwnerEntry {
                        owner_user_id: new_owner_user_id,
                        owner_role_id: new_role_id,
                        owner_level: role_level,
                        suspended: current_owner.suspended,
                        _pad: [0; 7],
                        owner_mask: base_mask,
                    },
                );

                self.cleanup_unused_staging_role(old_staging_role_id);
                Ok(true)
            }
            IdentityOp::SetNamespaceSuspended { ns_id, suspended } => {
                if ns_id == 0 {
                    return Err(ZenonError::AuthFailed(
                        "cannot suspend system namespace".into(),
                    ));
                }
                let Some(entry) = self.ns_owners.get_mut(&ns_id) else {
                    return Err(ZenonError::NotFound("namespace owner not found".into()));
                };
                let flag = u8::from(suspended);
                if entry.suspended == flag {
                    return Ok(false);
                }
                entry.suspended = flag;
                Ok(true)
            }
            IdentityOp::GrantOwnerPerm { ns_id, mask } => {
                if ns_id == 0 {
                    return Err(ZenonError::InvalidArg("invalid namespace target".into()));
                }
                let Some(entry) = self.ns_owners.get_mut(&ns_id) else {
                    return Err(ZenonError::NotFound("namespace owner not found".into()));
                };
                let new_mask = entry.owner_mask | mask;
                if new_mask == entry.owner_mask {
                    return Ok(false);
                }
                entry.owner_mask = new_mask;
                let owner_rid = entry.owner_role_id;
                if let Some(Some(slot)) = self
                    .roles
                    .get_mut(&ns_id)
                    .and_then(|v| v.get_mut(owner_rid.slot_index()))
                {
                    slot.base_mask = new_mask;
                }
                Ok(true)
            }
            IdentityOp::RevokeOwnerPerm { ns_id, mask } => {
                if ns_id == 0 {
                    return Err(ZenonError::InvalidArg("invalid namespace target".into()));
                }
                let Some(entry) = self.ns_owners.get_mut(&ns_id) else {
                    return Err(ZenonError::NotFound("namespace owner not found".into()));
                };
                let new_mask = entry.owner_mask & !mask;
                if new_mask == entry.owner_mask {
                    return Ok(false);
                }
                entry.owner_mask = new_mask;
                let owner_rid = entry.owner_role_id;
                if let Some(Some(slot)) = self
                    .roles
                    .get_mut(&ns_id)
                    .and_then(|v| v.get_mut(owner_rid.slot_index()))
                {
                    slot.base_mask = new_mask;
                }
                Ok(true)
            }
        }
    }

    fn cleanup_unused_staging_role(&mut self, old_role_id: RoleId) {
        if old_role_id == RoleId::ROOT_ROLE_ID {
            return;
        }
        let still_used = self
            .users
            .iter()
            .flatten()
            .any(|u| u.active != 0 && u.tenant_id == 0 && u.role_id == old_role_id);
        if still_used {
            return;
        }
        let old_idx = old_role_id.slot_index();
        if let Some(Some(old_slot)) = self.roles.get_mut(&0).and_then(|v| v.get_mut(old_idx)) {
            old_slot.active = 0;
        }
        if let Some(Some(old_name)) = self.role_id_to_name.get(&0).and_then(|v| v.get(old_idx)) {
            self.role_names.remove(&(0, old_name.to_owned()));
        }
        self.table_perms
            .retain(|e| !(e.role_id == old_role_id && e.tenant_id == 0));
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
        let mut roles = HashMap::new();
        roles.insert(
            0,
            vec![Some(RoleSlot {
                role_id: RoleId::ROOT_ROLE_ID,
                role_level: ROOT_LEVEL,
                tenant_id: 0,
                base_mask: PermMask::ALL,
                active: 1,
            })],
        );
        let mut role_names = HashMap::new();
        role_names.insert((0, "root".to_owned()), RoleId::ROOT_ROLE_ID);

        let mut role_id_to_name = HashMap::new();
        role_id_to_name.insert(0, vec![Some("root".to_owned())]);

        let mut next_role_idx = HashMap::new();
        next_role_idx.insert(0, 1);

        let mut username_to_id = HashMap::new();
        username_to_id.insert((0, "root".to_owned()), UserId::ROOT_USER_ID);

        let snap = IdentitySnapshot {
            epoch: 1,
            roles,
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
            role_id_to_name,
            next_role_idx,
            ns_owners: HashMap::new(),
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
