use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use arc_swap::{ArcSwap, Guard};
use hashbrown::HashMap;
use zenon_core::{NamespaceId, Result, ZenonError};

use crate::auth::{DEFAULT_SCRAM_ITERATIONS, ScramCredentialRecord, derive_scram_record};
use crate::codec::{
    IdentityOp, decode_identity_op, encode_identity_op, load_identity_file, save_identity_file,
};
use crate::types::{
    ActorContext, PermMask, ROOT_LEVEL, RoleId, SessionIdentityCache, UserId, UserNsBinding,
};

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

#[inline(never)]
pub fn resolve_ns_binding_binary_search_asm(
    bindings: &[UserNsBinding],
    user_id: UserId,
    target_ns_id: u32,
) -> Option<RoleId> {
    let key = (user_id.0, target_ns_id);
    let idx = bindings
        .binary_search_by_key(&key, |b| (b.user_id.0, b.ns_id))
        .ok()?;
    bindings.get(idx).map(|b| b.role_id)
}

#[inline(always)]
pub const fn check_base_perm_fast(
    cache: &SessionIdentityCache,
    snap_epoch: u64,
    required: PermMask,
) -> bool {
    cache.cached_epoch == snap_epoch && cache.base_mask.contains_all(required)
}

#[inline(never)]
pub fn check_base_perm_asm(
    cache: &SessionIdentityCache,
    snap_epoch: u64,
    required: PermMask,
) -> bool {
    check_base_perm_fast(cache, snap_epoch, required)
}

#[inline(always)]
pub fn check_perm_fast(
    cache: &SessionIdentityCache,
    snap: &IdentitySnapshot,
    required: PermMask,
    table_id: Option<u32>,
) -> Result<()> {
    if cache.cached_epoch != snap.epoch {
        return Err(ZenonError::AuthFailed("identity epoch mismatch".into()));
    }
    if cache.base_mask.contains_all(required) {
        return Ok(());
    }
    if let Some(tid) = table_id {
        let lookup_tenant = normalize_role_tenant(cache.role_id, cache.tenant_id);
        if let Some(tmask) = snap.table_mask(cache.role_id, lookup_tenant, tid)
            && (cache.base_mask | tmask).contains_all(required)
        {
            return Ok(());
        }
    }
    Err(ZenonError::AuthFailed("permission denied".into()))
}

#[inline(never)]
pub fn check_perm_asm(
    cache: &SessionIdentityCache,
    snap: &IdentitySnapshot,
    required: PermMask,
    table_id: Option<u32>,
) -> Result<()> {
    check_perm_fast(cache, snap, required, table_id)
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

    pub fn refresh_session(&self, user_id: UserId) -> Result<SessionIdentityCache> {
        let user = self
            .user_slot(user_id)
            .ok_or_else(|| ZenonError::AuthFailed("user session revoked".into()))?;
        let role_tenant = normalize_role_tenant(user.role_id, user.tenant_id);
        let role = self
            .role_slot(user.role_id, role_tenant)
            .ok_or_else(|| ZenonError::AuthFailed("role revoked".into()))?;
        Ok(SessionIdentityCache {
            user_id: user.user_id,
            tenant_id: user.tenant_id,
            role_id: role.role_id,
            role_level: role.role_level,
            _pad: 0,
            cached_epoch: self.epoch,
            base_mask: role.base_mask,
        })
    }

    pub fn resolve_session_for_namespace(
        &self,
        user_id: UserId,
        target_ns_id: u32,
    ) -> Result<SessionIdentityCache> {
        if self.user_slot(user_id).is_none() {
            return Err(ZenonError::NotFound("namespace not found".into()));
        }
        let role_id =
            resolve_ns_binding_binary_search_asm(&self.ns_bindings, user_id, target_ns_id)
                .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
        let role_tenant = normalize_role_tenant(role_id, target_ns_id);
        let role = self
            .role_slot(role_id, role_tenant)
            .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
        Ok(SessionIdentityCache {
            user_id,
            tenant_id: target_ns_id,
            role_id: role.role_id,
            role_level: role.role_level,
            _pad: 0,
            cached_epoch: self.epoch,
            base_mask: role.base_mask,
        })
    }

    pub fn refresh_session_for_namespace(
        &self,
        user_id: UserId,
        ns_id: u32,
    ) -> Result<SessionIdentityCache> {
        if self.user_slot(user_id).is_none() {
            return Err(ZenonError::AuthFailed("user session revoked".into()));
        }
        let role_id = resolve_ns_binding_binary_search_asm(&self.ns_bindings, user_id, ns_id)
            .ok_or_else(|| ZenonError::AuthFailed("namespace binding revoked".into()))?;
        let role_tenant = normalize_role_tenant(role_id, ns_id);
        let role = self
            .role_slot(role_id, role_tenant)
            .ok_or_else(|| ZenonError::AuthFailed("role revoked".into()))?;
        Ok(SessionIdentityCache {
            user_id,
            tenant_id: ns_id,
            role_id: role.role_id,
            role_level: role.role_level,
            _pad: 0,
            cached_epoch: self.epoch,
            base_mask: role.base_mask,
        })
    }

    #[inline]
    pub fn can_access_system(&self, user_id: UserId) -> bool {
        self.user_slot(user_id).is_some()
            && resolve_ns_binding_binary_search_asm(&self.ns_bindings, user_id, 0).is_some()
    }

    pub fn list_user_namespaces(&self, user_id: UserId) -> Vec<(u32, RoleId)> {
        if self.user_slot(user_id).is_none() {
            return Vec::new();
        }
        let start = self
            .ns_bindings
            .partition_point(|b| b.user_id.0 < user_id.0);
        let mut out = Vec::new();
        for b in &self.ns_bindings[start..] {
            if b.user_id != user_id {
                break;
            }
            out.push((b.ns_id, b.role_id));
        }
        out
    }

    pub fn authenticate_user_lookup(
        &self,
        username: &str,
    ) -> Option<(UserId, u32, RoleId, u16, PermMask, &ScramCredentialRecord)> {
        let &user_id = self.username_to_id.get(username)?;
        let user = self.user_slot(user_id)?;
        let role_tenant = normalize_role_tenant(user.role_id, user.tenant_id);
        let role = self.role_slot(user.role_id, role_tenant)?;
        Some((
            user.user_id,
            user.tenant_id,
            role.role_id,
            role.role_level,
            role.base_mask,
            &user.scram,
        ))
    }

    pub fn resolve_role_id(&self, role_name: &str, tenant_id: Option<u32>) -> Option<RoleId> {
        match tenant_id {
            None => self.global_role_names.get(role_name).copied(),
            Some(tid) => self
                .tenant_role_names
                .get(&(tid, role_name.to_owned()))
                .copied(),
        }
    }

    #[inline]
    pub fn resolve_user_id(&self, username: &str) -> Option<UserId> {
        self.username_to_id.get(username).copied()
    }

    #[inline]
    pub fn active_user_count(&self) -> usize {
        self.username_to_id.len()
    }

    #[inline]
    pub fn active_global_role_count(&self) -> usize {
        self.global_role_names.len()
    }

    fn role_name_for(&self, role_id: RoleId, tenant_id: u32) -> &str {
        let idx = role_id.slot_index();
        if role_id.is_global() {
            self.global_role_id_to_name
                .get(idx)
                .and_then(|s| s.as_deref())
                .unwrap_or("")
        } else {
            self.tenant_role_id_to_name
                .get(&tenant_id)
                .and_then(|v| v.get(idx))
                .and_then(|s| s.as_deref())
                .unwrap_or("")
        }
    }

    pub fn get_visible_role(
        &self,
        actor: &ActorContext,
        role_id: RoleId,
        tenant_id: u32,
    ) -> Result<VisibleRoleSummary> {
        let norm_tenant = normalize_role_tenant(role_id, tenant_id);
        let slot = self
            .role_slot(role_id, norm_tenant)
            .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
        if !is_target_role_visible(actor, &slot) {
            return Err(ZenonError::NotFound("role not found".into()));
        }
        Ok(VisibleRoleSummary {
            role_id: slot.role_id,
            tenant_id: slot.tenant_id,
            is_tenant: slot.role_id.is_tenant(),
            role_name: self.role_name_for(slot.role_id, slot.tenant_id).to_owned(),
            base_mask: slot.base_mask,
        })
    }

    pub fn get_visible_user(
        &self,
        actor: &ActorContext,
        user_id: UserId,
    ) -> Result<VisibleUserSummary> {
        let user = self
            .user_slot(user_id)
            .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
        let role_tenant = normalize_role_tenant(user.role_id, user.tenant_id);
        let role = self
            .role_slot(user.role_id, role_tenant)
            .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
        if !is_target_role_visible(actor, &role) {
            return Err(ZenonError::NotFound("user not found".into()));
        }
        Ok(VisibleUserSummary {
            user_id: user.user_id,
            tenant_id: user.tenant_id,
            role_id: user.role_id,
            username: user.username.clone(),
        })
    }

    pub fn list_visible_roles(&self, actor: &ActorContext) -> Vec<VisibleRoleSummary> {
        let mut out = Vec::new();
        if actor.role_id.is_global() {
            for slot in self.global_roles.iter().flatten() {
                if is_target_role_visible(actor, slot) {
                    out.push(VisibleRoleSummary {
                        role_id: slot.role_id,
                        tenant_id: slot.tenant_id,
                        is_tenant: false,
                        role_name: self.role_name_for(slot.role_id, 0).to_owned(),
                        base_mask: slot.base_mask,
                    });
                }
            }
            for (&tid, slots) in &self.tenant_roles {
                for slot in slots.iter().flatten() {
                    if is_target_role_visible(actor, slot) {
                        out.push(VisibleRoleSummary {
                            role_id: slot.role_id,
                            tenant_id: tid,
                            is_tenant: true,
                            role_name: self.role_name_for(slot.role_id, tid).to_owned(),
                            base_mask: slot.base_mask,
                        });
                    }
                }
            }
        } else if let Some(slots) = self.tenant_roles.get(&actor.tenant_id) {
            for slot in slots.iter().flatten() {
                if is_target_role_visible(actor, slot) {
                    out.push(VisibleRoleSummary {
                        role_id: slot.role_id,
                        tenant_id: actor.tenant_id,
                        is_tenant: true,
                        role_name: self.role_name_for(slot.role_id, actor.tenant_id).to_owned(),
                        base_mask: slot.base_mask,
                    });
                }
            }
        }
        out.sort_unstable_by_key(|r| (r.is_tenant, r.tenant_id, r.role_id.0));
        out
    }

    pub fn list_visible_users(&self, actor: &ActorContext) -> Vec<VisibleUserSummary> {
        let mut out = Vec::new();
        for user in self.users.iter().flatten() {
            if user.active == 0 {
                continue;
            }
            let role_tenant = normalize_role_tenant(user.role_id, user.tenant_id);
            let Some(role) = self.role_slot(user.role_id, role_tenant) else {
                continue;
            };
            if is_target_role_visible(actor, &role) {
                out.push(VisibleUserSummary {
                    user_id: user.user_id,
                    tenant_id: user.tenant_id,
                    role_id: user.role_id,
                    username: user.username.clone(),
                });
            }
        }
        out
    }

    fn resolve_live_actor(&self, actor: &ActorContext) -> Result<ActorContext> {
        let user = self
            .user_slot(actor.user_id)
            .ok_or_else(|| ZenonError::AuthFailed("actor user inactive".into()))?;
        let role_id =
            resolve_ns_binding_binary_search_asm(&self.ns_bindings, user.user_id, actor.tenant_id)
                .ok_or_else(|| ZenonError::AuthFailed("actor namespace binding inactive".into()))?;
        let role_tenant = normalize_role_tenant(role_id, actor.tenant_id);
        let role = self
            .role_slot(role_id, role_tenant)
            .ok_or_else(|| ZenonError::AuthFailed("actor role inactive".into()))?;
        Ok(ActorContext {
            user_id: user.user_id,
            tenant_id: actor.tenant_id,
            role_id: role.role_id,
            role_level: role.role_level,
            _pad: 0,
            base_mask: role.base_mask,
        })
    }

    fn has_active_users_for_role(&self, role_id: RoleId, tenant_id: u32) -> bool {
        let norm_tenant = normalize_role_tenant(role_id, tenant_id);
        let in_users = self.users.iter().flatten().any(|u| {
            u.active != 0
                && u.role_id == role_id
                && (role_id.is_global() || u.tenant_id == norm_tenant)
        });
        if in_users {
            return true;
        }
        self.ns_bindings.iter().any(|b| {
            b.role_id == role_id
                && (role_id.is_global() || b.ns_id == norm_tenant)
                && self.user_slot(b.user_id).is_some()
        })
    }

    fn upsert_ns_binding(&mut self, user_id: UserId, ns_id: u32, role_id: RoleId) -> bool {
        let key = (user_id.0, ns_id);
        match self
            .ns_bindings
            .binary_search_by_key(&key, |b| (b.user_id.0, b.ns_id))
        {
            Ok(pos) => {
                if self.ns_bindings[pos].role_id == role_id {
                    return false;
                }
                self.ns_bindings[pos].role_id = role_id;
                true
            }
            Err(pos) => {
                self.ns_bindings.insert(
                    pos,
                    UserNsBinding {
                        user_id,
                        ns_id,
                        role_id,
                    },
                );
                true
            }
        }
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

fn validate_identifier(name: &str, kind: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(ZenonError::InvalidArg(format!(
            "{kind} length must be 1..={MAX_NAME_LEN}"
        )));
    }
    Ok(())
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

    pub fn get_visible_role(
        &self,
        actor: &ActorContext,
        role_id: RoleId,
        tenant_id: u32,
    ) -> Result<VisibleRoleSummary> {
        let snap = self.snap.load();
        let live = snap.resolve_live_actor(actor)?;
        snap.get_visible_role(&live, role_id, tenant_id)
    }

    pub fn get_visible_user(
        &self,
        actor: &ActorContext,
        user_id: UserId,
    ) -> Result<VisibleUserSummary> {
        let snap = self.snap.load();
        let live = snap.resolve_live_actor(actor)?;
        snap.get_visible_user(&live, user_id)
    }

    pub fn list_visible_roles(&self, actor: &ActorContext) -> Result<Vec<VisibleRoleSummary>> {
        let snap = self.snap.load();
        let live = snap.resolve_live_actor(actor)?;
        Ok(snap.list_visible_roles(&live))
    }

    pub fn list_visible_users(&self, actor: &ActorContext) -> Result<Vec<VisibleUserSummary>> {
        let snap = self.snap.load();
        let live = snap.resolve_live_actor(actor)?;
        Ok(snap.list_visible_users(&live))
    }

    fn build_create_role_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        role_name: &str,
        is_tenant_scoped: bool,
        tenant_id: u32,
        requested_level: Option<u16>,
        base_mask: PermMask,
    ) -> Result<IdentityOp> {
        let live = snap.resolve_live_actor(actor)?;
        if !live.base_mask.contains_all(PermMask::CREATE_ROLE) {
            return Err(ZenonError::AuthFailed(
                "missing CREATE_ROLE permission".into(),
            ));
        }
        validate_identifier(role_name, "role_name")?;

        if live.role_level == 0 {
            return Err(ZenonError::AuthFailed(
                "cannot create subordinate role".into(),
            ));
        }
        let new_level = match requested_level {
            Some(lvl) => {
                if lvl >= live.role_level {
                    return Err(ZenonError::AuthFailed(
                        "requested role rank exceeds authority".into(),
                    ));
                }
                lvl
            }
            None => live.role_level - 1,
        };

        if live.role_id.is_tenant() {
            if !is_tenant_scoped {
                return Err(ZenonError::AuthFailed(
                    "tenant actor cannot create global role".into(),
                ));
            }
            if tenant_id != live.tenant_id {
                return Err(ZenonError::AuthFailed("tenant scope mismatch".into()));
            }
        }

        if !base_mask.is_subset_of(live.base_mask) {
            return Err(ZenonError::AuthFailed(
                "permission escalation denied".into(),
            ));
        }

        let (role_id, target_tenant) = if is_tenant_scoped {
            if snap
                .tenant_role_names
                .contains_key(&(tenant_id, role_name.to_owned()))
            {
                return Err(ZenonError::DuplicateKey("role already exists".into()));
            }
            let idx = snap
                .tenant_next_role_idx
                .get(&tenant_id)
                .copied()
                .unwrap_or(0);
            let rid = RoleId::new_tenant(idx)
                .ok_or_else(|| ZenonError::Full("tenant role capacity exhausted".into()))?;
            (rid, tenant_id)
        } else {
            if snap.global_role_names.contains_key(role_name) {
                return Err(ZenonError::DuplicateKey("role already exists".into()));
            }
            let rid = RoleId::new_global(snap.next_global_role_idx)
                .ok_or_else(|| ZenonError::Full("global role capacity exhausted".into()))?;
            (rid, 0)
        };

        Ok(IdentityOp::CreateRole {
            role_id,
            tenant_id: target_tenant,
            role_level: new_level,
            base_mask,
            role_name: role_name.to_owned(),
        })
    }

    fn build_drop_role_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        role_id: RoleId,
        tenant_id: u32,
    ) -> Result<IdentityOp> {
        let live = snap.resolve_live_actor(actor)?;
        if !live.base_mask.contains_all(PermMask::DROP_ROLE) {
            return Err(ZenonError::AuthFailed(
                "missing DROP_ROLE permission".into(),
            ));
        }
        if role_id == RoleId::ROOT_ROLE_ID {
            if live.role_id == RoleId::ROOT_ROLE_ID {
                return Err(ZenonError::AuthFailed("root role cannot be dropped".into()));
            }
            return Err(ZenonError::NotFound("role not found".into()));
        }
        let norm_tenant = normalize_role_tenant(role_id, tenant_id);
        let target = snap
            .role_slot(role_id, norm_tenant)
            .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
        if !is_target_role_visible(&live, &target) {
            return Err(ZenonError::NotFound("role not found".into()));
        }
        if snap.has_active_users_for_role(role_id, norm_tenant) {
            return Err(ZenonError::InvalidArg(
                "cannot drop role with active users".into(),
            ));
        }
        Ok(IdentityOp::DropRole {
            role_id,
            tenant_id: norm_tenant,
        })
    }

    fn build_grant_perm_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        role_id: RoleId,
        tenant_id: u32,
        table_id: Option<u32>,
        mask: PermMask,
    ) -> Result<IdentityOp> {
        let live = snap.resolve_live_actor(actor)?;
        if !live.base_mask.contains_all(PermMask::GRANT_PERM) {
            return Err(ZenonError::AuthFailed(
                "missing GRANT_PERM permission".into(),
            ));
        }
        let norm_tenant = normalize_role_tenant(role_id, tenant_id);
        let target = snap
            .role_slot(role_id, norm_tenant)
            .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
        if !is_target_role_visible(&live, &target) {
            return Err(ZenonError::NotFound("role not found".into()));
        }
        let actor_eff = snap
            .effective_mask(live.role_id, live.tenant_id, table_id)
            .ok_or_else(|| ZenonError::AuthFailed("actor role inactive".into()))?;
        if !mask.is_subset_of(actor_eff) {
            return Err(ZenonError::AuthFailed(
                "permission escalation denied".into(),
            ));
        }
        Ok(IdentityOp::GrantPerm {
            role_id,
            tenant_id: norm_tenant,
            table_id,
            mask,
        })
    }

    fn build_revoke_perm_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        role_id: RoleId,
        tenant_id: u32,
        table_id: Option<u32>,
        mask: PermMask,
    ) -> Result<IdentityOp> {
        let live = snap.resolve_live_actor(actor)?;
        if !live.base_mask.contains_all(PermMask::REVOKE_PERM) {
            return Err(ZenonError::AuthFailed(
                "missing REVOKE_PERM permission".into(),
            ));
        }
        if role_id == RoleId::ROOT_ROLE_ID {
            if live.role_id == RoleId::ROOT_ROLE_ID {
                return Err(ZenonError::AuthFailed(
                    "root role cannot be downgraded".into(),
                ));
            }
            return Err(ZenonError::NotFound("role not found".into()));
        }
        let norm_tenant = normalize_role_tenant(role_id, tenant_id);
        let target = snap
            .role_slot(role_id, norm_tenant)
            .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
        if !is_target_role_visible(&live, &target) {
            return Err(ZenonError::NotFound("role not found".into()));
        }
        Ok(IdentityOp::RevokePerm {
            role_id,
            tenant_id: norm_tenant,
            table_id,
            mask,
        })
    }

    fn build_create_user_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        username: &str,
        scram: ScramCredentialRecord,
        role_id: RoleId,
        tenant_id: u32,
    ) -> Result<IdentityOp> {
        let live = snap.resolve_live_actor(actor)?;
        if !live.base_mask.contains_all(PermMask::CREATE_USER) {
            return Err(ZenonError::AuthFailed(
                "missing CREATE_USER permission".into(),
            ));
        }
        validate_identifier(username, "username")?;
        if snap.username_to_id.contains_key(username) {
            return Err(ZenonError::DuplicateKey("user already exists".into()));
        }
        if live.role_id.is_tenant() && tenant_id != live.tenant_id {
            return Err(ZenonError::AuthFailed("tenant scope mismatch".into()));
        }
        let role_tenant = normalize_role_tenant(role_id, tenant_id);
        let target_role = snap
            .role_slot(role_id, role_tenant)
            .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
        if !is_target_role_visible(&live, &target_role) {
            return Err(ZenonError::NotFound("role not found".into()));
        }
        if snap.next_user_id == u32::MAX {
            return Err(ZenonError::Full("user capacity exhausted".into()));
        }
        let user_tenant = if role_id.is_tenant() {
            target_role.tenant_id
        } else {
            tenant_id
        };
        Ok(IdentityOp::CreateUser {
            user_id: UserId(snap.next_user_id),
            tenant_id: user_tenant,
            role_id,
            username: username.to_owned(),
            scram,
        })
    }

    fn build_drop_user_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        user_id: UserId,
    ) -> Result<IdentityOp> {
        let live = snap.resolve_live_actor(actor)?;
        if !live.base_mask.contains_all(PermMask::DROP_USER) {
            return Err(ZenonError::AuthFailed(
                "missing DROP_USER permission".into(),
            ));
        }
        if user_id == UserId::ROOT_USER_ID {
            if live.user_id == UserId::ROOT_USER_ID {
                return Err(ZenonError::AuthFailed("root user cannot be dropped".into()));
            }
            return Err(ZenonError::NotFound("user not found".into()));
        }
        let target_user = snap
            .user_slot(user_id)
            .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
        let role_tenant = normalize_role_tenant(target_user.role_id, target_user.tenant_id);
        let target_role = snap
            .role_slot(target_user.role_id, role_tenant)
            .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
        if !is_target_role_visible(&live, &target_role) {
            return Err(ZenonError::NotFound("user not found".into()));
        }
        Ok(IdentityOp::DropUser { user_id })
    }

    fn build_reset_password_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        user_id: UserId,
        scram: ScramCredentialRecord,
    ) -> Result<IdentityOp> {
        let live = snap.resolve_live_actor(actor)?;
        if !live.base_mask.contains_all(PermMask::RESET_PASSWORD) {
            return Err(ZenonError::AuthFailed(
                "missing RESET_PASSWORD permission".into(),
            ));
        }
        if user_id == UserId::ROOT_USER_ID {
            if live.user_id == UserId::ROOT_USER_ID {
                return Err(ZenonError::AuthFailed(
                    "root password cannot be reset via op".into(),
                ));
            }
            return Err(ZenonError::NotFound("user not found".into()));
        }
        let target_user = snap
            .user_slot(user_id)
            .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
        let role_tenant = normalize_role_tenant(target_user.role_id, target_user.tenant_id);
        let target_role = snap
            .role_slot(target_user.role_id, role_tenant)
            .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
        if !is_target_role_visible(&live, &target_role) {
            return Err(ZenonError::NotFound("user not found".into()));
        }
        Ok(IdentityOp::ResetPassword { user_id, scram })
    }

    fn build_bind_user_namespace_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        user_id: UserId,
        ns_id: u32,
        role_id: RoleId,
    ) -> Result<IdentityOp> {
        let live = snap.resolve_live_actor(actor)?;
        if !live.base_mask.contains_all(PermMask::USER_ADMIN)
            && !live.base_mask.contains_all(PermMask::SYSTEM_ADMIN)
        {
            return Err(ZenonError::AuthFailed(
                "missing USER_ADMIN permission".into(),
            ));
        }
        if role_id == RoleId::ROOT_ROLE_ID && user_id != UserId::ROOT_USER_ID {
            return Err(ZenonError::AuthFailed(
                "cannot bind root role to non-root user".into(),
            ));
        }
        if user_id == UserId::ROOT_USER_ID && live.user_id != UserId::ROOT_USER_ID {
            return Err(ZenonError::NotFound("user not found".into()));
        }
        if snap.user_slot(user_id).is_none() {
            return Err(ZenonError::NotFound("user not found".into()));
        }
        if live.role_id.is_ns_scoped() {
            if ns_id != live.tenant_id {
                return Err(ZenonError::AuthFailed("namespace scope mismatch".into()));
            }
            if !role_id.is_ns_scoped() {
                return Err(ZenonError::AuthFailed(
                    "namespace actor cannot grant global role".into(),
                ));
            }
        }
        let norm_tenant = normalize_role_tenant(role_id, ns_id);
        let target_role = snap
            .role_slot(role_id, norm_tenant)
            .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
        if role_id.is_ns_scoped() && target_role.tenant_id != ns_id {
            return Err(ZenonError::NotFound("role not found".into()));
        }
        let root_self_bind = live.user_id == UserId::ROOT_USER_ID
            && user_id == UserId::ROOT_USER_ID
            && role_id == RoleId::ROOT_ROLE_ID;
        if !root_self_bind && target_role.role_level >= live.role_level {
            return Err(ZenonError::AuthFailed(
                "target role rank exceeds authority".into(),
            ));
        }
        if !root_self_bind
            && let Some(existing_rid) =
                resolve_ns_binding_binary_search_asm(&snap.ns_bindings, user_id, ns_id)
            && let Some(existing_role) =
                snap.role_slot(existing_rid, normalize_role_tenant(existing_rid, ns_id))
            && existing_role.role_level >= live.role_level
        {
            return Err(ZenonError::AuthFailed(
                "cannot overwrite peer or superior binding".into(),
            ));
        }
        Ok(IdentityOp::BindUserNamespace {
            user_id,
            ns_id,
            role_id,
        })
    }

    fn build_unbind_user_namespace_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        user_id: UserId,
        ns_id: u32,
    ) -> Result<IdentityOp> {
        let live = snap.resolve_live_actor(actor)?;
        if !live.base_mask.contains_all(PermMask::USER_ADMIN)
            && !live.base_mask.contains_all(PermMask::SYSTEM_ADMIN)
        {
            return Err(ZenonError::AuthFailed(
                "missing USER_ADMIN permission".into(),
            ));
        }
        if user_id == UserId::ROOT_USER_ID {
            if live.user_id == UserId::ROOT_USER_ID {
                if ns_id == 0 {
                    return Err(ZenonError::AuthFailed(
                        "cannot unbind root from system namespace".into(),
                    ));
                }
            } else {
                return Err(ZenonError::NotFound("user not found".into()));
            }
        }
        if snap.user_slot(user_id).is_none() {
            return Err(ZenonError::NotFound("user not found".into()));
        }
        if live.role_id.is_ns_scoped() && ns_id != live.tenant_id {
            return Err(ZenonError::AuthFailed("namespace scope mismatch".into()));
        }
        let existing_rid = resolve_ns_binding_binary_search_asm(&snap.ns_bindings, user_id, ns_id)
            .ok_or_else(|| ZenonError::NotFound("namespace binding not found".into()))?;
        let root_self_unbind =
            live.user_id == UserId::ROOT_USER_ID && user_id == UserId::ROOT_USER_ID && ns_id != 0;
        if !root_self_unbind
            && let Some(existing_role) =
                snap.role_slot(existing_rid, normalize_role_tenant(existing_rid, ns_id))
            && existing_role.role_level >= live.role_level
        {
            return Err(ZenonError::AuthFailed(
                "cannot unbind peer or superior".into(),
            ));
        }
        Ok(IdentityOp::UnbindUserNamespace { user_id, ns_id })
    }

    pub fn prepare_create_role(
        &self,
        actor: &ActorContext,
        role_name: &str,
        is_tenant_scoped: bool,
        tenant_id: u32,
        requested_level: Option<u16>,
        base_mask: PermMask,
    ) -> Result<(RoleId, Vec<u8>)> {
        let snap = self.snap.load();
        let op = Self::build_create_role_op(
            &snap,
            actor,
            role_name,
            is_tenant_scoped,
            tenant_id,
            requested_level,
            base_mask,
        )?;
        let IdentityOp::CreateRole { role_id, .. } = op else {
            unreachable!();
        };
        Ok((role_id, encode_identity_op(&op)))
    }

    pub fn prepare_drop_role(
        &self,
        actor: &ActorContext,
        role_id: RoleId,
        tenant_id: u32,
    ) -> Result<Vec<u8>> {
        let snap = self.snap.load();
        let op = Self::build_drop_role_op(&snap, actor, role_id, tenant_id)?;
        Ok(encode_identity_op(&op))
    }

    pub fn prepare_grant_perm(
        &self,
        actor: &ActorContext,
        role_id: RoleId,
        tenant_id: u32,
        table_id: Option<u32>,
        mask: PermMask,
    ) -> Result<Vec<u8>> {
        let snap = self.snap.load();
        let op = Self::build_grant_perm_op(&snap, actor, role_id, tenant_id, table_id, mask)?;
        Ok(encode_identity_op(&op))
    }

    pub fn prepare_revoke_perm(
        &self,
        actor: &ActorContext,
        role_id: RoleId,
        tenant_id: u32,
        table_id: Option<u32>,
        mask: PermMask,
    ) -> Result<Vec<u8>> {
        let snap = self.snap.load();
        let op = Self::build_revoke_perm_op(&snap, actor, role_id, tenant_id, table_id, mask)?;
        Ok(encode_identity_op(&op))
    }

    pub fn prepare_create_user(
        &self,
        actor: &ActorContext,
        username: &str,
        password: &str,
        role_id: RoleId,
        tenant_id: u32,
    ) -> Result<(UserId, Vec<u8>)> {
        let scram = derive_scram_record(password, DEFAULT_SCRAM_ITERATIONS)?;
        let snap = self.snap.load();
        let op = Self::build_create_user_op(&snap, actor, username, scram, role_id, tenant_id)?;
        let IdentityOp::CreateUser { user_id, .. } = op else {
            unreachable!();
        };
        Ok((user_id, encode_identity_op(&op)))
    }

    pub fn prepare_drop_user(&self, actor: &ActorContext, user_id: UserId) -> Result<Vec<u8>> {
        let snap = self.snap.load();
        let op = Self::build_drop_user_op(&snap, actor, user_id)?;
        Ok(encode_identity_op(&op))
    }

    pub fn prepare_reset_password(
        &self,
        actor: &ActorContext,
        user_id: UserId,
        new_password: &str,
    ) -> Result<Vec<u8>> {
        let scram = derive_scram_record(new_password, DEFAULT_SCRAM_ITERATIONS)?;
        let snap = self.snap.load();
        let op = Self::build_reset_password_op(&snap, actor, user_id, scram)?;
        Ok(encode_identity_op(&op))
    }

    pub fn prepare_bind_user_namespace(
        &self,
        actor: &ActorContext,
        user_id: UserId,
        ns_id: u32,
        role_id: RoleId,
    ) -> Result<Vec<u8>> {
        let snap = self.snap.load();
        let op = Self::build_bind_user_namespace_op(&snap, actor, user_id, ns_id, role_id)?;
        Ok(encode_identity_op(&op))
    }

    pub fn prepare_unbind_user_namespace(
        &self,
        actor: &ActorContext,
        user_id: UserId,
        ns_id: u32,
    ) -> Result<Vec<u8>> {
        let snap = self.snap.load();
        let op = Self::build_unbind_user_namespace_op(&snap, actor, user_id, ns_id)?;
        Ok(encode_identity_op(&op))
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

    pub fn create_role(
        &self,
        actor: &ActorContext,
        role_name: &str,
        is_tenant_scoped: bool,
        tenant_id: u32,
        requested_level: Option<u16>,
        base_mask: PermMask,
    ) -> Result<(RoleId, u64)> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_create_role_op(
            &snap,
            actor,
            role_name,
            is_tenant_scoped,
            tenant_id,
            requested_level,
            base_mask,
        )?;
        let IdentityOp::CreateRole { role_id, .. } = op else {
            unreachable!();
        };
        drop(snap);
        let epoch = self.commit_locked(op)?;
        Ok((role_id, epoch))
    }

    pub fn drop_role(&self, actor: &ActorContext, role_id: RoleId, tenant_id: u32) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_drop_role_op(&snap, actor, role_id, tenant_id)?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn grant_perm(
        &self,
        actor: &ActorContext,
        role_id: RoleId,
        tenant_id: u32,
        table_id: Option<u32>,
        mask: PermMask,
    ) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_grant_perm_op(&snap, actor, role_id, tenant_id, table_id, mask)?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn revoke_perm(
        &self,
        actor: &ActorContext,
        role_id: RoleId,
        tenant_id: u32,
        table_id: Option<u32>,
        mask: PermMask,
    ) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_revoke_perm_op(&snap, actor, role_id, tenant_id, table_id, mask)?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn create_user(
        &self,
        actor: &ActorContext,
        username: &str,
        password: &str,
        role_id: RoleId,
        tenant_id: u32,
    ) -> Result<(UserId, u64)> {
        let scram = derive_scram_record(password, DEFAULT_SCRAM_ITERATIONS)?;
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_create_user_op(&snap, actor, username, scram, role_id, tenant_id)?;
        let IdentityOp::CreateUser { user_id, .. } = op else {
            unreachable!();
        };
        drop(snap);
        let epoch = self.commit_locked(op)?;
        Ok((user_id, epoch))
    }

    pub fn drop_user(&self, actor: &ActorContext, user_id: UserId) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_drop_user_op(&snap, actor, user_id)?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn reset_password(
        &self,
        actor: &ActorContext,
        user_id: UserId,
        new_password: &str,
    ) -> Result<u64> {
        let scram = derive_scram_record(new_password, DEFAULT_SCRAM_ITERATIONS)?;
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_reset_password_op(&snap, actor, user_id, scram)?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn bind_user_namespace(
        &self,
        actor: &ActorContext,
        user_id: UserId,
        ns_id: u32,
        role_id: RoleId,
    ) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_bind_user_namespace_op(&snap, actor, user_id, ns_id, role_id)?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn unbind_user_namespace(
        &self,
        actor: &ActorContext,
        user_id: UserId,
        ns_id: u32,
    ) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_unbind_user_namespace_op(&snap, actor, user_id, ns_id)?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn bind_namespace_creator(
        &self,
        user_id: UserId,
        ns_id: u32,
        role_id: RoleId,
    ) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.commit_locked(IdentityOp::BindUserNamespace {
            user_id,
            ns_id,
            role_id,
        })
    }

    pub fn purge_namespace_bindings(&self, ns_id: u32) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.commit_locked(IdentityOp::PurgeNamespaceBindings { ns_id })
    }
}
