use zenon_core::{Result, ZenonError};

use crate::codec::IdentityOp;
use crate::context::NsOwnerEntry;
use crate::perm::{RoleId, UserId};

use super::{IdentitySnapshot, NsNameKey, NsNameRef, RoleSlot, TablePermEntry, UserSlot};

impl IdentitySnapshot {
    pub(super) fn apply_op_in_place(&mut self, op: IdentityOp) -> Result<bool> {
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
                if let Some(ns) = self.namespaces.get(&tenant_id)
                    && let Some(existing) = ns.role_slot(role_id)
                {
                    if ns.role_name(role_id) == role_name.as_str()
                        && existing.role_level == role_level
                    {
                        return Ok(false);
                    }
                    return Err(ZenonError::DuplicateKey("role slot already active".into()));
                }
                let ns = self.namespaces.entry(tenant_id).or_default();
                if ns.roles.len() <= idx {
                    ns.roles.resize(idx + 1, None);
                    ns.role_names_by_id.resize(idx + 1, None);
                }
                ns.roles[idx] = Some(RoleSlot {
                    role_id,
                    role_level,
                    tenant_id,
                    base_mask,
                    active: 1,
                });
                self.role_names
                    .insert(NsNameKey(tenant_id, role_name.clone()), role_id);
                ns.role_names_by_id[idx] = Some(role_name);
                ns.next_role_idx = ns.next_role_idx.max(next_idx);
                Ok(true)
            }
            IdentityOp::DropRole { role_id, tenant_id } => {
                if tenant_id == 0 && role_id == RoleId::ROOT_ROLE_ID {
                    return Err(ZenonError::AuthFailed("root role cannot be dropped".into()));
                }
                let idx = role_id.slot_index();
                let Some(ns) = self.namespaces.get_mut(&tenant_id) else {
                    return Ok(false);
                };
                let Some(Some(slot)) = ns.roles.get_mut(idx) else {
                    return Ok(false);
                };
                if slot.active == 0 {
                    return Ok(false);
                }
                slot.active = 0;
                if let Some(Some(name)) = ns.role_names_by_id.get(idx) {
                    self.role_names.remove(&NsNameRef(tenant_id, name.as_str()));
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
                    .namespaces
                    .get_mut(&tenant_id)
                    .and_then(|ns| ns.roles.get_mut(idx))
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
                                        table_mask: mask,
                                        tenant_id,
                                        table_id: tid,
                                        role_id,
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
                    .namespaces
                    .get_mut(&tenant_id)
                    .and_then(|ns| ns.roles.get_mut(idx))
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
                    .insert(NsNameKey(tenant_id, username.clone()), user_id);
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
                    .remove(&NsNameRef(user.tenant_id, user.username.as_str()));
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
                if self.ns_owner(target_ns_id).is_some() {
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
                let ns = self.namespaces.entry(target_ns_id).or_default();
                if ns.roles.len() <= r_idx {
                    ns.roles.resize(r_idx + 1, None);
                    ns.role_names_by_id.resize(r_idx + 1, None);
                }
                ns.roles[r_idx] = Some(RoleSlot {
                    role_id: new_role_id,
                    role_level,
                    tenant_id: target_ns_id,
                    base_mask,
                    active: 1,
                });
                self.role_names
                    .insert(NsNameKey(target_ns_id, role_name.clone()), new_role_id);
                ns.role_names_by_id[r_idx] = Some(role_name);
                ns.next_role_idx = ns.next_role_idx.max(next_idx);
                ns.owner = Some(NsOwnerEntry {
                    owner_user_id: user_id,
                    owner_role_id: new_role_id,
                    owner_level: role_level,
                    suspended: 0,
                    _pad: [0; 7],
                    owner_mask: base_mask,
                });

                if let Some(Some(user)) = self.users.get_mut(u_idx) {
                    self.username_to_id
                        .remove(&NsNameRef(0, user.username.as_str()));
                    self.username_to_id
                        .insert(NsNameKey(target_ns_id, user.username.clone()), user_id);
                    user.tenant_id = target_ns_id;
                    user.role_id = new_role_id;
                }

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
                        self.username_to_id
                            .remove(&NsNameRef(ns_id, user.username.as_str()));
                        changed = true;
                    }
                }
                if self.namespaces.remove(&ns_id).is_some() {
                    changed = true;
                }
                let before_names = self.role_names.len();
                self.role_names
                    .retain(|NsNameKey(tid, _), _| *tid != ns_id);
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
                let Some(current_owner) = self.ns_owner(ns_id) else {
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
                        .remove(&NsNameRef(old_user.tenant_id, old_user.username.as_str()));
                }

                let ns = self.namespaces.entry(ns_id).or_default();
                let old_r_idx = old_owner_role_id.slot_index();
                if let Some(Some(old_slot)) = ns.roles.get_mut(old_r_idx) {
                    old_slot.active = 0;
                }
                if let Some(Some(old_name)) = ns.role_names_by_id.get(old_r_idx) {
                    self.role_names
                        .remove(&NsNameRef(ns_id, old_name.as_str()));
                }
                self.table_perms
                    .retain(|e| !(e.role_id == old_owner_role_id && e.tenant_id == ns_id));

                let r_idx = new_role_id.slot_index();
                let next_idx = u16::try_from(r_idx + 1).unwrap_or(u16::MAX);
                if ns.roles.len() <= r_idx {
                    ns.roles.resize(r_idx + 1, None);
                    ns.role_names_by_id.resize(r_idx + 1, None);
                }
                ns.roles[r_idx] = Some(RoleSlot {
                    role_id: new_role_id,
                    role_level,
                    tenant_id: ns_id,
                    base_mask,
                    active: 1,
                });
                self.role_names
                    .insert(NsNameKey(ns_id, role_name.clone()), new_role_id);
                ns.role_names_by_id[r_idx] = Some(role_name);
                ns.next_role_idx = ns.next_role_idx.max(next_idx);
                ns.owner = Some(NsOwnerEntry {
                    owner_user_id: new_owner_user_id,
                    owner_role_id: new_role_id,
                    owner_level: role_level,
                    suspended: current_owner.suspended,
                    _pad: [0; 7],
                    owner_mask: base_mask,
                });

                if let Some(Some(new_user)) = self.users.get_mut(new_u_idx) {
                    self.username_to_id
                        .remove(&NsNameRef(0, new_user.username.as_str()));
                    self.username_to_id
                        .insert(NsNameKey(ns_id, new_user.username.clone()), new_owner_user_id);
                    new_user.tenant_id = ns_id;
                    new_user.role_id = new_role_id;
                }

                self.cleanup_unused_staging_role(old_staging_role_id);
                Ok(true)
            }
            IdentityOp::SetNamespaceSuspended { ns_id, suspended } => {
                if ns_id == 0 {
                    return Err(ZenonError::AuthFailed(
                        "cannot suspend system namespace".into(),
                    ));
                }
                let Some(entry) = self
                    .namespaces
                    .get_mut(&ns_id)
                    .and_then(|ns| ns.owner.as_mut())
                else {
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
                let Some(ns) = self.namespaces.get_mut(&ns_id) else {
                    return Err(ZenonError::NotFound("namespace owner not found".into()));
                };
                let Some(entry) = ns.owner.as_mut() else {
                    return Err(ZenonError::NotFound("namespace owner not found".into()));
                };
                let new_mask = entry.owner_mask | mask;
                if new_mask == entry.owner_mask {
                    return Ok(false);
                }
                entry.owner_mask = new_mask;
                let owner_rid = entry.owner_role_id;
                if let Some(Some(slot)) = ns.roles.get_mut(owner_rid.slot_index()) {
                    slot.base_mask = new_mask;
                }
                Ok(true)
            }
            IdentityOp::RevokeOwnerPerm { ns_id, mask } => {
                if ns_id == 0 {
                    return Err(ZenonError::InvalidArg("invalid namespace target".into()));
                }
                let Some(ns) = self.namespaces.get_mut(&ns_id) else {
                    return Err(ZenonError::NotFound("namespace owner not found".into()));
                };
                let Some(entry) = ns.owner.as_mut() else {
                    return Err(ZenonError::NotFound("namespace owner not found".into()));
                };
                let new_mask = entry.owner_mask & !mask;
                if new_mask == entry.owner_mask {
                    return Ok(false);
                }
                entry.owner_mask = new_mask;
                let owner_rid = entry.owner_role_id;
                if let Some(Some(slot)) = ns.roles.get_mut(owner_rid.slot_index()) {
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
        if let Some(ns0) = self.namespaces.get_mut(&0) {
            if let Some(Some(old_slot)) = ns0.roles.get_mut(old_idx) {
                old_slot.active = 0;
            }
            if let Some(Some(old_name)) = ns0.role_names_by_id.get(old_idx) {
                self.role_names.remove(&NsNameRef(0, old_name.as_str()));
            }
        }
        self.table_perms
            .retain(|e| !(e.role_id == old_role_id && e.tenant_id == 0));
    }
}
