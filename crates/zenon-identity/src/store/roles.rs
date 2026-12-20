use zenon_core::{Result, ZenonError};

use crate::codec::{IdentityOp, encode_identity_op};
use crate::types::{ActorContext, PermMask, RoleId};

use super::{
    IdentityEngine, IdentitySnapshot, VisibleRoleSummary, is_target_role_visible,
    normalize_role_tenant, validate_identifier,
};

impl IdentitySnapshot {
    pub fn resolve_role_id(&self, role_name: &str, tenant_id: Option<u32>) -> Option<RoleId> {
        match tenant_id {
            None => self.global_role_names.get(role_name).copied(),
            Some(tid) => self
                .tenant_role_names
                .get(&(tid, role_name.to_owned()))
                .copied(),
        }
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

    pub(super) fn has_active_users_for_role(&self, role_id: RoleId, tenant_id: u32) -> bool {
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
}

impl IdentityEngine {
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

    pub fn list_visible_roles(&self, actor: &ActorContext) -> Result<Vec<VisibleRoleSummary>> {
        let snap = self.snap.load();
        let live = snap.resolve_live_actor(actor)?;
        Ok(snap.list_visible_roles(&live))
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
}
