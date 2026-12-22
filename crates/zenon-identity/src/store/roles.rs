use zenon_core::{Result, ZenonError};

use crate::codec::{IdentityOp, encode_identity_op};
use crate::types::{ActorContext, PermMask, RoleId};

use super::{
    IdentityEngine, IdentitySnapshot, VisibleRoleSummary, is_target_role_visible,
    validate_identifier,
};

impl IdentitySnapshot {
    #[inline]
    pub fn resolve_role_id(&self, ns_id: u32, role_name: &str) -> Option<RoleId> {
        self.role_names.get(&(ns_id, role_name.to_owned())).copied()
    }

    pub(super) fn role_name_for(&self, role_id: RoleId, tenant_id: u32) -> &str {
        self.role_id_to_name
            .get(&tenant_id)
            .and_then(|v| v.get(role_id.slot_index()))
            .and_then(|s| s.as_deref())
            .unwrap_or("")
    }

    pub fn get_visible_role(
        &self,
        actor: &ActorContext,
        role_id: RoleId,
        tenant_id: u32,
    ) -> Result<VisibleRoleSummary> {
        let slot = self
            .role_slot(role_id, tenant_id)
            .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
        if !is_target_role_visible(actor, &slot) {
            return Err(ZenonError::NotFound("role not found".into()));
        }
        Ok(VisibleRoleSummary {
            role_id: slot.role_id,
            tenant_id: slot.tenant_id,
            role_name: self.role_name_for(slot.role_id, slot.tenant_id).to_owned(),
            base_mask: slot.base_mask,
        })
    }

    pub fn list_visible_roles(&self, actor: &ActorContext) -> Vec<VisibleRoleSummary> {
        let mut out = Vec::new();
        if let Some(slots) = self.roles.get(&actor.tenant_id) {
            for slot in slots.iter().flatten() {
                if is_target_role_visible(actor, slot) {
                    out.push(VisibleRoleSummary {
                        role_id: slot.role_id,
                        tenant_id: actor.tenant_id,
                        role_name: self.role_name_for(slot.role_id, actor.tenant_id).to_owned(),
                        base_mask: slot.base_mask,
                    });
                }
            }
        }
        out.sort_unstable_by_key(|r| r.role_id.0);
        out
    }

    pub(super) fn has_active_users_for_role(&self, role_id: RoleId, tenant_id: u32) -> bool {
        self.users
            .iter()
            .flatten()
            .any(|u| u.active != 0 && u.tenant_id == tenant_id && u.role_id == role_id)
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

        if live.role_level == u16::MAX {
            return Err(ZenonError::AuthFailed(
                "cannot create subordinate role".into(),
            ));
        }
        let new_level = match requested_level {
            Some(lvl) => {
                if lvl <= live.role_level {
                    return Err(ZenonError::AuthFailed(
                        "requested role rank exceeds authority".into(),
                    ));
                }
                lvl
            }
            None => live.role_level + 1,
        };

        if !base_mask.is_subset_of(live.base_mask) {
            return Err(ZenonError::AuthFailed(
                "permission escalation denied".into(),
            ));
        }

        let tenant_id = live.tenant_id;
        if snap
            .role_names
            .contains_key(&(tenant_id, role_name.to_owned()))
        {
            return Err(ZenonError::DuplicateKey("role already exists".into()));
        }
        let idx = snap.next_role_idx.get(&tenant_id).copied().unwrap_or(0);
        if idx == u16::MAX {
            return Err(ZenonError::Full("namespace role capacity exhausted".into()));
        }
        let role_id = RoleId(idx);

        Ok(IdentityOp::CreateRole {
            role_id,
            tenant_id,
            role_level: new_level,
            base_mask,
            role_name: role_name.to_owned(),
        })
    }

    fn build_drop_role_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        role_id: RoleId,
    ) -> Result<IdentityOp> {
        let live = snap.resolve_live_actor(actor)?;
        if !live.base_mask.contains_all(PermMask::DROP_ROLE) {
            return Err(ZenonError::AuthFailed(
                "missing DROP_ROLE permission".into(),
            ));
        }
        if live.tenant_id == 0 && role_id == RoleId::ROOT_ROLE_ID {
            if live.role_id == RoleId::ROOT_ROLE_ID {
                return Err(ZenonError::AuthFailed("root role cannot be dropped".into()));
            }
            return Err(ZenonError::NotFound("role not found".into()));
        }
        let target = snap
            .role_slot(role_id, live.tenant_id)
            .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
        if !is_target_role_visible(&live, &target) {
            return Err(ZenonError::NotFound("role not found".into()));
        }
        if snap.has_active_users_for_role(role_id, live.tenant_id) {
            return Err(ZenonError::InvalidArg(
                "cannot drop role with active users".into(),
            ));
        }
        Ok(IdentityOp::DropRole {
            role_id,
            tenant_id: live.tenant_id,
        })
    }

    fn build_grant_perm_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        role_id: RoleId,
        table_id: Option<u32>,
        mask: PermMask,
    ) -> Result<IdentityOp> {
        let live = snap.resolve_live_actor(actor)?;
        if !live.base_mask.contains_all(PermMask::GRANT_PERM) {
            return Err(ZenonError::AuthFailed(
                "missing GRANT_PERM permission".into(),
            ));
        }
        let target = snap
            .role_slot(role_id, live.tenant_id)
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
            tenant_id: live.tenant_id,
            table_id,
            mask,
        })
    }

    fn build_revoke_perm_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        role_id: RoleId,
        table_id: Option<u32>,
        mask: PermMask,
    ) -> Result<IdentityOp> {
        let live = snap.resolve_live_actor(actor)?;
        if !live.base_mask.contains_all(PermMask::REVOKE_PERM) {
            return Err(ZenonError::AuthFailed(
                "missing REVOKE_PERM permission".into(),
            ));
        }
        if live.tenant_id == 0 && role_id == RoleId::ROOT_ROLE_ID {
            if live.role_id == RoleId::ROOT_ROLE_ID {
                return Err(ZenonError::AuthFailed(
                    "root role cannot be downgraded".into(),
                ));
            }
            return Err(ZenonError::NotFound("role not found".into()));
        }
        let target = snap
            .role_slot(role_id, live.tenant_id)
            .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
        if !is_target_role_visible(&live, &target) {
            return Err(ZenonError::NotFound("role not found".into()));
        }
        Ok(IdentityOp::RevokePerm {
            role_id,
            tenant_id: live.tenant_id,
            table_id,
            mask,
        })
    }

    pub fn prepare_create_role(
        &self,
        actor: &ActorContext,
        role_name: &str,
        requested_level: Option<u16>,
        base_mask: PermMask,
    ) -> Result<(RoleId, Vec<u8>)> {
        let snap = self.snap.load();
        let op = Self::build_create_role_op(&snap, actor, role_name, requested_level, base_mask)?;
        let IdentityOp::CreateRole { role_id, .. } = op else {
            unreachable!();
        };
        Ok((role_id, encode_identity_op(&op)))
    }

    pub fn prepare_drop_role(&self, actor: &ActorContext, role_id: RoleId) -> Result<Vec<u8>> {
        let snap = self.snap.load();
        let op = Self::build_drop_role_op(&snap, actor, role_id)?;
        Ok(encode_identity_op(&op))
    }

    pub fn prepare_grant_perm(
        &self,
        actor: &ActorContext,
        role_id: RoleId,
        table_id: Option<u32>,
        mask: PermMask,
    ) -> Result<Vec<u8>> {
        let snap = self.snap.load();
        let op = Self::build_grant_perm_op(&snap, actor, role_id, table_id, mask)?;
        Ok(encode_identity_op(&op))
    }

    pub fn prepare_revoke_perm(
        &self,
        actor: &ActorContext,
        role_id: RoleId,
        table_id: Option<u32>,
        mask: PermMask,
    ) -> Result<Vec<u8>> {
        let snap = self.snap.load();
        let op = Self::build_revoke_perm_op(&snap, actor, role_id, table_id, mask)?;
        Ok(encode_identity_op(&op))
    }

    pub fn create_role(
        &self,
        actor: &ActorContext,
        role_name: &str,
        requested_level: Option<u16>,
        base_mask: PermMask,
    ) -> Result<(RoleId, u64)> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_create_role_op(&snap, actor, role_name, requested_level, base_mask)?;
        let IdentityOp::CreateRole { role_id, .. } = op else {
            unreachable!();
        };
        drop(snap);
        let epoch = self.commit_locked(op)?;
        Ok((role_id, epoch))
    }

    pub fn drop_role(&self, actor: &ActorContext, role_id: RoleId) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_drop_role_op(&snap, actor, role_id)?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn grant_perm(
        &self,
        actor: &ActorContext,
        role_id: RoleId,
        table_id: Option<u32>,
        mask: PermMask,
    ) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_grant_perm_op(&snap, actor, role_id, table_id, mask)?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn revoke_perm(
        &self,
        actor: &ActorContext,
        role_id: RoleId,
        table_id: Option<u32>,
        mask: PermMask,
    ) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_revoke_perm_op(&snap, actor, role_id, table_id, mask)?;
        drop(snap);
        self.commit_locked(op)
    }
}
