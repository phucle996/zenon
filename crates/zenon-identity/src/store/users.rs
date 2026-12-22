use zenon_core::{Result, ZenonError};

use crate::auth::{DEFAULT_SCRAM_ITERATIONS, ScramCredentialRecord, derive_scram_record};
use crate::codec::{IdentityOp, encode_identity_op};
use crate::types::{ActorContext, PermMask, RoleId, SessionIdentityCache, UserId};

use super::{
    IdentityEngine, IdentitySnapshot, VisibleUserSummary, is_target_role_visible,
    validate_identifier,
};

impl IdentitySnapshot {
    pub fn resolve_session_for_namespace(
        &self,
        user_id: UserId,
        target_ns_id: u32,
    ) -> Result<SessionIdentityCache> {
        let user = self
            .user_slot(user_id)
            .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
        if user.tenant_id != target_ns_id {
            return Err(ZenonError::NotFound("namespace not found".into()));
        }
        if self.is_ns_suspended(target_ns_id) {
            return Err(ZenonError::AuthFailed("namespace suspended".into()));
        }
        let role = self
            .role_slot(user.role_id, target_ns_id)
            .ok_or_else(|| ZenonError::NotFound("namespace not found".into()))?;
        let clamped_mask = role.base_mask & self.ns_owner_ceiling(target_ns_id);
        Ok(SessionIdentityCache {
            user_id,
            tenant_id: target_ns_id,
            role_id: role.role_id,
            role_level: role.role_level,
            _pad: 0,
            cached_epoch: self.epoch,
            base_mask: clamped_mask,
        })
    }

    #[inline]
    pub fn can_access_system(&self, user_id: UserId) -> bool {
        self.user_slot(user_id).is_some_and(|u| u.tenant_id == 0)
    }

    pub fn list_user_namespaces(&self, user_id: UserId) -> Vec<(u32, RoleId)> {
        self.user_slot(user_id)
            .map_or_else(Vec::new, |u| vec![(u.tenant_id, u.role_id)])
    }

    #[inline]
    pub fn resolve_user_id_in_ns(&self, ns_id: u32, username: &str) -> Option<UserId> {
        self.username_to_id
            .get(&(ns_id, username.to_owned()))
            .copied()
    }

    pub fn get_visible_user(
        &self,
        actor: &ActorContext,
        user_id: UserId,
    ) -> Result<VisibleUserSummary> {
        let user = self
            .user_slot(user_id)
            .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
        let role = self
            .role_slot(user.role_id, user.tenant_id)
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

    pub fn list_visible_users(&self, actor: &ActorContext) -> Vec<VisibleUserSummary> {
        let mut out = Vec::new();
        for user in self.users.iter().flatten() {
            if user.active == 0 || user.tenant_id != actor.tenant_id {
                continue;
            }
            let Some(role) = self.role_slot(user.role_id, user.tenant_id) else {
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
}

impl IdentityEngine {
    pub fn get_visible_user(
        &self,
        actor: &ActorContext,
        user_id: UserId,
    ) -> Result<VisibleUserSummary> {
        let snap = self.snap.load();
        let live = snap.resolve_live_actor(actor)?;
        snap.get_visible_user(&live, user_id)
    }

    pub fn list_visible_users(&self, actor: &ActorContext) -> Result<Vec<VisibleUserSummary>> {
        let snap = self.snap.load();
        let live = snap.resolve_live_actor(actor)?;
        Ok(snap.list_visible_users(&live))
    }

    fn build_create_user_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        username: &str,
        scram: ScramCredentialRecord,
        role_id: RoleId,
    ) -> Result<IdentityOp> {
        let live = snap.resolve_live_actor(actor)?;
        if !live.base_mask.contains_all(PermMask::CREATE_USER) {
            return Err(ZenonError::AuthFailed(
                "missing CREATE_USER permission".into(),
            ));
        }
        validate_identifier(username, "username")?;
        if snap
            .username_to_id
            .contains_key(&(live.tenant_id, username.to_owned()))
        {
            return Err(ZenonError::DuplicateKey("user already exists".into()));
        }
        let target_role = snap
            .role_slot(role_id, live.tenant_id)
            .ok_or_else(|| ZenonError::NotFound("role not found".into()))?;
        if !is_target_role_visible(&live, &target_role) {
            return Err(ZenonError::NotFound("role not found".into()));
        }
        if snap.next_user_id == u32::MAX {
            return Err(ZenonError::Full("user capacity exhausted".into()));
        }
        Ok(IdentityOp::CreateUser {
            user_id: UserId(snap.next_user_id),
            tenant_id: live.tenant_id,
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
        let target_role = snap
            .role_slot(target_user.role_id, target_user.tenant_id)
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
        let target_role = snap
            .role_slot(target_user.role_id, target_user.tenant_id)
            .ok_or_else(|| ZenonError::NotFound("user not found".into()))?;
        if !is_target_role_visible(&live, &target_role) {
            return Err(ZenonError::NotFound("user not found".into()));
        }
        Ok(IdentityOp::ResetPassword { user_id, scram })
    }

    fn build_transfer_namespace_owner_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        owner_username: &str,
        target_ns_id: u32,
    ) -> Result<IdentityOp> {
        let live = snap.resolve_live_actor(actor)?;
        if live.tenant_id != 0 {
            return Err(ZenonError::AuthFailed(
                "namespace creation requires system namespace".into(),
            ));
        }
        if !live.base_mask.contains_all(PermMask::SYSTEM_ADMIN) {
            return Err(ZenonError::AuthFailed(
                "missing SYSTEM_ADMIN permission".into(),
            ));
        }
        if target_ns_id == 0 {
            return Err(ZenonError::InvalidArg(
                "cannot transfer owner into system namespace".into(),
            ));
        }
        if snap.ns_owners.contains_key(&target_ns_id) {
            return Err(ZenonError::AuthFailed(
                "namespace already has an owner".into(),
            ));
        }
        let owner_id = snap
            .resolve_user_id_in_ns(0, owner_username)
            .ok_or_else(|| {
                ZenonError::NotFound("owner user not found in system namespace".into())
            })?;
        let owner_user = snap.user_slot(owner_id).ok_or_else(|| {
            ZenonError::NotFound("owner user not found in system namespace".into())
        })?;
        if owner_user.tenant_id != 0 {
            return Err(ZenonError::AuthFailed(
                "owner user already belongs to a namespace".into(),
            ));
        }
        let owner_role = snap
            .role_slot(owner_user.role_id, 0)
            .ok_or_else(|| ZenonError::NotFound("owner role not found".into()))?;
        if owner_role.role_level >= live.role_level {
            return Err(ZenonError::AuthFailed(
                "owner role level must be strictly lower than actor".into(),
            ));
        }
        if (owner_role.base_mask & PermMask::SYSTEM_ONLY).0 != 0 {
            return Err(ZenonError::AuthFailed(
                "owner role cannot hold system-only permissions".into(),
            ));
        }
        let role_name = snap.role_name_for(owner_role.role_id, 0);
        let role_name = if role_name.is_empty() {
            format!("owner_{target_ns_id}")
        } else {
            role_name.to_owned()
        };
        let idx = snap.next_role_idx.get(&target_ns_id).copied().unwrap_or(0);
        if idx == u16::MAX {
            return Err(ZenonError::Full("namespace role capacity exhausted".into()));
        }
        Ok(IdentityOp::TransferNamespaceOwner {
            user_id: owner_id,
            old_role_id: owner_role.role_id,
            target_ns_id,
            new_role_id: RoleId(idx),
            role_level: owner_role.role_level,
            base_mask: owner_role.base_mask,
            role_name,
        })
    }

    pub fn validate_transfer_namespace_owner(
        &self,
        actor: &ActorContext,
        owner_username: &str,
    ) -> Result<()> {
        let snap = self.snap.load();
        Self::build_transfer_namespace_owner_op(&snap, actor, owner_username, u32::MAX).map(|_| ())
    }

    fn check_governance_authority_in_snap(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        target_ns_id: u32,
        required_perm: PermMask,
    ) -> Result<(ActorContext, Option<crate::types::NsOwnerEntry>)> {
        let live = snap.resolve_live_actor(actor)?;
        if live.tenant_id != 0 {
            return Err(ZenonError::AuthFailed(
                "namespace governance requires system namespace".into(),
            ));
        }
        if !live.base_mask.contains_all(required_perm)
            && !live.base_mask.contains_all(PermMask::SYSTEM_ADMIN)
        {
            return Err(ZenonError::AuthFailed("permission denied".into()));
        }
        if target_ns_id == 0 {
            return Err(ZenonError::InvalidArg(
                "cannot govern system namespace as tenant".into(),
            ));
        }
        let owner = snap.ns_owner(target_ns_id);
        if let Some(entry) = owner
            && live.role_level <= entry.owner_level
        {
            return Err(ZenonError::AuthFailed(
                "actor level must be strictly higher than namespace owner".into(),
            ));
        }
        Ok((live, owner))
    }

    pub fn check_ns_governance_authority(
        &self,
        actor: &ActorContext,
        target_ns_id: u32,
        required_perm: PermMask,
    ) -> Result<()> {
        let snap = self.snap.load();
        Self::check_governance_authority_in_snap(&snap, actor, target_ns_id, required_perm)
            .map(|_| ())
    }

    fn build_reassign_namespace_owner_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        target_ns_id: u32,
        new_owner_username: &str,
    ) -> Result<IdentityOp> {
        let (live, owner_opt) = Self::check_governance_authority_in_snap(
            snap,
            actor,
            target_ns_id,
            PermMask::SYSTEM_ADMIN,
        )?;
        let current_owner =
            owner_opt.ok_or_else(|| ZenonError::NotFound("namespace has no owner".into()))?;
        let new_owner_id = snap
            .resolve_user_id_in_ns(0, new_owner_username)
            .ok_or_else(|| {
                ZenonError::NotFound("new owner user not found in system namespace".into())
            })?;
        let new_owner_user = snap.user_slot(new_owner_id).ok_or_else(|| {
            ZenonError::NotFound("new owner user not found in system namespace".into())
        })?;
        let new_owner_role = snap
            .role_slot(new_owner_user.role_id, 0)
            .ok_or_else(|| ZenonError::NotFound("new owner role not found".into()))?;
        if new_owner_role.role_level >= live.role_level {
            return Err(ZenonError::AuthFailed(
                "new owner role level must be strictly lower than actor".into(),
            ));
        }
        if (new_owner_role.base_mask & PermMask::SYSTEM_ONLY).0 != 0 {
            return Err(ZenonError::AuthFailed(
                "new owner role cannot hold system-only permissions".into(),
            ));
        }
        if let Some(slots) = snap.roles.get(&target_ns_id) {
            for slot in slots.iter().flatten() {
                if slot.active != 0
                    && slot.role_id != current_owner.owner_role_id
                    && new_owner_role.role_level <= slot.role_level
                {
                    return Err(ZenonError::AuthFailed(
                        "new owner role level must exceed all existing roles in namespace".into(),
                    ));
                }
            }
        }
        if let Some(existing_uid) = snap.resolve_user_id_in_ns(target_ns_id, new_owner_username)
            && existing_uid != current_owner.owner_user_id
        {
            return Err(ZenonError::DuplicateKey(
                "new owner username already exists in target namespace".into(),
            ));
        }
        let raw_role_name = snap.role_name_for(new_owner_role.role_id, 0);
        let role_name = if raw_role_name.is_empty() {
            format!("owner_{target_ns_id}")
        } else {
            raw_role_name.to_owned()
        };
        if let Some(existing_rid) = snap.resolve_role_id(target_ns_id, &role_name)
            && existing_rid != current_owner.owner_role_id
        {
            return Err(ZenonError::DuplicateKey(
                "new owner role name already exists in target namespace".into(),
            ));
        }
        let idx = snap.next_role_idx.get(&target_ns_id).copied().unwrap_or(0);
        if idx == u16::MAX {
            return Err(ZenonError::Full("namespace role capacity exhausted".into()));
        }
        Ok(IdentityOp::ReassignNamespaceOwner {
            ns_id: target_ns_id,
            old_owner_user_id: current_owner.owner_user_id,
            old_owner_role_id: current_owner.owner_role_id,
            new_owner_user_id: new_owner_id,
            old_staging_role_id: new_owner_role.role_id,
            new_role_id: RoleId(idx),
            role_level: new_owner_role.role_level,
            base_mask: new_owner_role.base_mask,
            role_name,
        })
    }

    fn build_set_ns_suspended_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        target_ns_id: u32,
        suspended: bool,
    ) -> Result<IdentityOp> {
        let (_, owner_opt) = Self::check_governance_authority_in_snap(
            snap,
            actor,
            target_ns_id,
            PermMask::SYSTEM_ADMIN,
        )?;
        if owner_opt.is_none() {
            return Err(ZenonError::NotFound("namespace has no owner".into()));
        }
        Ok(IdentityOp::SetNamespaceSuspended {
            ns_id: target_ns_id,
            suspended,
        })
    }

    fn build_grant_owner_perm_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        target_ns_id: u32,
        mask: PermMask,
    ) -> Result<IdentityOp> {
        let (live, owner_opt) = Self::check_governance_authority_in_snap(
            snap,
            actor,
            target_ns_id,
            PermMask::GRANT_PERM,
        )?;
        if owner_opt.is_none() {
            return Err(ZenonError::NotFound("namespace has no owner".into()));
        }
        if (mask & PermMask::SYSTEM_ONLY).0 != 0 {
            return Err(ZenonError::AuthFailed(
                "cannot grant system-only permissions to namespace owner".into(),
            ));
        }
        if !mask.is_subset_of(live.base_mask) {
            return Err(ZenonError::AuthFailed(
                "permission escalation denied".into(),
            ));
        }
        Ok(IdentityOp::GrantOwnerPerm {
            ns_id: target_ns_id,
            mask,
        })
    }

    fn build_revoke_owner_perm_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        target_ns_id: u32,
        mask: PermMask,
    ) -> Result<IdentityOp> {
        let (_, owner_opt) = Self::check_governance_authority_in_snap(
            snap,
            actor,
            target_ns_id,
            PermMask::REVOKE_PERM,
        )?;
        if owner_opt.is_none() {
            return Err(ZenonError::NotFound("namespace has no owner".into()));
        }
        Ok(IdentityOp::RevokeOwnerPerm {
            ns_id: target_ns_id,
            mask,
        })
    }

    fn build_reset_owner_password_op(
        snap: &IdentitySnapshot,
        actor: &ActorContext,
        target_ns_id: u32,
        scram: ScramCredentialRecord,
    ) -> Result<IdentityOp> {
        let (_, owner_opt) = Self::check_governance_authority_in_snap(
            snap,
            actor,
            target_ns_id,
            PermMask::RESET_PASSWORD,
        )?;
        let current_owner =
            owner_opt.ok_or_else(|| ZenonError::NotFound("namespace has no owner".into()))?;
        Ok(IdentityOp::ResetPassword {
            user_id: current_owner.owner_user_id,
            scram,
        })
    }

    pub fn prepare_reassign_namespace_owner(
        &self,
        actor: &ActorContext,
        target_ns_id: u32,
        new_owner_username: &str,
    ) -> Result<Vec<u8>> {
        let snap = self.snap.load();
        let op = Self::build_reassign_namespace_owner_op(
            &snap,
            actor,
            target_ns_id,
            new_owner_username,
        )?;
        Ok(encode_identity_op(&op))
    }

    pub fn reassign_namespace_owner(
        &self,
        actor: &ActorContext,
        target_ns_id: u32,
        new_owner_username: &str,
    ) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_reassign_namespace_owner_op(
            &snap,
            actor,
            target_ns_id,
            new_owner_username,
        )?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn prepare_set_namespace_suspended(
        &self,
        actor: &ActorContext,
        target_ns_id: u32,
        suspended: bool,
    ) -> Result<Vec<u8>> {
        let snap = self.snap.load();
        let op = Self::build_set_ns_suspended_op(&snap, actor, target_ns_id, suspended)?;
        Ok(encode_identity_op(&op))
    }

    pub fn set_namespace_suspended(
        &self,
        actor: &ActorContext,
        target_ns_id: u32,
        suspended: bool,
    ) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_set_ns_suspended_op(&snap, actor, target_ns_id, suspended)?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn prepare_grant_owner_perm(
        &self,
        actor: &ActorContext,
        target_ns_id: u32,
        mask: PermMask,
    ) -> Result<Vec<u8>> {
        let snap = self.snap.load();
        let op = Self::build_grant_owner_perm_op(&snap, actor, target_ns_id, mask)?;
        Ok(encode_identity_op(&op))
    }

    pub fn grant_owner_perm(
        &self,
        actor: &ActorContext,
        target_ns_id: u32,
        mask: PermMask,
    ) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_grant_owner_perm_op(&snap, actor, target_ns_id, mask)?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn prepare_revoke_owner_perm(
        &self,
        actor: &ActorContext,
        target_ns_id: u32,
        mask: PermMask,
    ) -> Result<Vec<u8>> {
        let snap = self.snap.load();
        let op = Self::build_revoke_owner_perm_op(&snap, actor, target_ns_id, mask)?;
        Ok(encode_identity_op(&op))
    }

    pub fn revoke_owner_perm(
        &self,
        actor: &ActorContext,
        target_ns_id: u32,
        mask: PermMask,
    ) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_revoke_owner_perm_op(&snap, actor, target_ns_id, mask)?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn prepare_reset_owner_password(
        &self,
        actor: &ActorContext,
        target_ns_id: u32,
        new_password: &str,
    ) -> Result<Vec<u8>> {
        let scram = derive_scram_record(new_password, DEFAULT_SCRAM_ITERATIONS)?;
        let snap = self.snap.load();
        let op = Self::build_reset_owner_password_op(&snap, actor, target_ns_id, scram)?;
        Ok(encode_identity_op(&op))
    }

    pub fn reset_owner_password(
        &self,
        actor: &ActorContext,
        target_ns_id: u32,
        new_password: &str,
    ) -> Result<u64> {
        let scram = derive_scram_record(new_password, DEFAULT_SCRAM_ITERATIONS)?;
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_reset_owner_password_op(&snap, actor, target_ns_id, scram)?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn prepare_transfer_namespace_owner(
        &self,
        actor: &ActorContext,
        owner_username: &str,
        target_ns_id: u32,
    ) -> Result<Vec<u8>> {
        let snap = self.snap.load();
        let op =
            Self::build_transfer_namespace_owner_op(&snap, actor, owner_username, target_ns_id)?;
        Ok(encode_identity_op(&op))
    }

    pub fn prepare_purge_namespace(&self, ns_id: u32) -> Vec<u8> {
        encode_identity_op(&IdentityOp::PurgeNamespace { ns_id })
    }

    pub fn transfer_namespace_owner(
        &self,
        actor: &ActorContext,
        owner_username: &str,
        target_ns_id: u32,
    ) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op =
            Self::build_transfer_namespace_owner_op(&snap, actor, owner_username, target_ns_id)?;
        drop(snap);
        self.commit_locked(op)
    }

    pub fn purge_namespace(&self, ns_id: u32) -> Result<u64> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.commit_locked(IdentityOp::PurgeNamespace { ns_id })
    }

    pub fn prepare_create_user(
        &self,
        actor: &ActorContext,
        username: &str,
        password: &str,
        role_id: RoleId,
    ) -> Result<(UserId, Vec<u8>)> {
        let scram = derive_scram_record(password, DEFAULT_SCRAM_ITERATIONS)?;
        let snap = self.snap.load();
        let op = Self::build_create_user_op(&snap, actor, username, scram, role_id)?;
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

    pub fn create_user(
        &self,
        actor: &ActorContext,
        username: &str,
        password: &str,
        role_id: RoleId,
    ) -> Result<(UserId, u64)> {
        let scram = derive_scram_record(password, DEFAULT_SCRAM_ITERATIONS)?;
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snap.load();
        let op = Self::build_create_user_op(&snap, actor, username, scram, role_id)?;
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
}
