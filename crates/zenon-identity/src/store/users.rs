use zenon_core::{Result, ZenonError};

use crate::auth::{DEFAULT_SCRAM_ITERATIONS, ScramCredentialRecord, derive_scram_record};
use crate::codec::{IdentityOp, encode_identity_op};
use crate::context::{ActorContext, SessionIdentityCache};
use crate::perm::{PermMask, RoleId, UserId};

use super::{
    IdentityEngine, IdentitySnapshot, NsNameRef, VisibleUserSummary, is_target_role_visible,
    validate_identifier,
};

impl IdentitySnapshot {
    pub fn resolve_session_for_namespace(
        &self,
        user_id: UserId,
        target_ns_id: u32,
    ) -> Result<SessionIdentityCache> {
        self.resolve_session_checked(user_id, Some(target_ns_id), true)
    }

    #[inline]
    pub fn can_access_system(&self, user_id: UserId) -> bool {
        self.user_slot(user_id).is_some_and(|u| u.tenant_id == 0)
    }

    #[inline]
    pub fn resolve_user_id_in_ns(&self, ns_id: u32, username: &str) -> Option<UserId> {
        self.username_to_id
            .get(&NsNameRef(ns_id, username))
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
        let Some(ns) = self.namespaces.get(&actor.tenant_id) else {
            return out;
        };
        for user in self.users.iter().flatten() {
            if user.active == 0 || user.tenant_id != actor.tenant_id {
                continue;
            }
            let Some(role) = ns.role_slot(user.role_id) else {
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
    ) -> Result<(UserId, IdentityOp)> {
        let live = snap.resolve_live_actor(actor)?;
        if !live.base_mask.contains_all(PermMask::CREATE_USER) {
            return Err(ZenonError::AuthFailed(
                "missing CREATE_USER permission".into(),
            ));
        }
        validate_identifier(username, "username")?;
        if snap
            .username_to_id
            .contains_key(&NsNameRef(live.tenant_id, username))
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
        let user_id = UserId(snap.next_user_id);
        Ok((
            user_id,
            IdentityOp::CreateUser {
                user_id,
                tenant_id: live.tenant_id,
                role_id,
                username: username.to_owned(),
                scram,
            },
        ))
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

    pub fn prepare_create_user(
        &self,
        actor: &ActorContext,
        username: &str,
        password: &str,
        role_id: RoleId,
    ) -> Result<(UserId, Vec<u8>)> {
        let scram = derive_scram_record(password, DEFAULT_SCRAM_ITERATIONS)?;
        let snap = self.snap.load();
        let (user_id, op) = Self::build_create_user_op(&snap, actor, username, scram, role_id)?;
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
        let (user_id, op) = Self::build_create_user_op(&snap, actor, username, scram, role_id)?;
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
