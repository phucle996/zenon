use zenon_core::{Result, ZenonError};

use crate::auth::{DEFAULT_SCRAM_ITERATIONS, ScramCredentialRecord, derive_scram_record};
use crate::codec::{IdentityOp, encode_identity_op};
use crate::types::{ActorContext, PermMask, RoleId, SessionIdentityCache, UserId, UserNsBinding};

use super::{
    IdentityEngine, IdentitySnapshot, VisibleUserSummary, is_target_role_visible,
    normalize_role_tenant, validate_identifier,
};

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

impl IdentitySnapshot {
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

    #[inline]
    pub fn resolve_user_id(&self, username: &str) -> Option<UserId> {
        self.username_to_id.get(username).copied()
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

    pub(super) fn upsert_ns_binding(
        &mut self,
        user_id: UserId,
        ns_id: u32,
        role_id: RoleId,
    ) -> bool {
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
