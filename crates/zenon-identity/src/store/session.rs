use zenon_core::{Result, ZenonError};

use crate::auth::ScramCredentialRecord;
use crate::types::{ActorContext, PermMask, RoleId, SessionIdentityCache, UserId};

use super::users::resolve_ns_binding_binary_search_asm;
use super::{IdentitySnapshot, normalize_role_tenant};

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

    pub(super) fn resolve_live_actor(&self, actor: &ActorContext) -> Result<ActorContext> {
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
}
