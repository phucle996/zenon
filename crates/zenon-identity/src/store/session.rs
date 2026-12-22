use zenon_core::{Result, ZenonError};

use crate::auth::ScramCredentialRecord;
use crate::types::{ActorContext, PermMask, RoleId, SessionIdentityCache, UserId};

use super::IdentitySnapshot;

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
    if let Some(tid) = table_id
        && let Some(tmask) = snap.table_mask(cache.role_id, cache.tenant_id, tid)
        && ((cache.base_mask | tmask) & snap.ns_owner_ceiling(cache.tenant_id))
            .contains_all(required)
    {
        return Ok(());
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
        if self.is_ns_suspended(user.tenant_id) {
            return Err(ZenonError::AuthFailed("namespace suspended".into()));
        }
        let role = self
            .role_slot(user.role_id, user.tenant_id)
            .ok_or_else(|| ZenonError::AuthFailed("role revoked".into()))?;
        let clamped_mask = role.base_mask & self.ns_owner_ceiling(user.tenant_id);
        Ok(SessionIdentityCache {
            user_id: user.user_id,
            tenant_id: user.tenant_id,
            role_id: role.role_id,
            role_level: role.role_level,
            _pad: 0,
            cached_epoch: self.epoch,
            base_mask: clamped_mask,
        })
    }

    pub fn refresh_session_for_namespace(
        &self,
        user_id: UserId,
        ns_id: u32,
    ) -> Result<SessionIdentityCache> {
        let user = self
            .user_slot(user_id)
            .ok_or_else(|| ZenonError::AuthFailed("user session revoked".into()))?;
        if user.tenant_id != ns_id {
            return Err(ZenonError::AuthFailed("namespace binding revoked".into()));
        }
        if self.is_ns_suspended(ns_id) {
            return Err(ZenonError::AuthFailed("namespace suspended".into()));
        }
        let role = self
            .role_slot(user.role_id, ns_id)
            .ok_or_else(|| ZenonError::AuthFailed("role revoked".into()))?;
        let clamped_mask = role.base_mask & self.ns_owner_ceiling(ns_id);
        Ok(SessionIdentityCache {
            user_id,
            tenant_id: ns_id,
            role_id: role.role_id,
            role_level: role.role_level,
            _pad: 0,
            cached_epoch: self.epoch,
            base_mask: clamped_mask,
        })
    }

    pub fn authenticate_user_in_ns(
        &self,
        ns_id: u32,
        username: &str,
    ) -> Option<(UserId, u32, RoleId, u16, PermMask, &ScramCredentialRecord)> {
        if self.is_ns_suspended(ns_id) {
            return None;
        }
        let &user_id = self.username_to_id.get(&(ns_id, username.to_owned()))?;
        let user = self.user_slot(user_id)?;
        if user.tenant_id != ns_id {
            return None;
        }
        let role = self.role_slot(user.role_id, ns_id)?;
        let clamped_mask = role.base_mask & self.ns_owner_ceiling(ns_id);
        Some((
            user.user_id,
            user.tenant_id,
            role.role_id,
            role.role_level,
            clamped_mask,
            &user.scram,
        ))
    }

    pub(super) fn resolve_live_actor(&self, actor: &ActorContext) -> Result<ActorContext> {
        let user = self
            .user_slot(actor.user_id)
            .ok_or_else(|| ZenonError::AuthFailed("actor user inactive".into()))?;
        if user.tenant_id != actor.tenant_id {
            return Err(ZenonError::AuthFailed(
                "actor namespace binding inactive".into(),
            ));
        }
        if self.is_ns_suspended(actor.tenant_id) {
            return Err(ZenonError::AuthFailed("namespace suspended".into()));
        }
        let role = self
            .role_slot(user.role_id, actor.tenant_id)
            .ok_or_else(|| ZenonError::AuthFailed("actor role inactive".into()))?;
        let clamped_mask = role.base_mask & self.ns_owner_ceiling(actor.tenant_id);
        Ok(ActorContext {
            user_id: user.user_id,
            tenant_id: actor.tenant_id,
            role_id: role.role_id,
            role_level: role.role_level,
            _pad: 0,
            base_mask: clamped_mask,
        })
    }
}
