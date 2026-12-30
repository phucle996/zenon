use zenon_core::{Result, ZenonError};

use crate::auth::ScramCredentialRecord;
use crate::context::{ActorContext, SessionIdentityCache};
use crate::perm::{PermMask, RoleId, UserId};

use super::{IdentitySnapshot, NsNameRef};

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

#[cold]
#[inline(never)]
fn err_epoch_mismatch() -> Result<()> {
    Err(ZenonError::AuthFailed("identity epoch mismatch".into()))
}

#[cold]
#[inline(never)]
fn check_table_perm_cold(
    cache: &SessionIdentityCache,
    snap: &IdentitySnapshot,
    required: PermMask,
    table_id: Option<u32>,
) -> Result<()> {
    if let Some(tid) = table_id
        && let Some(tmask) = snap.table_mask(cache.role_id, cache.tenant_id, tid)
        && ((cache.base_mask | tmask) & snap.ns_owner_ceiling(cache.tenant_id))
            .contains_all(required)
    {
        return Ok(());
    }
    Err(ZenonError::AuthFailed("permission denied".into()))
}

#[inline(always)]
pub fn check_perm_fast(
    cache: &SessionIdentityCache,
    snap: &IdentitySnapshot,
    required: PermMask,
    table_id: Option<u32>,
) -> Result<()> {
    if cache.cached_epoch != snap.epoch {
        return err_epoch_mismatch();
    }
    if cache.base_mask.contains_all(required) {
        return Ok(());
    }
    check_table_perm_cold(cache, snap, required, table_id)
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
    #[inline]
    pub(super) fn resolve_session_checked(
        &self,
        user_id: UserId,
        expected_ns: Option<u32>,
        not_found_on_missing: bool,
    ) -> Result<SessionIdentityCache> {
        let missing = |auth_msg: &'static str| {
            if not_found_on_missing {
                ZenonError::NotFound("namespace not found".into())
            } else {
                ZenonError::AuthFailed(auth_msg.into())
            }
        };
        let user = self
            .user_slot(user_id)
            .ok_or_else(|| missing("user session revoked"))?;
        let ns_id = match expected_ns {
            Some(ns) if user.tenant_id != ns => return Err(missing("namespace binding revoked")),
            Some(ns) => ns,
            None => user.tenant_id,
        };
        let ns = self
            .namespaces
            .get(&ns_id)
            .ok_or_else(|| missing("role revoked"))?;
        if ns.is_suspended(ns_id) {
            return Err(ZenonError::AuthFailed("namespace suspended".into()));
        }
        let role = ns
            .role_slot(user.role_id)
            .ok_or_else(|| missing("role revoked"))?;
        Ok(SessionIdentityCache {
            user_id: user.user_id,
            tenant_id: ns_id,
            role_id: role.role_id,
            role_level: role.role_level,
            _pad: 0,
            cached_epoch: self.epoch,
            base_mask: role.base_mask & ns.owner_ceiling(ns_id),
        })
    }

    pub fn refresh_session(&self, user_id: UserId) -> Result<SessionIdentityCache> {
        self.resolve_session_checked(user_id, None, false)
    }

    pub fn refresh_session_for_namespace(
        &self,
        user_id: UserId,
        ns_id: u32,
    ) -> Result<SessionIdentityCache> {
        self.resolve_session_checked(user_id, Some(ns_id), false)
    }

    pub fn authenticate_user_in_ns(
        &self,
        ns_id: u32,
        username: &str,
    ) -> Option<(UserId, u32, RoleId, u16, PermMask, &ScramCredentialRecord)> {
        let ns = self.namespaces.get(&ns_id)?;
        if ns.is_suspended(ns_id) {
            return None;
        }
        let &user_id = self.username_to_id.get(&NsNameRef(ns_id, username))?;
        let user = self.user_slot(user_id)?;
        if user.tenant_id != ns_id {
            return None;
        }
        let role = ns.role_slot(user.role_id)?;
        let clamped_mask = role.base_mask & ns.owner_ceiling(ns_id);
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
        self.resolve_session_checked(actor.user_id, Some(actor.tenant_id), false)
            .map(|c| c.to_actor())
    }
}
