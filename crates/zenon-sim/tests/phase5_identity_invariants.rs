use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use zenon_core::ZenonError;
use zenon_identity::{
    ActorContext, IdentityEngine, IdentitySnapshot, PermMask, ROOT_LEVEL, ROOT_ROLE_ID,
    ROOT_USER_ID, RoleId, SessionIdentityCache, UserId, check_base_perm_fast, check_perm_fast,
    decode_identity_op, decode_snapshot_bin, encode_snapshot_bin, verify_password_direct,
};
use zenon_pool::{
    PoolConfig, PoolMode, PoolableResource, TargetRole, ZenonPoolKey, ZenonPoolManager,
};
use zenon_sim::SimRng;

const PERM_BITS: [PermMask; 14] = [
    PermMask::SELECT,
    PermMask::INSERT,
    PermMask::UPDATE,
    PermMask::DELETE,
    PermMask::EXPLAIN,
    PermMask::CREATE_TABLE,
    PermMask::DROP_TABLE,
    PermMask::CREATE_USER,
    PermMask::DROP_USER,
    PermMask::CREATE_ROLE,
    PermMask::DROP_ROLE,
    PermMask::GRANT_PERM,
    PermMask::REVOKE_PERM,
    PermMask::RESET_PASSWORD,
];

const TABLE_IDS: [u32; 3] = [10, 20, 30];

#[derive(Debug)]
struct PoolConn {
    healthy: AtomicBool,
    tx_clean: AtomicBool,
    closed: Arc<AtomicBool>,
    close_count: Arc<AtomicU32>,
    created_ms: u64,
    last_used_ms: u64,
}

impl PoolConn {
    fn new(now_ms: u64) -> (Self, Arc<AtomicBool>, Arc<AtomicU32>) {
        let closed = Arc::new(AtomicBool::new(false));
        let close_count = Arc::new(AtomicU32::new(0));
        (
            Self {
                healthy: AtomicBool::new(true),
                tx_clean: AtomicBool::new(true),
                closed: Arc::clone(&closed),
                close_count: Arc::clone(&close_count),
                created_ms: now_ms,
                last_used_ms: now_ms,
            },
            closed,
            close_count,
        )
    }
}

impl PoolableResource for PoolConn {
    fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Acquire) && !self.closed.load(Ordering::Acquire)
    }

    fn is_tx_clean(&self) -> bool {
        self.tx_clean.load(Ordering::Acquire)
    }

    fn reset_session(&mut self) -> bool {
        self.is_healthy()
    }

    fn close(&mut self) {
        self.healthy.store(false, Ordering::Release);
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.close_count.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn created_at_ms(&self) -> u64 {
        self.created_ms
    }

    fn last_used_at_ms(&self) -> u64 {
        self.last_used_ms
    }

    fn touch_at_ms(&mut self, now_ms: u64) {
        self.last_used_ms = now_ms;
    }
}

#[derive(Clone, Copy)]
struct TrackedRole {
    role_id: RoleId,
    tenant_id: u32,
    is_tenant: bool,
    level: u16,
    active: bool,
}

#[derive(Clone)]
struct TrackedUser {
    user_id: UserId,
    tenant_id: u32,
    role_id: RoleId,
    active: bool,
    password: String,
}

fn rand_perm_mask(rng: &mut SimRng) -> PermMask {
    let mut mask = PermMask::NONE;
    let count = 1 + rng.range(6);
    for _ in 0..count {
        mask |= PERM_BITS[rng.range(PERM_BITS.len())];
    }
    mask
}

fn expected_visible(actor: &ActorContext, target: &TrackedRole) -> bool {
    if !target.active {
        return false;
    }
    if target.level >= actor.role_level {
        return false;
    }
    if actor.role_id.is_global() {
        return true;
    }
    target.is_tenant && target.tenant_id == actor.tenant_id
}

fn assert_root_indestructible(eng: &IdentityEngine, actors: &[ActorContext]) {
    let snap = eng.snapshot();
    let root_role = snap.role_slot(ROOT_ROLE_ID, 0).expect("root role active");
    assert_eq!(root_role.role_level, ROOT_LEVEL);
    assert_eq!(root_role.base_mask, PermMask::ALL);
    assert_eq!(root_role.tenant_id, 0);
    assert!(root_role.role_id.is_global());

    let root_user = snap.user_slot(ROOT_USER_ID).expect("root user active");
    assert_eq!(root_user.role_id, ROOT_ROLE_ID);
    assert_eq!(root_user.tenant_id, 0);

    let mut checked_non_root_reset = false;
    for actor in actors {
        let is_root = actor.role_id == ROOT_ROLE_ID;
        let expected_err = |r: Result<u64, ZenonError>| {
            if is_root {
                assert!(matches!(r, Err(ZenonError::AuthFailed(_))));
            } else {
                assert!(matches!(r, Err(ZenonError::NotFound(_))));
            }
        };
        if actor.base_mask.contains_all(PermMask::DROP_ROLE) {
            expected_err(eng.drop_role(actor, ROOT_ROLE_ID, 0));
        }
        if actor.base_mask.contains_all(PermMask::REVOKE_PERM) {
            expected_err(eng.revoke_perm(actor, ROOT_ROLE_ID, 0, None, PermMask::SELECT));
        }
        if actor.base_mask.contains_all(PermMask::DROP_USER) {
            expected_err(eng.drop_user(actor, ROOT_USER_ID));
        }
        if actor.base_mask.contains_all(PermMask::RESET_PASSWORD)
            && (is_root || !checked_non_root_reset)
        {
            expected_err(eng.reset_password(actor, ROOT_USER_ID, "pwned_root_pw"));
            if !is_root {
                checked_non_root_reset = true;
            }
        }
        if actor.base_mask.contains_all(PermMask::CREATE_ROLE) {
            assert!(matches!(
                eng.create_role(
                    actor,
                    "clone_root_attempt",
                    false,
                    0,
                    Some(ROOT_LEVEL),
                    PermMask::ALL
                ),
                Err(ZenonError::AuthFailed(_))
            ));
        }
    }
}

fn assert_no_plaintext_secrets(bytes: &[u8], secrets: &[String]) {
    for secret in secrets {
        let needle = secret.as_bytes();
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle),
            "plaintext password leaked in binary payload"
        );
    }
}

fn assert_visibility_invariants(
    eng: &IdentityEngine,
    snap: &IdentitySnapshot,
    roles: &[TrackedRole],
    users: &[TrackedUser],
) {
    let mut active_actors = Vec::new();
    for u in users.iter().filter(|u| u.active) {
        let cache = snap.refresh_session(u.user_id).unwrap();
        let actor = cache.to_actor();
        if actor.role_id != ROOT_ROLE_ID {
            assert!(actor.role_level < ROOT_LEVEL);
        }
        active_actors.push(actor);
    }

    for actor in &active_actors {
        let listed_roles = eng.list_visible_roles(actor).unwrap();
        let listed_role_set: BTreeSet<(u32, RoleId)> = listed_roles
            .iter()
            .map(|r| (r.tenant_id, r.role_id))
            .collect();

        for target in roles {
            let norm_t = if target.is_tenant {
                target.tenant_id
            } else {
                0
            };
            let should_see = expected_visible(actor, target);
            assert_eq!(
                listed_role_set.contains(&(norm_t, target.role_id)),
                should_see
            );
            let direct = eng.get_visible_role(actor, target.role_id, norm_t);
            if should_see {
                let got = direct.unwrap();
                assert_eq!(got.role_id, target.role_id);
                assert_eq!(got.tenant_id, norm_t);
            } else {
                assert!(matches!(direct, Err(ZenonError::NotFound(_))));
            }
            if target.active && target.level == actor.role_level {
                assert!(!should_see);
                assert!(matches!(
                    eng.get_visible_role(actor, target.role_id, norm_t),
                    Err(ZenonError::NotFound(_))
                ));
            }
            if target.active
                && actor.role_id.is_tenant()
                && (!target.is_tenant || target.tenant_id != actor.tenant_id)
            {
                assert!(!should_see);
            }
        }

        let listed_users = eng.list_visible_users(actor).unwrap();
        let listed_user_set: BTreeSet<UserId> = listed_users.iter().map(|u| u.user_id).collect();
        for target_u in users {
            let target_role = roles
                .iter()
                .find(|r| {
                    r.role_id == target_u.role_id
                        && (!r.is_tenant || r.tenant_id == target_u.tenant_id)
                })
                .unwrap();
            let should_see = target_u.active && expected_visible(actor, target_role);
            assert_eq!(listed_user_set.contains(&target_u.user_id), should_see);
            let direct = eng.get_visible_user(actor, target_u.user_id);
            if should_see {
                assert_eq!(direct.unwrap().user_id, target_u.user_id);
            } else {
                assert!(matches!(direct, Err(ZenonError::NotFound(_))));
            }
        }
    }

    for r in roles.iter().filter(|r| r.active) {
        if r.role_id != ROOT_ROLE_ID {
            assert!(r.level < ROOT_LEVEL);
        }
    }
}

fn verify_pool_epoch_drain(
    pool: &ZenonPoolManager<PoolConn>,
    new_epoch: u64,
    affected_tenant: Option<u32>,
    now_ms: u64,
) {
    let mut conns: BTreeMap<u32, (ZenonPoolKey, Arc<AtomicBool>, Arc<AtomicU32>)> = BTreeMap::new();
    for tid in 0..=3u32 {
        let key = ZenonPoolKey::new(1, 0, TargetRole::Leader, PoolMode::Transaction, tid, 1, 1);
        let (c, closed, close_cnt) = PoolConn::new(now_ms);
        assert!(pool.prewarm_to_lane(0, key, c));
        conns.insert(tid, (key, closed, close_cnt));
    }

    let drained = pool.on_identity_epoch_change(new_epoch, affected_tenant);
    assert_eq!(pool.identity_epoch(), new_epoch);
    assert_eq!(pool.on_identity_epoch_change(new_epoch, affected_tenant), 0);

    match affected_tenant {
        Some(target_tid) => {
            assert!(drained >= 1);
            let (t_key, t_closed, t_cnt) = &conns[&target_tid];
            assert!(t_closed.load(Ordering::Acquire));
            assert_eq!(t_cnt.load(Ordering::Acquire), 1);
            assert_eq!(pool.core().idle_for_key(0, t_key), 0);
            assert!(pool.acquire_tx(0, t_key, now_ms + 1).unwrap().is_none());

            for (&tid, (k, closed, _)) in &conns {
                if tid != target_tid {
                    assert!(!closed.load(Ordering::Acquire));
                    assert!(pool.core().idle_for_key(0, k) >= 1);
                }
            }
        }
        None => {
            assert!(drained >= conns.len());
            assert_eq!(pool.stats().idle_conns, 0);
            for (k, closed, cnt) in conns.values() {
                assert!(closed.load(Ordering::Acquire));
                assert_eq!(cnt.load(Ordering::Acquire), 1);
                assert_eq!(pool.core().idle_for_key(0, k), 0);
            }
        }
    }
}

#[test]
fn theorem12_strict_order_zero_escalation_and_epoch_revocation() {
    let mut total_roles_created = 0usize;
    let mut total_users_created = 0usize;
    let mut total_grants = 0usize;
    let mut total_revokes = 0usize;
    let mut total_escalations_blocked = 0usize;
    let mut total_epoch_revocations = 0usize;
    let mut total_snapshot_roundtrips = 0usize;

    for seed in 1..=220u64 {
        let mut rng = SimRng::new(seed ^ 0x5A05_1D12);
        let root_pw = format!("RootSecret_s{seed}_!");
        let eng = IdentityEngine::new_with_root(&root_pw, None).unwrap();
        let pool = ZenonPoolManager::<PoolConn>::new(2, PoolConfig::default());
        let mut now_ms = 10_000u64;

        let mut secrets = vec![root_pw];
        let mut roles = vec![TrackedRole {
            role_id: ROOT_ROLE_ID,
            tenant_id: 0,
            is_tenant: false,
            level: ROOT_LEVEL,
            active: true,
        }];
        let mut users = vec![TrackedUser {
            user_id: ROOT_USER_ID,
            tenant_id: 0,
            role_id: ROOT_ROLE_ID,
            active: true,
            password: secrets[0].clone(),
        }];
        let mut cached_sessions: BTreeMap<UserId, SessionIdentityCache> = BTreeMap::new();
        cached_sessions.insert(
            ROOT_USER_ID,
            eng.snapshot().refresh_session(ROOT_USER_ID).unwrap(),
        );

        let mut seq = 0u32;
        let steps = 14 + rng.range(8);

        for _ in 0..steps {
            seq += 1;
            now_ms += 10;

            let snap_before = eng.snapshot();
            let epoch_before = snap_before.epoch;
            let active_users: Vec<usize> = users
                .iter()
                .enumerate()
                .filter(|(_, u)| u.active)
                .map(|(i, _)| i)
                .collect();
            let actor_u_idx = active_users[rng.range(active_users.len())];
            let actor_uid = users[actor_u_idx].user_id;
            let actor_cache = snap_before.refresh_session(actor_uid).unwrap();
            let actor = actor_cache.to_actor();

            let op_kind = rng.range(100);
            let mut mutated_scope: Option<Option<u32>> = None;

            if op_kind < 30 {
                let is_tenant = if actor.role_id.is_tenant() {
                    rng.range(100) < 80
                } else {
                    rng.range(100) < 60
                };
                let tenant_id = if is_tenant {
                    if actor.role_id.is_tenant() && rng.range(100) < 80 {
                        actor.tenant_id
                    } else {
                        1 + rng.range(3) as u32
                    }
                } else {
                    0
                };
                let req_level = match rng.range(5) {
                    0 => None,
                    1 => Some(actor.role_level),
                    2 => Some(ROOT_LEVEL),
                    3 => Some(actor.role_level.saturating_sub(1)),
                    _ => Some(rng.range(128) as u16),
                };
                let want_mask = if rng.range(100) < 65 {
                    actor.base_mask & rand_perm_mask(&mut rng)
                } else {
                    rand_perm_mask(&mut rng)
                };
                let name = format!("r_{seed}_{seq}");

                let res =
                    eng.create_role(&actor, &name, is_tenant, tenant_id, req_level, want_mask);
                let rank_ok =
                    actor.role_level > 0 && req_level.is_none_or(|lvl| lvl < actor.role_level);
                let scope_ok =
                    !actor.role_id.is_tenant() || (is_tenant && tenant_id == actor.tenant_id);
                let mask_ok = want_mask.is_subset_of(actor.base_mask);
                let perm_ok = actor.base_mask.contains_all(PermMask::CREATE_ROLE);

                match res {
                    Ok((rid, new_ep)) => {
                        assert!(perm_ok && rank_ok && scope_ok && mask_ok);
                        assert_eq!(new_ep, epoch_before + 1);
                        let new_snap = eng.snapshot();
                        let norm_t = if is_tenant { tenant_id } else { 0 };
                        let slot = new_snap.role_slot(rid, norm_t).unwrap();
                        assert!(slot.role_level < actor.role_level);
                        assert!(slot.role_level < ROOT_LEVEL);
                        assert!(slot.base_mask.is_subset_of(actor.base_mask));
                        roles.push(TrackedRole {
                            role_id: rid,
                            tenant_id: norm_t,
                            is_tenant,
                            level: slot.role_level,
                            active: true,
                        });
                        total_roles_created += 1;
                        mutated_scope = Some(if is_tenant { Some(norm_t) } else { None });
                    }
                    Err(e) => {
                        assert!(
                            !(perm_ok && rank_ok && scope_ok && mask_ok),
                            "unexpected err: {e}"
                        );
                        assert_eq!(eng.epoch(), epoch_before);
                        total_escalations_blocked += 1;
                    }
                }
            } else if op_kind < 50 {
                let target_r = roles[rng.range(roles.len())];
                let username = format!("u_{seed}_{seq}");
                let pw = format!("UserPass_{seed}_{seq}_X!");
                let target_tid = if target_r.is_tenant {
                    target_r.tenant_id
                } else if actor.role_id.is_tenant() && rng.range(2) == 0 {
                    actor.tenant_id
                } else {
                    0
                };

                if rng.range(3) == 0 {
                    let prep = eng.prepare_create_user(
                        &actor,
                        &username,
                        &pw,
                        target_r.role_id,
                        target_tid,
                    );
                    if let Ok((uid, op_bytes)) = prep {
                        assert_no_plaintext_secrets(&op_bytes, std::slice::from_ref(&pw));
                        assert!(decode_identity_op(&op_bytes).is_ok());
                        let new_ep = eng.apply_replicated_op(&op_bytes).unwrap();
                        assert_eq!(new_ep, epoch_before + 1);
                        assert!(expected_visible(&actor, &target_r));
                        secrets.push(pw.clone());
                        users.push(TrackedUser {
                            user_id: uid,
                            tenant_id: target_tid,
                            role_id: target_r.role_id,
                            active: true,
                            password: pw,
                        });
                        cached_sessions.insert(uid, eng.snapshot().refresh_session(uid).unwrap());
                        total_users_created += 1;
                        mutated_scope = Some(if target_r.is_tenant {
                            Some(target_r.tenant_id)
                        } else {
                            None
                        });
                    } else {
                        assert_eq!(eng.epoch(), epoch_before);
                        total_escalations_blocked += 1;
                    }
                } else {
                    let res = eng.create_user(&actor, &username, &pw, target_r.role_id, target_tid);
                    let can_see = expected_visible(&actor, &target_r);
                    let scope_ok = !actor.role_id.is_tenant() || target_tid == actor.tenant_id;
                    let perm_ok = actor.base_mask.contains_all(PermMask::CREATE_USER);
                    match res {
                        Ok((uid, new_ep)) => {
                            assert!(perm_ok && scope_ok && can_see);
                            assert_eq!(new_ep, epoch_before + 1);
                            secrets.push(pw.clone());
                            users.push(TrackedUser {
                                user_id: uid,
                                tenant_id: target_tid,
                                role_id: target_r.role_id,
                                active: true,
                                password: pw,
                            });
                            cached_sessions
                                .insert(uid, eng.snapshot().refresh_session(uid).unwrap());
                            total_users_created += 1;
                            mutated_scope = Some(if target_r.is_tenant {
                                Some(target_r.tenant_id)
                            } else {
                                None
                            });
                        }
                        Err(_) => {
                            assert!(!(perm_ok && scope_ok && can_see));
                            assert_eq!(eng.epoch(), epoch_before);
                            total_escalations_blocked += 1;
                        }
                    }
                }
            } else if op_kind < 68 {
                let target_r = roles[rng.range(roles.len())];
                let table_id = if rng.range(2) == 0 {
                    None
                } else {
                    Some(TABLE_IDS[rng.range(TABLE_IDS.len())])
                };
                let actor_eff = snap_before
                    .effective_mask(actor.role_id, actor.tenant_id, table_id)
                    .unwrap();
                let grant_mask = if rng.range(100) < 60 {
                    actor_eff & rand_perm_mask(&mut rng)
                } else {
                    rand_perm_mask(&mut rng)
                };

                let res = eng.grant_perm(
                    &actor,
                    target_r.role_id,
                    target_r.tenant_id,
                    table_id,
                    grant_mask,
                );
                let can_see = expected_visible(&actor, &target_r);
                let perm_ok = actor.base_mask.contains_all(PermMask::GRANT_PERM);
                let subset_ok = grant_mask.is_subset_of(actor_eff);

                match res {
                    Ok(new_ep) => {
                        assert!(perm_ok && can_see && subset_ok);
                        assert_eq!(new_ep, epoch_before + 1);
                        let after_eff = eng
                            .snapshot()
                            .effective_mask(target_r.role_id, target_r.tenant_id, table_id)
                            .unwrap();
                        assert!(after_eff.contains_all(grant_mask));
                        total_grants += 1;
                        mutated_scope = Some(if target_r.is_tenant {
                            Some(target_r.tenant_id)
                        } else {
                            None
                        });
                    }
                    Err(err) => {
                        if perm_ok && !can_see {
                            assert!(matches!(err, ZenonError::NotFound(_)));
                        }
                        assert!(!(perm_ok && can_see && subset_ok));
                        assert_eq!(eng.epoch(), epoch_before);
                        total_escalations_blocked += 1;
                    }
                }
            } else if op_kind < 80 {
                let target_r = roles[rng.range(roles.len())];
                let table_id = if rng.range(2) == 0 {
                    None
                } else {
                    Some(TABLE_IDS[rng.range(TABLE_IDS.len())])
                };
                let rev_mask = rand_perm_mask(&mut rng);
                let before_eff =
                    snap_before.effective_mask(target_r.role_id, target_r.tenant_id, table_id);
                let res = eng.revoke_perm(
                    &actor,
                    target_r.role_id,
                    target_r.tenant_id,
                    table_id,
                    rev_mask,
                );
                match res {
                    Ok(new_ep) => {
                        assert_ne!(target_r.role_id, ROOT_ROLE_ID);
                        assert!(expected_visible(&actor, &target_r));
                        assert_eq!(new_ep, epoch_before + 1);
                        let after_eff = eng
                            .snapshot()
                            .effective_mask(target_r.role_id, target_r.tenant_id, table_id)
                            .unwrap();
                        assert!(after_eff.is_subset_of(before_eff.unwrap()));
                        total_revokes += 1;
                        mutated_scope = Some(if target_r.is_tenant {
                            Some(target_r.tenant_id)
                        } else {
                            None
                        });
                    }
                    Err(_) => {
                        assert_eq!(eng.epoch(), epoch_before);
                        total_escalations_blocked += 1;
                    }
                }
            } else if op_kind < 88 {
                let target_u_idx = rng.range(users.len());
                let target_u = users[target_u_idx].clone();
                let new_pw = format!("ResetPw_{seed}_{seq}_Z!");
                let res = eng.prepare_reset_password(&actor, target_u.user_id, &new_pw);
                match res {
                    Ok(op_bytes) => {
                        assert_ne!(target_u.user_id, ROOT_USER_ID);
                        assert_no_plaintext_secrets(&op_bytes, std::slice::from_ref(&new_pw));
                        let new_ep = eng.apply_replicated_op(&op_bytes).unwrap();
                        assert_eq!(new_ep, epoch_before + 1);
                        let scram = eng.snapshot().user_slot(target_u.user_id).unwrap().scram;
                        assert!(verify_password_direct(&new_pw, &scram));
                        secrets.push(new_pw.clone());
                        users[target_u_idx].password = new_pw;
                        mutated_scope = Some(if target_u.role_id.is_tenant() {
                            Some(target_u.tenant_id)
                        } else {
                            None
                        });
                    }
                    Err(_) => {
                        assert_eq!(eng.epoch(), epoch_before);
                        total_escalations_blocked += 1;
                    }
                }
            } else if op_kind < 94 {
                let target_u_idx = rng.range(users.len());
                let target_u = users[target_u_idx].clone();
                let res = eng.drop_user(&actor, target_u.user_id);
                match res {
                    Ok(new_ep) => {
                        assert_ne!(target_u.user_id, ROOT_USER_ID);
                        assert_eq!(new_ep, epoch_before + 1);
                        users[target_u_idx].active = false;
                        assert!(eng.snapshot().refresh_session(target_u.user_id).is_err());
                        mutated_scope = Some(if target_u.role_id.is_tenant() {
                            Some(target_u.tenant_id)
                        } else {
                            None
                        });
                    }
                    Err(_) => {
                        assert_eq!(eng.epoch(), epoch_before);
                        total_escalations_blocked += 1;
                    }
                }
            } else {
                let target_r_idx = rng.range(roles.len());
                let target_r = roles[target_r_idx];
                let res = eng.drop_role(&actor, target_r.role_id, target_r.tenant_id);
                match res {
                    Ok(new_ep) => {
                        assert_ne!(target_r.role_id, ROOT_ROLE_ID);
                        assert_eq!(new_ep, epoch_before + 1);
                        roles[target_r_idx].active = false;
                        mutated_scope = Some(if target_r.is_tenant {
                            Some(target_r.tenant_id)
                        } else {
                            None
                        });
                    }
                    Err(_) => {
                        assert_eq!(eng.epoch(), epoch_before);
                        total_escalations_blocked += 1;
                    }
                }
            }

            if let Some(affected_tenant) = mutated_scope {
                let new_snap = eng.snapshot();
                assert_eq!(new_snap.epoch, epoch_before + 1);
                for (&uid, stale_cache) in &cached_sessions {
                    if stale_cache.cached_epoch < new_snap.epoch {
                        assert!(!check_base_perm_fast(
                            stale_cache,
                            new_snap.epoch,
                            PermMask::NONE
                        ));
                        assert!(matches!(
                            check_perm_fast(stale_cache, &new_snap, PermMask::NONE, None),
                            Err(ZenonError::AuthFailed(_))
                        ));
                        total_epoch_revocations += 1;
                    }
                    if let Ok(fresh) = new_snap.refresh_session(uid) {
                        assert_eq!(fresh.cached_epoch, new_snap.epoch);
                        assert!(check_base_perm_fast(&fresh, new_snap.epoch, PermMask::NONE));
                    }
                }
                for u in users.iter().filter(|u| u.active) {
                    cached_sessions.insert(u.user_id, new_snap.refresh_session(u.user_id).unwrap());
                }
                verify_pool_epoch_drain(&pool, new_snap.epoch, affected_tenant, now_ms);
            }

            if actor.role_id != ROOT_ROLE_ID {
                let forged = ActorContext {
                    user_id: actor.user_id,
                    tenant_id: 0,
                    role_id: ROOT_ROLE_ID,
                    role_level: ROOT_LEVEL,
                    _pad: 0,
                    base_mask: PermMask::ALL,
                };
                assert!(matches!(
                    eng.create_role(
                        &forged,
                        "forged_esc",
                        false,
                        0,
                        Some(ROOT_LEVEL - 1),
                        PermMask::ALL
                    ),
                    Err(ZenonError::AuthFailed(_))
                ));
                assert!(matches!(
                    eng.drop_user(&forged, ROOT_USER_ID),
                    Err(ZenonError::AuthFailed(_) | ZenonError::NotFound(_))
                ));
            }
        }

        let final_snap = eng.snapshot();
        assert_visibility_invariants(&eng, &final_snap, &roles, &users);

        let active_actors: Vec<ActorContext> = users
            .iter()
            .filter(|u| u.active)
            .map(|u| final_snap.refresh_session(u.user_id).unwrap().to_actor())
            .collect();
        assert_root_indestructible(&eng, &active_actors);

        let bin = encode_snapshot_bin(&final_snap);
        assert_no_plaintext_secrets(&bin, &secrets);
        let decoded = decode_snapshot_bin(&bin).unwrap();
        assert_eq!(decoded.epoch, final_snap.epoch);
        for r in roles.iter().filter(|r| r.active) {
            let orig = final_snap.role_slot(r.role_id, r.tenant_id).unwrap();
            let dec = decoded.role_slot(r.role_id, r.tenant_id).unwrap();
            assert_eq!(orig, dec);
            for &tid in &TABLE_IDS {
                assert_eq!(
                    final_snap.effective_mask(r.role_id, r.tenant_id, Some(tid)),
                    decoded.effective_mask(r.role_id, r.tenant_id, Some(tid))
                );
            }
        }
        for u in users.iter().filter(|u| u.active) {
            let orig_u = final_snap.user_slot(u.user_id).unwrap();
            let dec_u = decoded.user_slot(u.user_id).unwrap();
            assert_eq!(orig_u.scram, dec_u.scram);
            if seed % 4 == 0 {
                assert!(verify_password_direct(&u.password, &dec_u.scram));
            }
        }

        let mut tampered = bin;
        let flip_idx = rng.range(tampered.len());
        tampered[flip_idx] ^= 0x01;
        assert!(matches!(
            decode_snapshot_bin(&tampered),
            Err(ZenonError::Corruption(_))
        ));
        total_snapshot_roundtrips += 1;
    }

    assert!(total_roles_created >= 300);
    assert!(total_users_created >= 150);
    assert!(total_grants >= 100);
    assert!(total_revokes >= 50);
    assert!(total_escalations_blocked >= 500);
    assert!(total_epoch_revocations >= 500);
    assert_eq!(total_snapshot_roundtrips, 220);
}
