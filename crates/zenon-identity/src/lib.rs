pub mod auth;
pub mod codec;
pub mod store;
pub mod types;

pub use auth::{
    AuthRateLimiter, DEFAULT_SCRAM_ITERATIONS, ScramCredentialRecord, ct_eq_32,
    derive_scram_record, derive_scram_record_with_salt, encode_salt_base64, verify_password_direct,
};
pub use codec::{
    IDENTITY_FORMAT_VERSION, IDENTITY_MAGIC, IdentityOp, decode_identity_op, decode_snapshot_bin,
    encode_identity_op, encode_snapshot_bin, load_identity_file, save_identity_file,
};
pub use store::{
    IdentityEngine, IdentitySnapshot, RoleSlot, TablePermEntry, UserSlot, VisibleRoleSummary,
    VisibleUserSummary, check_base_perm_asm, check_base_perm_fast, check_perm_asm, check_perm_fast,
    resolve_ns_binding_binary_search_asm,
};
pub use types::{
    ActorContext, INDEX_MASK, NS_SCOPE_BIT, PermMask, ROOT_LEVEL, ROOT_ROLE_ID, ROOT_USER_ID,
    RoleId, SessionIdentityCache, TENANT_SCOPE_BIT, UserId, UserNsBinding,
    role_id_is_ns_scoped_asm,
};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::PathBuf;

    use zenon_core::ZenonError;

    use super::*;

    fn temp_identity_path(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "zenon_identity_test_{}_{tag}.bin",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn role_id_bit_packing() {
        let g = RoleId::new_global(42).unwrap();
        assert!(g.is_global());
        assert!(!g.is_tenant());
        assert_eq!(g.slot_index(), 42);
        assert_eq!(g.0, 42);

        let t = RoleId::new_namespaced(42).unwrap();
        assert!(t.is_ns_scoped());
        assert!(role_id_is_ns_scoped_asm(t));
        assert!(!role_id_is_ns_scoped_asm(g));
        assert!(t.is_tenant());
        assert!(!t.is_global());
        assert_eq!(t.slot_index(), 42);
        assert_eq!(t.0, NS_SCOPE_BIT | 42);
        assert_eq!(RoleId::new_tenant(42), Some(t));

        assert!(RoleId::new_global(0x7FFF).is_some());
        assert!(RoleId::new_tenant(0x7FFF).is_some());
        assert!(RoleId::new_global(0x8000).is_none());
        assert!(RoleId::new_tenant(0x8000).is_none());

        let m = PermMask::parse_perm_list(&[
            "select".into(),
            "CREATE_TABLE".into(),
            "grant_perm".into(),
            "BACKUP_ADMIN".into(),
            "SYSTEM_ADMIN".into(),
        ])
        .unwrap();
        assert!(m.contains_all(PermMask::SELECT | PermMask::CREATE_TABLE | PermMask::BACKUP_ADMIN));
        assert_eq!(
            PermMask::from_name("backup_admin"),
            Some(PermMask::BACKUP_ADMIN)
        );
        assert_eq!(PermMask::BACKUP_ADMIN.0, 1u64 << 41);
        assert!(!m.contains_all(PermMask::DELETE));
        assert!((PermMask::SELECT | PermMask::GRANT_PERM).is_subset_of(m));
        assert!(PermMask::from_name("NOT_A_PERM").is_none());
        assert!(PermMask::parse_perm_list(&["BOGUS".into()]).is_err());

        let cache = SessionIdentityCache::root(7);
        assert_eq!(cache.to_actor(), ActorContext::root());
        assert_eq!(cache.ns_id(), zenon_core::NamespaceId::SYSTEM);
        assert_eq!(cache.to_actor().ns_id(), zenon_core::NamespaceId::SYSTEM);
        assert_eq!(cache.cached_epoch, 7);
    }

    #[test]
    fn peer_invisibility() {
        let eng = IdentityEngine::new_with_root("root-pw", None).unwrap();
        let root = ActorContext::root();
        let admin_perms = PermMask::CREATE_ROLE
            | PermMask::DROP_ROLE
            | PermMask::CREATE_USER
            | PermMask::DROP_USER
            | PermMask::GRANT_PERM
            | PermMask::REVOKE_PERM
            | PermMask::RESET_PASSWORD
            | PermMask::SELECT;

        let (g_peer_a, _) = eng
            .create_role(&root, "g_peer_a", false, 0, Some(100), admin_perms)
            .unwrap();
        let (g_peer_b, _) = eng
            .create_role(&root, "g_peer_b", false, 0, Some(100), admin_perms)
            .unwrap();
        let (g_sub, _) = eng
            .create_role(&root, "g_sub", false, 0, Some(50), PermMask::SELECT)
            .unwrap();

        let (u_ga, _) = eng.create_user(&root, "u_ga", "pw1", g_peer_a, 0).unwrap();
        let (u_gb, _) = eng.create_user(&root, "u_gb", "pw2", g_peer_b, 0).unwrap();

        let (t1_peer_a, _) = eng
            .create_role(&root, "t1_a", true, 1, Some(100), admin_perms)
            .unwrap();
        let (t1_peer_b, _) = eng
            .create_role(&root, "t1_b", true, 1, Some(100), admin_perms)
            .unwrap();
        let (t1_sub, _) = eng
            .create_role(&root, "t1_sub", true, 1, Some(50), PermMask::SELECT)
            .unwrap();
        let (t2_sub, _) = eng
            .create_role(&root, "t2_sub", true, 2, Some(50), PermMask::SELECT)
            .unwrap();

        let (u_t1a, _) = eng
            .create_user(&root, "u_t1a", "pw3", t1_peer_a, 1)
            .unwrap();
        let (u_t1b, _) = eng
            .create_user(&root, "u_t1b", "pw4", t1_peer_b, 1)
            .unwrap();
        let (u_t2s, _) = eng.create_user(&root, "u_t2s", "pw5", t2_sub, 2).unwrap();

        let snap = eng.snapshot();
        let actor_ga = snap.refresh_session(u_ga).unwrap().to_actor();
        let actor_t1a = snap.refresh_session(u_t1a).unwrap().to_actor();

        assert!(matches!(
            eng.get_visible_role(&actor_ga, g_peer_b, 0),
            Err(ZenonError::NotFound(_))
        ));
        assert!(matches!(
            eng.get_visible_role(&actor_ga, RoleId::ROOT_ROLE_ID, 0),
            Err(ZenonError::NotFound(_))
        ));
        assert!(matches!(
            eng.grant_perm(&actor_ga, g_peer_b, 0, None, PermMask::SELECT),
            Err(ZenonError::NotFound(_))
        ));
        assert!(matches!(
            eng.drop_user(&actor_ga, u_gb),
            Err(ZenonError::NotFound(_))
        ));
        assert!(matches!(
            eng.reset_password(&actor_ga, u_gb, "hacked"),
            Err(ZenonError::NotFound(_))
        ));

        let ga_roles: Vec<(u32, RoleId)> = eng
            .list_visible_roles(&actor_ga)
            .unwrap()
            .into_iter()
            .map(|r| (r.tenant_id, r.role_id))
            .collect();
        assert!(ga_roles.contains(&(0, g_sub)));
        assert!(ga_roles.contains(&(1, t1_sub)));
        assert!(ga_roles.contains(&(2, t2_sub)));
        assert!(!ga_roles.contains(&(0, g_peer_a)));
        assert!(!ga_roles.contains(&(0, g_peer_b)));
        assert!(!ga_roles.contains(&(1, t1_peer_a)));
        assert!(!ga_roles.contains(&(1, t1_peer_b)));
        assert!(!ga_roles.contains(&(0, RoleId::ROOT_ROLE_ID)));

        assert!(matches!(
            eng.get_visible_role(&actor_t1a, t1_peer_b, 1),
            Err(ZenonError::NotFound(_))
        ));
        assert!(matches!(
            eng.get_visible_role(&actor_t1a, g_sub, 0),
            Err(ZenonError::NotFound(_))
        ));
        assert!(matches!(
            eng.get_visible_role(&actor_t1a, t2_sub, 2),
            Err(ZenonError::NotFound(_))
        ));
        assert!(matches!(
            eng.drop_user(&actor_t1a, u_t1b),
            Err(ZenonError::NotFound(_))
        ));
        assert!(matches!(
            eng.drop_user(&actor_t1a, u_t2s),
            Err(ZenonError::NotFound(_))
        ));

        let t1_roles: Vec<RoleId> = eng
            .list_visible_roles(&actor_t1a)
            .unwrap()
            .into_iter()
            .map(|r| r.role_id)
            .collect();
        assert_eq!(t1_roles, vec![t1_sub]);
    }

    #[test]
    fn subordinate_hierarchy() {
        let eng = IdentityEngine::new_with_root("root-pw", None).unwrap();
        let root = ActorContext::root();

        assert!(matches!(
            eng.create_role(
                &root,
                "clone_root",
                false,
                0,
                Some(ROOT_LEVEL),
                PermMask::ALL
            ),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            eng.drop_role(&root, RoleId::ROOT_ROLE_ID, 0),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            eng.revoke_perm(&root, RoleId::ROOT_ROLE_ID, 0, None, PermMask::SELECT),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            eng.drop_user(&root, UserId::ROOT_USER_ID),
            Err(ZenonError::AuthFailed(_))
        ));

        let (mgr_role, _) = eng
            .create_role(
                &root,
                "mgr",
                false,
                0,
                None,
                PermMask::CREATE_ROLE
                    | PermMask::DROP_ROLE
                    | PermMask::CREATE_USER
                    | PermMask::DROP_USER
                    | PermMask::SELECT,
            )
            .unwrap();
        assert_eq!(
            eng.snapshot().role_slot(mgr_role, 0).unwrap().role_level,
            ROOT_LEVEL - 1
        );

        let (mgr_uid, _) = eng.create_user(&root, "mgr_u", "pw", mgr_role, 0).unwrap();
        let mgr_actor = eng.snapshot().refresh_session(mgr_uid).unwrap().to_actor();

        assert!(matches!(
            eng.create_role(
                &mgr_actor,
                "eq_mgr",
                false,
                0,
                Some(ROOT_LEVEL - 1),
                PermMask::SELECT
            ),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            eng.drop_role(&mgr_actor, RoleId::ROOT_ROLE_ID, 0),
            Err(ZenonError::NotFound(_))
        ));
        assert!(matches!(
            eng.drop_user(&mgr_actor, UserId::ROOT_USER_ID),
            Err(ZenonError::NotFound(_))
        ));

        let (leaf_role, _) = eng
            .create_role(
                &mgr_actor,
                "leaf",
                false,
                0,
                Some(0),
                PermMask::CREATE_ROLE | PermMask::SELECT,
            )
            .unwrap();
        let (leaf_uid, _) = eng
            .create_user(&mgr_actor, "leaf_u", "pw", leaf_role, 0)
            .unwrap();
        let leaf_actor = eng.snapshot().refresh_session(leaf_uid).unwrap().to_actor();

        assert!(matches!(
            eng.create_role(&leaf_actor, "under_leaf", false, 0, None, PermMask::SELECT),
            Err(ZenonError::AuthFailed(_))
        ));

        assert!(matches!(
            eng.drop_role(&mgr_actor, leaf_role, 0),
            Err(ZenonError::InvalidArg(_))
        ));
        eng.drop_user(&mgr_actor, leaf_uid).unwrap();
        eng.drop_role(&mgr_actor, leaf_role, 0).unwrap();
        assert!(eng.snapshot().role_slot(leaf_role, 0).is_none());
    }

    #[test]
    fn bitmask_subset_conservation() {
        let eng = IdentityEngine::new_with_root("root-pw", None).unwrap();
        let root = ActorContext::root();

        let (mgr_role, _) = eng
            .create_role(
                &root,
                "mgr",
                true,
                7,
                Some(10),
                PermMask::CREATE_ROLE | PermMask::GRANT_PERM | PermMask::SELECT,
            )
            .unwrap();
        eng.grant_perm(&root, mgr_role, 7, Some(42), PermMask::INSERT)
            .unwrap();
        let (mgr_uid, _) = eng.create_user(&root, "mgr7", "pw", mgr_role, 7).unwrap();
        let mgr_actor = eng.snapshot().refresh_session(mgr_uid).unwrap().to_actor();

        assert!(matches!(
            eng.create_role(
                &mgr_actor,
                "esc",
                true,
                7,
                None,
                PermMask::SELECT | PermMask::DELETE
            ),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            eng.create_role(&mgr_actor, "global_esc", false, 0, None, PermMask::SELECT),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            eng.create_role(&mgr_actor, "other_tenant", true, 8, None, PermMask::SELECT),
            Err(ZenonError::AuthFailed(_))
        ));

        let (sub_role, _) = eng
            .create_role(&mgr_actor, "sub", true, 7, None, PermMask::SELECT)
            .unwrap();

        assert!(matches!(
            eng.grant_perm(&mgr_actor, sub_role, 7, None, PermMask::INSERT),
            Err(ZenonError::AuthFailed(_))
        ));
        eng.grant_perm(&mgr_actor, sub_role, 7, Some(42), PermMask::INSERT)
            .unwrap();

        let (sub_uid, _) = eng.create_user(&root, "sub7", "pw", sub_role, 7).unwrap();
        let snap = eng.snapshot();
        let sub_cache = snap.refresh_session(sub_uid).unwrap();

        assert!(check_perm_fast(&sub_cache, &snap, PermMask::SELECT, None).is_ok());
        assert!(check_perm_fast(&sub_cache, &snap, PermMask::INSERT, None).is_err());
        assert!(check_perm_fast(&sub_cache, &snap, PermMask::INSERT, Some(99)).is_err());
        assert!(
            check_perm_fast(
                &sub_cache,
                &snap,
                PermMask::SELECT | PermMask::INSERT,
                Some(42)
            )
            .is_ok()
        );
        assert_eq!(
            snap.effective_mask(sub_role, 7, Some(42)),
            Some(PermMask::SELECT | PermMask::INSERT)
        );
    }

    #[test]
    fn scram_and_rate_limiter() {
        let rec = derive_scram_record("S3cr3t!Pass", DEFAULT_SCRAM_ITERATIONS).unwrap();
        assert!(verify_password_direct("S3cr3t!Pass", &rec));
        assert!(!verify_password_direct("wrong-pass", &rec));
        assert!(derive_scram_record("x", 0).is_err());
        assert!(!encode_salt_base64(&rec.salt).is_empty());

        let mut rl = AuthRateLimiter::with_config(2, 500, 4_000);
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let other_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6));

        assert!(rl.check_allowed("alice", ip, 1000).is_ok());
        assert_eq!(rl.record_failure("alice", ip, 1000), 0);
        assert_eq!(rl.record_failure("alice", ip, 1001), 0);
        assert!(rl.check_allowed("alice", ip, 1001).is_ok());

        let lock1 = rl.record_failure("alice", ip, 2000);
        assert_eq!(lock1, 2500);
        assert!(rl.check_allowed("alice", ip, 2499).is_err());
        assert!(rl.check_allowed("alice", other_ip, 2499).is_err());
        assert!(rl.check_allowed("bob", ip, 2499).is_err());
        assert!(rl.check_allowed("alice", ip, 2500).is_ok());

        let lock2 = rl.record_failure("alice", ip, 2500);
        assert_eq!(lock2, 3500);
        assert_eq!(rl.failure_count("alice", ip), (4, 4));

        rl.record_success("alice", ip);
        assert_eq!(rl.failure_count("alice", ip), (0, 0));
        assert!(rl.check_allowed("alice", ip, 2600).is_ok());
    }

    #[test]
    fn binary_persistence_and_tamper() {
        let path = temp_identity_path("persist");
        let secret = "UltraSecretRootPassword_999";
        let user_pw = "SubUserSecret_777";

        let (role_id, user_id, epoch) = {
            let eng = IdentityEngine::new_with_root(secret, Some(path.clone())).unwrap();
            let root = ActorContext::root();
            let (rid, _) = eng
                .create_role(&root, "analyst", true, 3, Some(20), PermMask::SELECT)
                .unwrap();
            eng.grant_perm(&root, rid, 3, Some(100), PermMask::EXPLAIN)
                .unwrap();
            let (uid, ep) = eng.create_user(&root, "bob", user_pw, rid, 3).unwrap();
            (rid, uid, ep)
        };

        let raw = std::fs::read(&path).unwrap();
        assert_eq!(&raw[0..4], &IDENTITY_MAGIC);
        assert!(!raw.windows(secret.len()).any(|w| w == secret.as_bytes()));
        assert!(!raw.windows(user_pw.len()).any(|w| w == user_pw.as_bytes()));

        let reloaded = IdentityEngine::new_with_root("ignored", Some(path.clone())).unwrap();
        assert_eq!(reloaded.epoch(), epoch);
        let snap = reloaded.snapshot();
        let (uid, tid, rid, lvl, mask, scram) = snap.authenticate_user_lookup("bob").unwrap();
        assert_eq!(
            (uid, tid, rid, lvl, mask),
            (user_id, 3, role_id, 20, PermMask::SELECT)
        );
        assert!(verify_password_direct(user_pw, scram));
        assert_eq!(
            snap.effective_mask(role_id, 3, Some(100)),
            Some(PermMask::SELECT | PermMask::EXPLAIN)
        );

        let mut tampered = raw.clone();
        tampered[12] ^= 0x01;
        assert!(matches!(
            decode_snapshot_bin(&tampered),
            Err(ZenonError::Corruption(_))
        ));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn epoch_live_revocation() {
        let eng = IdentityEngine::new_with_root("root-pw", None).unwrap();
        let root = ActorContext::root();

        let (rid, _) = eng
            .create_role(
                &root,
                "rw",
                false,
                0,
                Some(10),
                PermMask::SELECT | PermMask::INSERT,
            )
            .unwrap();
        let (uid, ep0) = eng.create_user(&root, "dave", "pw", rid, 0).unwrap();

        let snap0 = eng.snapshot();
        let cache0 = snap0.refresh_session(uid).unwrap();
        assert!(check_base_perm_asm(&cache0, ep0, PermMask::INSERT));
        assert!(check_perm_asm(&cache0, &snap0, PermMask::INSERT, None).is_ok());

        let ep1 = eng
            .revoke_perm(&root, rid, 0, None, PermMask::INSERT)
            .unwrap();
        assert!(ep1 > ep0);
        let snap1 = eng.snapshot();

        assert!(!check_base_perm_asm(&cache0, ep1, PermMask::SELECT));
        assert!(matches!(
            check_perm_asm(&cache0, &snap1, PermMask::SELECT, None),
            Err(ZenonError::AuthFailed(_))
        ));

        let cache1 = snap1.refresh_session(uid).unwrap();
        assert!(check_base_perm_fast(&cache1, ep1, PermMask::SELECT));
        assert!(!check_base_perm_fast(&cache1, ep1, PermMask::INSERT));

        eng.drop_user(&root, uid).unwrap();
        let snap2 = eng.snapshot();
        assert!(matches!(
            snap2.refresh_session(uid),
            Err(ZenonError::AuthFailed(_))
        ));
    }

    #[test]
    fn cluster_prepare_and_replay() {
        let leader = IdentityEngine::new_with_root("root-pw", None).unwrap();
        let follower = IdentityEngine::new_with_root("root-pw", None).unwrap();
        let root = ActorContext::root();

        let ep_before = leader.epoch();
        let (rid, role_op) = leader
            .prepare_create_role(&root, "reader", true, 5, Some(15), PermMask::SELECT)
            .unwrap();
        assert_eq!(leader.epoch(), ep_before);
        assert!(leader.snapshot().role_slot(rid, 5).is_none());

        let ep_l1 = leader.apply_replicated_op(&role_op).unwrap();
        let ep_f1 = follower.apply_replicated_op(&role_op).unwrap();
        assert_eq!(ep_l1, ep_f1);
        assert_eq!(leader.apply_replicated_op(&role_op).unwrap(), ep_l1);

        let user_pw = "ClusterPass_42";
        let (uid, user_op) = leader
            .prepare_create_user(&root, "carol", user_pw, rid, 5)
            .unwrap();
        assert!(
            !user_op
                .windows(user_pw.len())
                .any(|w| w == user_pw.as_bytes())
        );

        leader.apply_replicated_op(&user_op).unwrap();
        follower.apply_replicated_op(&user_op).unwrap();

        let f_snap = follower.snapshot();
        let (f_uid, f_tid, f_rid, _, f_mask, f_scram) =
            f_snap.authenticate_user_lookup("carol").unwrap();
        assert_eq!(
            (f_uid, f_tid, f_rid, f_mask),
            (uid, 5, rid, PermMask::SELECT)
        );
        assert!(verify_password_direct(user_pw, f_scram));

        let mut bad_op = user_op.clone();
        bad_op[8] ^= 0xFF;
        assert!(matches!(
            follower.apply_replicated_op(&bad_op),
            Err(ZenonError::Corruption(_))
        ));
    }

    #[test]
    fn bind_user_multi_namespace() {
        let eng = IdentityEngine::new_with_root("root-pw", None).unwrap();
        let root = ActorContext::root();

        let (alpha_admin, _) = eng
            .create_role(
                &root,
                "alpha_admin",
                true,
                2,
                Some(200),
                PermMask::SELECT | PermMask::INSERT | PermMask::USER_ADMIN,
            )
            .unwrap();
        let (alpha_ro, _) = eng
            .create_role(&root, "alpha_ro", true, 2, Some(50), PermMask::SELECT)
            .unwrap();
        let (beta_ro, _) = eng
            .create_role(&root, "beta_ro", true, 3, Some(50), PermMask::SELECT)
            .unwrap();

        let (alice, ep0) = eng
            .create_user(&root, "alice", "pw", alpha_admin, 2)
            .unwrap();
        let ep1 = eng.bind_user_namespace(&root, alice, 3, beta_ro).unwrap();
        assert!(ep1 > ep0);

        let snap = eng.snapshot();
        assert_eq!(
            snap.list_user_namespaces(alice),
            vec![(2, alpha_admin), (3, beta_ro)]
        );
        assert!(!snap.can_access_system(alice));
        assert!(snap.can_access_system(UserId::ROOT_USER_ID));

        let c_alpha = snap.resolve_session_for_namespace(alice, 2).unwrap();
        assert_eq!(c_alpha.tenant_id, 2);
        assert_eq!(c_alpha.role_id, alpha_admin);
        assert_eq!(c_alpha.role_level, 200);
        assert!(c_alpha.base_mask.contains_all(PermMask::INSERT));

        let c_beta = snap.resolve_session_for_namespace(alice, 3).unwrap();
        assert_eq!(c_beta.tenant_id, 3);
        assert_eq!(c_beta.role_id, beta_ro);
        assert_eq!(c_beta.role_level, 50);
        assert!(!c_beta.base_mask.contains_all(PermMask::INSERT));
        assert!(matches!(
            snap.resolve_session_for_namespace(alice, 9),
            Err(ZenonError::NotFound(_))
        ));

        let ep2 = eng.bind_user_namespace(&root, alice, 2, alpha_ro).unwrap();
        assert!(ep2 > ep1);
        let snap2 = eng.snapshot();
        assert_eq!(
            snap2.list_user_namespaces(alice),
            vec![(2, alpha_ro), (3, beta_ro)]
        );
        assert_eq!(
            snap2
                .resolve_session_for_namespace(alice, 2)
                .unwrap()
                .role_id,
            alpha_ro
        );

        let ep3 = eng.unbind_user_namespace(&root, alice, 3).unwrap();
        assert!(ep3 > ep2);
        let snap3 = eng.snapshot();
        assert_eq!(snap3.list_user_namespaces(alice), vec![(2, alpha_ro)]);
        assert!(matches!(
            snap3.resolve_session_for_namespace(alice, 3),
            Err(ZenonError::NotFound(_))
        ));
    }

    #[test]
    fn resolve_session_for_namespace_hierarchy() {
        let eng = IdentityEngine::new_with_root("root-pw", None).unwrap();
        let root = ActorContext::root();

        let (sys_mgr, _) = eng
            .create_role(
                &root,
                "sys_mgr",
                false,
                0,
                Some(500),
                PermMask::SELECT | PermMask::USER_ADMIN,
            )
            .unwrap();
        let (ns2_admin, _) = eng
            .create_role(
                &root,
                "ns2_admin",
                true,
                2,
                Some(100),
                PermMask::SELECT | PermMask::USER_ADMIN,
            )
            .unwrap();
        let (ns2_peer, _) = eng
            .create_role(&root, "ns2_peer", true, 2, Some(100), PermMask::SELECT)
            .unwrap();
        let (ns2_sub, _) = eng
            .create_role(&root, "ns2_sub", true, 2, Some(50), PermMask::SELECT)
            .unwrap();
        let (ns3_sub, _) = eng
            .create_role(&root, "ns3_sub", true, 3, Some(50), PermMask::SELECT)
            .unwrap();

        let (sys_u, _) = eng.create_user(&root, "sys_u", "pw", sys_mgr, 0).unwrap();
        let (admin2_u, _) = eng
            .create_user(&root, "admin2_u", "pw", ns2_admin, 2)
            .unwrap();
        let (peer2_u, _) = eng
            .create_user(&root, "peer2_u", "pw", ns2_peer, 2)
            .unwrap();
        let (sub2_u, _) = eng.create_user(&root, "sub2_u", "pw", ns2_sub, 2).unwrap();

        let snap = eng.snapshot();
        assert!(snap.can_access_system(sys_u));
        assert!(snap.resolve_session_for_namespace(sys_u, 0).is_ok());
        assert!(matches!(
            snap.resolve_session_for_namespace(sys_u, 2),
            Err(ZenonError::NotFound(_))
        ));
        assert!(matches!(
            snap.resolve_session_for_namespace(UserId::ROOT_USER_ID, 2),
            Err(ZenonError::NotFound(_))
        ));

        let admin2_actor = snap
            .resolve_session_for_namespace(admin2_u, 2)
            .unwrap()
            .to_actor();
        assert!(matches!(
            eng.bind_user_namespace(&admin2_actor, sub2_u, 3, ns3_sub),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            eng.bind_user_namespace(&admin2_actor, sub2_u, 2, sys_mgr),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            eng.bind_user_namespace(&admin2_actor, peer2_u, 2, ns2_sub),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            eng.bind_user_namespace(&admin2_actor, sub2_u, 2, ns2_peer),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            eng.bind_user_namespace(&root, sub2_u, 2, RoleId::ROOT),
            Err(ZenonError::AuthFailed(_))
        ));

        eng.bind_user_namespace(&admin2_actor, sub2_u, 2, ns2_sub)
            .unwrap();
        eng.bind_user_namespace(&root, sys_u, 2, ns2_sub).unwrap();
        assert_eq!(
            eng.snapshot()
                .resolve_session_for_namespace(sys_u, 2)
                .unwrap()
                .role_id,
            ns2_sub
        );
    }

    #[test]
    fn zid1_roundtrip_with_bindings() {
        let path = temp_identity_path("bindings_roundtrip");
        let secret = "Zid1RootSecret!9";

        let (uid, r_a, r_b) = {
            let eng = IdentityEngine::new_with_root(secret, Some(path.clone())).unwrap();
            let root = ActorContext::root();
            let (ra, _) = eng
                .create_role(
                    &root,
                    "ra",
                    true,
                    10,
                    Some(80),
                    PermMask::SELECT | PermMask::INSERT,
                )
                .unwrap();
            let (rb, _) = eng
                .create_role(&root, "rb", true, 11, Some(40), PermMask::SELECT)
                .unwrap();
            let (u, _) = eng
                .create_user(&root, "multi", "user_pw_42", ra, 10)
                .unwrap();
            eng.bind_user_namespace(&root, u, 11, rb).unwrap();
            (u, ra, rb)
        };

        let raw = std::fs::read(&path).unwrap();
        assert_eq!(&raw[0..4], &IDENTITY_MAGIC);
        assert!(!raw.windows(secret.len()).any(|w| w == secret.as_bytes()));

        let reloaded = IdentityEngine::new_with_root("ignored", Some(path.clone())).unwrap();
        let snap = reloaded.snapshot();
        assert_eq!(snap.list_user_namespaces(uid), vec![(10, r_a), (11, r_b)]);
        assert_eq!(
            snap.resolve_session_for_namespace(uid, 10).unwrap().role_id,
            r_a
        );
        assert_eq!(
            snap.resolve_session_for_namespace(uid, 11).unwrap().role_id,
            r_b
        );
        assert!(matches!(
            snap.resolve_session_for_namespace(uid, 0),
            Err(ZenonError::NotFound(_))
        ));

        let _ = std::fs::remove_file(&path);
    }
}
