use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use zenon_core::ZenonError;

use crate::*;

fn temp_identity_path(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "zenon_identity_test_{}_{tag}.bin",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&p);
    p
}

fn spawn_ns_owner(
    eng: &IdentityEngine,
    owner_name: &str,
    role_name: &str,
    level: u16,
    mask: PermMask,
    target_ns: u32,
) -> (UserId, RoleId, ActorContext) {
    let root = ActorContext::root();
    let (r, _) = eng
        .create_role(&root, role_name, Some(level), mask)
        .unwrap();
    let (u, _) = eng.create_user(&root, owner_name, "pw", r).unwrap();
    eng.transfer_namespace_owner(&root, owner_name, target_ns)
        .unwrap();
    let snap = eng.snapshot();
    let cache = snap.resolve_session_for_namespace(u, target_ns).unwrap();
    (u, cache.role_id, cache.to_actor())
}

#[test]
fn role_id_and_perm_mask() {
    let r = RoleId(42);
    assert_eq!(r.slot_index(), 42);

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
fn peer_and_cross_ns_invisibility() {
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

    let (sys_a, _) = eng
        .create_role(&root, "sys_a", Some(50), admin_perms)
        .unwrap();
    let (sys_b, _) = eng
        .create_role(&root, "sys_b", Some(50), admin_perms)
        .unwrap();
    let (sys_sub, _) = eng
        .create_role(&root, "sys_sub", Some(100), PermMask::SELECT)
        .unwrap();
    let (u_sa, _) = eng.create_user(&root, "u_sa", "pw1", sys_a).unwrap();
    let (u_sb, _) = eng.create_user(&root, "u_sb", "pw2", sys_b).unwrap();

    let (_, _, owner1) = spawn_ns_owner(&eng, "owner1", "o1", 10, admin_perms, 1);
    let (_, _, owner2) = spawn_ns_owner(&eng, "owner2", "o2", 10, admin_perms, 2);

    let (t1_peer_a, _) = eng
        .create_role(&owner1, "t1_a", Some(50), admin_perms)
        .unwrap();
    let (t1_peer_b, _) = eng
        .create_role(&owner1, "t1_b", Some(50), admin_perms)
        .unwrap();
    let (t1_sub, _) = eng
        .create_role(&owner1, "t1_sub", Some(100), PermMask::SELECT)
        .unwrap();
    let (t2_sub, _) = eng
        .create_role(&owner2, "t2_sub", Some(100), PermMask::SELECT)
        .unwrap();

    let (u_t1a, _) = eng.create_user(&owner1, "u_t1a", "pw3", t1_peer_a).unwrap();
    let (u_t1b, _) = eng.create_user(&owner1, "u_t1b", "pw4", t1_peer_b).unwrap();
    let (u_t2s, _) = eng.create_user(&owner2, "u_t2s", "pw5", t2_sub).unwrap();

    let snap = eng.snapshot();
    let actor_sa = snap.refresh_session(u_sa).unwrap().to_actor();
    let actor_t1a = snap.refresh_session(u_t1a).unwrap().to_actor();

    assert!(matches!(
        eng.get_visible_role(&actor_sa, sys_b, 0),
        Err(ZenonError::NotFound(_))
    ));
    assert!(matches!(
        eng.get_visible_role(&actor_sa, RoleId::ROOT_ROLE_ID, 0),
        Err(ZenonError::NotFound(_))
    ));
    assert!(matches!(
        eng.grant_perm(&actor_sa, sys_b, None, PermMask::SELECT),
        Err(ZenonError::NotFound(_))
    ));
    assert!(matches!(
        eng.drop_user(&actor_sa, u_sb),
        Err(ZenonError::NotFound(_))
    ));
    assert!(matches!(
        eng.reset_password(&actor_sa, u_sb, "hacked"),
        Err(ZenonError::NotFound(_))
    ));
    assert!(matches!(
        eng.reset_password(&root, u_t1a, "outside_in_denied"),
        Err(ZenonError::NotFound(_))
    ));
    assert!(matches!(
        eng.drop_user(&root, u_t1a),
        Err(ZenonError::NotFound(_))
    ));

    let sa_roles: Vec<(u32, RoleId)> = eng
        .list_visible_roles(&actor_sa)
        .unwrap()
        .into_iter()
        .map(|r| (r.tenant_id, r.role_id))
        .collect();
    assert_eq!(sa_roles, vec![(0, sys_sub)]);

    let root_roles: Vec<u32> = eng
        .list_visible_roles(&root)
        .unwrap()
        .into_iter()
        .map(|r| r.tenant_id)
        .collect();
    assert!(root_roles.iter().all(|&tid| tid == 0));

    assert!(matches!(
        eng.get_visible_role(&actor_t1a, t1_peer_b, 1),
        Err(ZenonError::NotFound(_))
    ));
    assert!(matches!(
        eng.get_visible_role(&actor_t1a, sys_sub, 0),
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
        eng.create_role(&root, "clone_root", Some(ROOT_LEVEL), PermMask::ALL),
        Err(ZenonError::AuthFailed(_))
    ));
    assert!(matches!(
        eng.drop_role(&root, RoleId::ROOT_ROLE_ID),
        Err(ZenonError::AuthFailed(_))
    ));
    assert!(matches!(
        eng.revoke_perm(&root, RoleId::ROOT_ROLE_ID, None, PermMask::SELECT),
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
        ROOT_LEVEL + 1
    );

    let (mgr_uid, _) = eng.create_user(&root, "mgr_u", "pw", mgr_role).unwrap();
    let mgr_actor = eng.snapshot().refresh_session(mgr_uid).unwrap().to_actor();

    assert!(matches!(
        eng.create_role(&mgr_actor, "eq_mgr", Some(ROOT_LEVEL + 1), PermMask::SELECT),
        Err(ZenonError::AuthFailed(_))
    ));
    assert!(matches!(
        eng.drop_role(&mgr_actor, RoleId::ROOT_ROLE_ID),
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
            Some(u16::MAX),
            PermMask::CREATE_ROLE | PermMask::SELECT,
        )
        .unwrap();
    let (leaf_uid, _) = eng
        .create_user(&mgr_actor, "leaf_u", "pw", leaf_role)
        .unwrap();
    let leaf_actor = eng.snapshot().refresh_session(leaf_uid).unwrap().to_actor();

    assert!(matches!(
        eng.create_role(&leaf_actor, "under_leaf", None, PermMask::SELECT),
        Err(ZenonError::AuthFailed(_))
    ));

    assert!(matches!(
        eng.drop_role(&mgr_actor, leaf_role),
        Err(ZenonError::InvalidArg(_))
    ));
    eng.drop_user(&mgr_actor, leaf_uid).unwrap();
    eng.drop_role(&mgr_actor, leaf_role).unwrap();
    assert!(eng.snapshot().role_slot(leaf_role, 0).is_none());
}

#[test]
fn bitmask_subset_conservation() {
    let eng = IdentityEngine::new_with_root("root-pw", None).unwrap();
    let owner_mask = PermMask::CREATE_ROLE
        | PermMask::CREATE_USER
        | PermMask::GRANT_PERM
        | PermMask::SELECT
        | PermMask::INSERT;
    let (_, _, owner) = spawn_ns_owner(&eng, "owner7", "owner7_r", 10, owner_mask, 7);

    let (mgr_role, _) = eng
        .create_role(
            &owner,
            "mgr",
            Some(50),
            PermMask::CREATE_ROLE | PermMask::CREATE_USER | PermMask::GRANT_PERM | PermMask::SELECT,
        )
        .unwrap();
    eng.grant_perm(&owner, mgr_role, Some(42), PermMask::INSERT)
        .unwrap();
    let (mgr_uid, _) = eng.create_user(&owner, "mgr7", "pw", mgr_role).unwrap();
    let mgr_actor = eng.snapshot().refresh_session(mgr_uid).unwrap().to_actor();

    assert!(matches!(
        eng.create_role(&mgr_actor, "esc", None, PermMask::SELECT | PermMask::DELETE),
        Err(ZenonError::AuthFailed(_))
    ));

    let (sub_role, _) = eng
        .create_role(&mgr_actor, "sub", None, PermMask::SELECT)
        .unwrap();

    assert!(matches!(
        eng.grant_perm(&mgr_actor, sub_role, None, PermMask::INSERT),
        Err(ZenonError::AuthFailed(_))
    ));
    eng.grant_perm(&mgr_actor, sub_role, Some(42), PermMask::INSERT)
        .unwrap();

    let (sub_uid, _) = eng.create_user(&mgr_actor, "sub7", "pw", sub_role).unwrap();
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
        let owner_mask = PermMask::CREATE_ROLE
            | PermMask::CREATE_USER
            | PermMask::GRANT_PERM
            | PermMask::SELECT
            | PermMask::EXPLAIN;
        let (_, _, owner) = spawn_ns_owner(&eng, "owner3", "o3", 10, owner_mask, 3);
        let (rid, _) = eng
            .create_role(&owner, "analyst", Some(50), PermMask::SELECT)
            .unwrap();
        eng.grant_perm(&owner, rid, Some(100), PermMask::EXPLAIN)
            .unwrap();
        let (uid, ep) = eng.create_user(&owner, "bob", user_pw, rid).unwrap();
        (rid, uid, ep)
    };

    let raw = std::fs::read(&path).unwrap();
    assert_eq!(&raw[0..4], &IDENTITY_MAGIC);
    assert!(!raw.windows(secret.len()).any(|w| w == secret.as_bytes()));
    assert!(!raw.windows(user_pw.len()).any(|w| w == user_pw.as_bytes()));

    let reloaded = IdentityEngine::new_with_root("ignored", Some(path.clone())).unwrap();
    assert_eq!(reloaded.epoch(), epoch);
    let snap = reloaded.snapshot();
    assert!(snap.authenticate_user_in_ns(0, "bob").is_none());
    let (uid, tid, rid, lvl, mask, scram) = snap.authenticate_user_in_ns(3, "bob").unwrap();
    assert_eq!(
        (uid, tid, rid, lvl, mask),
        (user_id, 3, role_id, 50, PermMask::SELECT)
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
        .create_role(&root, "rw", Some(10), PermMask::SELECT | PermMask::INSERT)
        .unwrap();
    let (uid, ep0) = eng.create_user(&root, "dave", "pw", rid).unwrap();

    let snap0 = eng.snapshot();
    let cache0 = snap0.refresh_session(uid).unwrap();
    assert!(check_base_perm_asm(&cache0, ep0, PermMask::INSERT));
    assert!(check_perm_asm(&cache0, &snap0, PermMask::INSERT, None).is_ok());

    let ep1 = eng.revoke_perm(&root, rid, None, PermMask::INSERT).unwrap();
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
        .prepare_create_role(&root, "reader", Some(15), PermMask::SELECT)
        .unwrap();
    assert_eq!(leader.epoch(), ep_before);
    assert!(leader.snapshot().role_slot(rid, 0).is_none());

    let ep_l1 = leader.apply_replicated_op(&role_op).unwrap();
    let ep_f1 = follower.apply_replicated_op(&role_op).unwrap();
    assert_eq!(ep_l1, ep_f1);
    assert_eq!(leader.apply_replicated_op(&role_op).unwrap(), ep_l1);

    let user_pw = "ClusterPass_42";
    let (uid, user_op) = leader
        .prepare_create_user(&root, "carol", user_pw, rid)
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
        f_snap.authenticate_user_in_ns(0, "carol").unwrap();
    assert_eq!(
        (f_uid, f_tid, f_rid, f_mask),
        (uid, 0, rid, PermMask::SELECT)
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
fn owner_transfer_moves_role_and_purge() {
    let eng = IdentityEngine::new_with_root("root-pw", None).unwrap();
    let root = ActorContext::root();

    let snap0 = eng.snapshot();
    assert!(snap0.can_access_system(UserId::ROOT_USER_ID));
    assert!(
        snap0
            .resolve_session_for_namespace(UserId::ROOT_USER_ID, 0)
            .is_ok()
    );
    assert!(
        snap0
            .resolve_session_for_namespace(UserId::ROOT_USER_ID, 1)
            .is_err()
    );

    let (sys_bad_r, _) = eng
        .create_role(
            &root,
            "sys_bad",
            Some(500),
            PermMask::SELECT | PermMask::BACKUP_ADMIN,
        )
        .unwrap();
    eng.create_user(&root, "bad_owner", "pw", sys_bad_r)
        .unwrap();
    assert!(matches!(
        eng.validate_transfer_namespace_owner(&root, "bad_owner"),
        Err(ZenonError::AuthFailed(_))
    ));
    assert!(matches!(
        eng.validate_transfer_namespace_owner(&root, "root"),
        Err(ZenonError::AuthFailed(_))
    ));

    let owner_mask = PermMask::SELECT
        | PermMask::INSERT
        | PermMask::CREATE_TABLE
        | PermMask::CREATE_ROLE
        | PermMask::CREATE_USER
        | PermMask::RESET_PASSWORD;
    let (u_a, r_a, actor_a) = spawn_ns_owner(&eng, "owner_a", "ns_owner_a", 10, owner_mask, 2);
    let (_, _, actor_b) = spawn_ns_owner(&eng, "owner_b", "ns_owner_b", 10, owner_mask, 3);

    let snap1 = eng.snapshot();
    assert!(snap1.resolve_role_id(0, "ns_owner_a").is_none());
    assert_eq!(snap1.resolve_role_id(2, "ns_owner_a"), Some(r_a));
    assert!(!snap1.can_access_system(u_a));
    assert!(snap1.authenticate_user_in_ns(0, "owner_a").is_none());
    assert!(snap1.authenticate_user_in_ns(2, "owner_a").is_some());
    assert!(snap1.resolve_session_for_namespace(u_a, 0).is_err());
    assert!(snap1.resolve_session_for_namespace(u_a, 3).is_err());
    let ca = snap1.resolve_session_for_namespace(u_a, 2).unwrap();
    assert_eq!(
        (ca.role_id, ca.role_level, ca.base_mask),
        (r_a, 10, owner_mask)
    );
    assert!(matches!(
        eng.transfer_namespace_owner(&root, "owner_a", 4),
        Err(ZenonError::NotFound(_))
    ));

    let (app_r2, _) = eng
        .create_role(&actor_a, "app", Some(50), PermMask::SELECT)
        .unwrap();
    let (app_r3, _) = eng
        .create_role(&actor_b, "app", Some(50), PermMask::SELECT)
        .unwrap();
    let (app_u2, _) = eng.create_user(&actor_a, "app", "pw2", app_r2).unwrap();
    let (app_u3, _) = eng.create_user(&actor_b, "app", "pw3", app_r3).unwrap();
    assert_ne!(app_u2, app_u3);

    eng.reset_password(&actor_a, app_u2, "new_pw2").unwrap();
    assert!(matches!(
        eng.reset_password(&actor_a, app_u3, "cross_hack"),
        Err(ZenonError::NotFound(_))
    ));
    assert!(matches!(
        eng.reset_password(&root, app_u2, "sys_hack"),
        Err(ZenonError::NotFound(_))
    ));
    let snap2 = eng.snapshot();
    assert!(verify_password_direct(
        "new_pw2",
        snap2.authenticate_user_in_ns(2, "app").unwrap().5
    ));

    eng.purge_namespace(2).unwrap();
    let snap3 = eng.snapshot();
    assert!(snap3.authenticate_user_in_ns(2, "owner_a").is_none());
    assert!(snap3.authenticate_user_in_ns(2, "app").is_none());
    assert!(snap3.role_slot(app_r2, 2).is_none());
    assert!(snap3.authenticate_user_in_ns(3, "app").is_some());
}

#[test]
fn scram_client_server_roundtrip() {
    let creds = ScramCredentials::from_password_random_salt("s3cr3t!", 4096).unwrap();
    let mut server = ScramServer::new(creds);
    let (mut client, initial_payload) = ScramClient::start("s3cr3t!").unwrap();
    let server_first = server.handle_client_first(&initial_payload).unwrap();
    let client_final = client.handle_server_first(&server_first).unwrap();
    let server_final = server.handle_client_final(&client_final).unwrap();
    client.verify_server_final(&server_final).unwrap();

    let id_rec = derive_scram_record("id-s3cr3t!", DEFAULT_SCRAM_ITERATIONS).unwrap();
    let mut id_server = ScramServer::new(ScramCredentials::from_identity_record(&id_rec));
    let (mut id_client, id_init) = ScramClient::start("id-s3cr3t!").unwrap();
    let id_srv_first = id_server.handle_client_first(&id_init).unwrap();
    let id_final = id_client.handle_server_first(&id_srv_first).unwrap();
    let id_srv_final = id_server.handle_client_final(&id_final).unwrap();
    id_client.verify_server_final(&id_srv_final).unwrap();

    let bad_creds = ScramCredentials::from_password_random_salt("good-pass", 4096).unwrap();
    let mut bad_server = ScramServer::new(bad_creds);
    let (mut bad_client, bad_init) = ScramClient::start("bad-pass").unwrap();
    let bad_first = bad_server.handle_client_first(&bad_init).unwrap();
    let bad_final = bad_client.handle_server_first(&bad_first).unwrap();
    assert!(bad_server.handle_client_final(&bad_final).is_err());
}

#[test]
fn feudal_governance_clamp_and_reassign() {
    let path = temp_identity_path("feudal");
    let eng = IdentityEngine::new_with_root("root-pw", Some(path.clone())).unwrap();
    let root = ActorContext::root();

    let (min_lo_r, _) = eng
        .create_role(
            &root,
            "min_lo",
            Some(100),
            PermMask::SYSTEM_ADMIN
                | PermMask::GRANT_PERM
                | PermMask::REVOKE_PERM
                | PermMask::RESET_PASSWORD,
        )
        .unwrap();
    let (min_lo_u, _) = eng.create_user(&root, "min_lo", "pw", min_lo_r).unwrap();
    let min_lo = eng.snapshot().refresh_session(min_lo_u).unwrap().to_actor();

    let (min_hi_r, _) = eng
        .create_role(
            &root,
            "min_hi",
            Some(10),
            PermMask::SYSTEM_ADMIN
                | PermMask::GRANT_PERM
                | PermMask::REVOKE_PERM
                | PermMask::RESET_PASSWORD
                | PermMask::SELECT
                | PermMask::INSERT
                | PermMask::DELETE,
        )
        .unwrap();
    let (min_hi_u, _) = eng.create_user(&root, "min_hi", "pw", min_hi_r).unwrap();
    let min_hi = eng.snapshot().refresh_session(min_hi_u).unwrap().to_actor();

    let owner_mask = PermMask::SELECT
        | PermMask::INSERT
        | PermMask::DELETE
        | PermMask::CREATE_ROLE
        | PermMask::CREATE_USER
        | PermMask::GRANT_PERM;
    let (u_o1, r_o1, actor_o1) = spawn_ns_owner(&eng, "owner1", "r_o1", 50, owner_mask, 10);

    let (dup_r, _) = eng
        .create_role(&root, "r_dup", Some(50), PermMask::SELECT)
        .unwrap();
    eng.create_user(&root, "owner_dup", "pw", dup_r).unwrap();
    assert!(matches!(
        eng.transfer_namespace_owner(&root, "owner_dup", 10),
        Err(ZenonError::AuthFailed(_))
    ));

    let (app_r, _) = eng
        .create_role(&actor_o1, "app", Some(200), PermMask::SELECT)
        .unwrap();
    eng.grant_perm(&actor_o1, app_r, Some(77), PermMask::INSERT)
        .unwrap();
    let (app_u, _) = eng.create_user(&actor_o1, "app", "pw_app", app_r).unwrap();

    assert!(matches!(
        eng.revoke_owner_perm(&min_lo, 10, PermMask::INSERT),
        Err(ZenonError::AuthFailed(_))
    ));
    assert!(matches!(
        eng.set_namespace_suspended(&min_lo, 10, true),
        Err(ZenonError::AuthFailed(_))
    ));
    assert!(matches!(
        eng.reset_owner_password(&min_lo, 10, "nope"),
        Err(ZenonError::AuthFailed(_))
    ));

    eng.revoke_owner_perm(&min_hi, 10, PermMask::INSERT)
        .unwrap();
    let snap = eng.snapshot();
    assert_eq!(
        snap.ns_owner(10).unwrap().owner_mask,
        owner_mask & !PermMask::INSERT
    );
    let o1_cache = snap.refresh_session(u_o1).unwrap();
    assert!(!check_base_perm_fast(
        &o1_cache,
        snap.epoch,
        PermMask::INSERT
    ));
    let app_cache = snap.refresh_session(app_u).unwrap();
    assert!(check_perm_fast(&app_cache, &snap, PermMask::SELECT, Some(77)).is_ok());
    assert!(check_perm_fast(&app_cache, &snap, PermMask::INSERT, Some(77)).is_err());
    assert_eq!(
        snap.effective_mask(app_r, 10, Some(77)),
        Some(PermMask::SELECT)
    );

    assert!(matches!(
        eng.grant_owner_perm(&min_hi, 10, PermMask::UPDATE),
        Err(ZenonError::AuthFailed(_))
    ));
    assert!(matches!(
        eng.grant_owner_perm(&root, 10, PermMask::SYSTEM_ADMIN),
        Err(ZenonError::AuthFailed(_))
    ));
    eng.grant_owner_perm(&min_hi, 10, PermMask::INSERT).unwrap();
    let snap = eng.snapshot();
    let app_cache = snap.refresh_session(app_u).unwrap();
    assert!(check_perm_fast(&app_cache, &snap, PermMask::INSERT, Some(77)).is_ok());

    eng.set_namespace_suspended(&min_hi, 10, true).unwrap();
    let snap = eng.snapshot();
    assert!(snap.is_ns_suspended(10));
    assert!(snap.authenticate_user_in_ns(10, "owner1").is_none());
    assert!(snap.authenticate_user_in_ns(10, "app").is_none());
    assert!(snap.refresh_session(app_u).is_err());
    assert!(snap.resolve_session_for_namespace(u_o1, 10).is_err());

    let reloaded = IdentityEngine::new_with_root("ignored", Some(path.clone())).unwrap();
    let rsnap = reloaded.snapshot();
    assert!(rsnap.is_ns_suspended(10));
    assert_eq!(rsnap.ns_owner(10).unwrap().owner_user_id, u_o1);

    eng.set_namespace_suspended(&min_hi, 10, false).unwrap();
    assert!(eng.snapshot().authenticate_user_in_ns(10, "app").is_some());

    eng.reset_owner_password(&min_hi, 10, "new_owner_pw")
        .unwrap();
    assert!(verify_password_direct(
        "new_owner_pw",
        eng.snapshot()
            .authenticate_user_in_ns(10, "owner1")
            .unwrap()
            .5
    ));

    let (too_lo_r, _) = eng
        .create_role(&root, "r_lo", Some(200), PermMask::SELECT)
        .unwrap();
    eng.create_user(&root, "o_lo", "pw", too_lo_r).unwrap();
    assert!(matches!(
        eng.reassign_namespace_owner(&min_hi, 10, "o_lo"),
        Err(ZenonError::AuthFailed(_))
    ));

    let (o2_r, _) = eng
        .create_role(&root, "r_o2", Some(30), PermMask::SELECT)
        .unwrap();
    let (u_o2, _) = eng.create_user(&root, "owner2", "pw2", o2_r).unwrap();
    assert!(matches!(
        eng.reassign_namespace_owner(&min_lo, 10, "owner2"),
        Err(ZenonError::AuthFailed(_))
    ));
    eng.reassign_namespace_owner(&min_hi, 10, "owner2").unwrap();

    let snap = eng.snapshot();
    assert!(snap.authenticate_user_in_ns(0, "owner1").is_none());
    assert!(snap.authenticate_user_in_ns(10, "owner1").is_none());
    assert!(snap.role_slot(r_o1, 10).is_none());
    assert!(snap.authenticate_user_in_ns(0, "owner2").is_none());
    assert!(snap.authenticate_user_in_ns(10, "owner2").is_some());
    assert_eq!(snap.ns_owner(10).unwrap().owner_user_id, u_o2);
    assert_eq!(snap.ns_owner(10).unwrap().owner_mask, PermMask::SELECT);

    let app_cache = snap.refresh_session(app_u).unwrap();
    assert!(check_perm_fast(&app_cache, &snap, PermMask::SELECT, Some(77)).is_ok());
    assert!(check_perm_fast(&app_cache, &snap, PermMask::INSERT, Some(77)).is_err());

    let _ = std::fs::remove_file(&path);
}

/// Verifies ZID1 header count / sparse user_id OOM bomb rejection and O(1) bounded AuthRateLimiter flood eviction.
#[test]
fn zid1_oom_and_dos_evict() {
    let mut bomb = Vec::with_capacity(44);
    bomb.extend_from_slice(&IDENTITY_MAGIC);
    bomb.push(IDENTITY_FORMAT_VERSION);
    bomb.extend_from_slice(&[0u8; 3]);
    bomb.extend_from_slice(&1u64.to_le_bytes());
    bomb.extend_from_slice(&1u32.to_le_bytes());
    bomb.extend_from_slice(&0u32.to_le_bytes());
    bomb.extend_from_slice(&u32::MAX.to_le_bytes());
    bomb.extend_from_slice(&0u32.to_le_bytes());
    bomb.extend_from_slice(&0u32.to_le_bytes());
    bomb.extend_from_slice(&0u32.to_le_bytes());
    let crc = zenon_core::crc32c(&bomb);
    bomb.extend_from_slice(&crc.to_le_bytes());
    assert!(matches!(
        decode_snapshot_bin(&bomb),
        Err(ZenonError::Corruption(_))
    ));

    let mut sparse = Vec::with_capacity(160);
    sparse.extend_from_slice(&IDENTITY_MAGIC);
    sparse.push(IDENTITY_FORMAT_VERSION);
    sparse.extend_from_slice(&[0u8; 3]);
    sparse.extend_from_slice(&1u64.to_le_bytes());
    sparse.extend_from_slice(&2u32.to_le_bytes());
    sparse.extend_from_slice(&0u32.to_le_bytes());
    sparse.extend_from_slice(&0u32.to_le_bytes());
    sparse.extend_from_slice(&1u32.to_le_bytes());
    sparse.extend_from_slice(&0u32.to_le_bytes());
    sparse.extend_from_slice(&(u32::MAX - 1).to_le_bytes());
    sparse.extend_from_slice(&0u32.to_le_bytes());
    sparse.extend_from_slice(&0u16.to_le_bytes());
    sparse.push(1);
    sparse.extend_from_slice(&[0u8; 16 + 4 + 32 + 32]);
    sparse.extend_from_slice(&1u16.to_le_bytes());
    sparse.push(b'x');
    sparse.extend_from_slice(&0u32.to_le_bytes());
    let crc2 = zenon_core::crc32c(&sparse);
    sparse.extend_from_slice(&crc2.to_le_bytes());
    assert!(matches!(
        decode_snapshot_bin(&sparse),
        Err(ZenonError::Corruption(_))
    ));

    let mut rl = AuthRateLimiter::with_config(2, 100, 1_000);
    for i in 0..8_192u32 {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0A00_0000 | i));
        let name = format!("u{i}");
        rl.record_failure(&name, ip, 10_000 + u64::from(i));
    }
    let hot_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99));
    assert_eq!(rl.record_failure("victim", hot_ip, 50_000), 0);
    assert_eq!(rl.record_failure("victim", hot_ip, 50_001), 0);
    let until = rl.record_failure("victim", hot_ip, 50_002);
    assert_eq!(until, 50_102);
    assert!(rl.check_allowed("victim", hot_ip, 50_101).is_err());
    assert!(rl.check_allowed("victim", hot_ip, 50_102).is_ok());
}
