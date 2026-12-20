use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use zenon_core::{
    ColDef, ColType, DbId, Lsn, NamespaceId, TableId, TableSchema, TabletId, TxId, Value,
    ZenonError, encode_key_into, encode_tuple_into,
};
use zenon_identity::{
    ActorContext, IdentityEngine, PermMask, RoleId, UserId, check_base_perm_fast,
};
use zenon_planner::{CatalogProvider, PhysicalPlan, PlanCache, plan_sql_cached};
use zenon_sim::SimRng;
use zenon_storage::{
    ColdPaxTablet, DEFAULT_NS_ID, HotSealRow, NamespaceLifecycleManager, NamespaceMeta,
    NamespaceQuota, NamespaceState, RowVersionMeta, SYSTEM_NS_ID, decode_cold_pax_tablet,
    decode_manifest, decode_registry_bin, encode_registry_bin, namespace_dir,
    namespace_fanout_bucket_asm,
};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("zenon_p10_{tag}_{}_{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct MockNsCatalog {
    ns_id: u32,
    schema: TableSchema,
}

impl CatalogProvider for MockNsCatalog {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        if self.schema.name.eq_ignore_ascii_case(name) {
            Some(&self.schema)
        } else {
            None
        }
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        if self.schema.id == id {
            Some(&self.schema)
        } else {
            None
        }
    }

    fn schema_epoch(&self) -> u64 {
        1
    }

    fn namespace_id(&self) -> u32 {
        self.ns_id
    }
}

fn test_schema(ns_id: u32, table_id: TableId) -> TableSchema {
    TableSchema::new(
        table_id,
        NamespaceId(ns_id),
        DbId(1),
        "items".into(),
        vec![
            ColDef {
                name: "id".into(),
                col_type: ColType::Int64,
                nullable: false,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "val".into(),
                col_type: ColType::Int64,
                nullable: true,
                fixed_offset: 0,
                var_slot: 0,
            },
            ColDef {
                name: "tag".into(),
                col_type: ColType::Text,
                nullable: true,
                fixed_offset: 0,
                var_slot: 0,
            },
        ],
        vec![0],
        vec![0],
        1,
        true,
    )
}

fn seal_sample_tablet(
    schema: &TableSchema,
    tablet_id: TabletId,
    seed: u64,
    version: i64,
) -> ColdPaxTablet {
    let mut rows: Vec<(Vec<u8>, RowVersionMeta, Vec<u8>)> = Vec::with_capacity(12);
    for row_id in 0..12i64 {
        let mut pk = Vec::with_capacity(9);
        encode_key_into(&[Value::Int64(row_id)], &mut pk);
        let val = (seed as i64)
            .wrapping_mul(31)
            .wrapping_add(row_id * 17 + version);
        let tag = format!("s{seed}_v{version}_r{row_id}");
        let mut payload = Vec::new();
        encode_tuple_into(
            schema,
            &[Value::Int64(row_id), Value::Int64(val), Value::Text(tag)],
            &mut payload,
        )
        .unwrap();
        rows.push((
            pk,
            RowVersionMeta {
                tx_id: TxId(version as u64),
                undo_ptr: 0,
                deleted: false,
                intent_tx: TxId(0),
            },
            payload,
        ));
    }
    let refs: Vec<HotSealRow<'_>> = rows
        .iter()
        .map(|(k, m, p)| HotSealRow {
            key: k,
            meta: *m,
            payload: p,
        })
        .collect();
    (*ColdPaxTablet::seal_from_hot(
        tablet_id,
        schema,
        &refs,
        TxId(version as u64 + 1),
        Vec::new(),
        Vec::new(),
    )
    .unwrap())
    .clone()
}

fn load_snapshot_tablets(snap_dir: &Path) -> Vec<(TableId, ColdPaxTablet)> {
    let manifest_bytes = fs::read(snap_dir.join("manifest.bin")).unwrap();
    let manifest = decode_manifest(&manifest_bytes).unwrap();
    let mut out = Vec::with_capacity(manifest.entries.len());
    for entry in &manifest.entries {
        let pax_path = snap_dir.join(format!("pax_{:016x}.pax", entry.pax_file_id));
        let mut raw = fs::read(&pax_path).unwrap();
        raw.truncate(entry.file_bytes as usize);
        let (decoded_tid, tablet) = decode_cold_pax_tablet(&raw).unwrap();
        assert_eq!(decoded_tid, entry.table_id);
        out.push((decoded_tid, tablet));
    }
    out
}

#[test]
fn phase10_scale_100k_namespaces_boot_and_fanout() {
    const TOTAL_NS: u32 = 100_000;
    const MAX_ACTIVE: usize = 64;
    const HOT_BATCH: u32 = 256;

    let guard = TempDirGuard::new("scale_100k");
    let ns_root = guard.path().join("namespaces");
    fs::create_dir_all(&ns_root).unwrap();

    let mut entries = Vec::with_capacity(TOTAL_NS as usize);
    entries.push(NamespaceMeta {
        ns_id: SYSTEM_NS_ID,
        name: "system".into(),
        state: NamespaceState::Active,
        quota: NamespaceQuota::default(),
        created_at_ms: 0,
        pax_disk_bytes: 0,
        last_active_ms: 0,
    });
    entries.push(NamespaceMeta {
        ns_id: DEFAULT_NS_ID,
        name: "default".into(),
        state: NamespaceState::Dormant,
        quota: NamespaceQuota::default(),
        created_at_ms: 0,
        pax_disk_bytes: 0,
        last_active_ms: 0,
    });
    for id in 2..TOTAL_NS {
        entries.push(NamespaceMeta {
            ns_id: id,
            name: format!("ns_{id:06}"),
            state: NamespaceState::Dormant,
            quota: NamespaceQuota::default(),
            created_at_ms: u64::from(id),
            pax_disk_bytes: 0,
            last_active_ms: 0,
        });
    }

    let encoded = encode_registry_bin(&entries);
    let registry_bytes = encoded.len();
    fs::write(ns_root.join("registry.bin"), &encoded).unwrap();

    let t0 = Instant::now();
    let mut mgr = NamespaceLifecycleManager::open(guard.path(), 200_000, MAX_ACTIVE).unwrap();
    let boot_ms = t0.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(mgr.registry.count(), TOTAL_NS as usize);
    assert_eq!(mgr.active_count(), 0);
    assert_eq!(
        mgr.registry.get_by_id(SYSTEM_NS_ID).unwrap().state,
        NamespaceState::Active
    );
    for probe_id in [1u32, 2, 1_000, 65_535, 65_536, 99_999] {
        assert_eq!(
            mgr.registry.get_by_id(probe_id).unwrap().state,
            NamespaceState::Dormant
        );
    }

    let mut buckets = vec![0u32; 65_536];
    for id in 0..TOTAL_NS {
        let (hi, lo) = namespace_fanout_bucket_asm(id);
        let idx = (usize::from(hi) << 8) | usize::from(lo);
        buckets[idx] += 1;
    }
    let min_bucket = *buckets.iter().min().unwrap();
    let max_bucket = *buckets.iter().max().unwrap();
    assert_eq!(min_bucket, 1);
    assert_eq!(max_bucket, 2);

    let mut now_ms = 10_000u64;
    for offset in 0..HOT_BATCH {
        let ns_id = 2 + offset;
        now_ms += 10;
        mgr.activate_lazy(ns_id, now_ms).unwrap();
    }
    assert_eq!(mgr.active_count(), HOT_BATCH as usize);

    let victims = mgr.collect_hibernation_candidates(now_ms, 100_000);
    assert_eq!(victims.len(), HOT_BATCH as usize - MAX_ACTIVE);
    assert_eq!(victims[0], 2);
    assert_eq!(
        *victims.last().unwrap(),
        2 + (HOT_BATCH - MAX_ACTIVE as u32) - 1
    );

    for &victim_id in &victims {
        mgr.hibernate_namespace(victim_id, &[], Lsn(0), now_ms)
            .unwrap();
        assert!(!mgr.is_active(victim_id));
        assert_eq!(
            mgr.registry.get_by_id(victim_id).unwrap().state,
            NamespaceState::Dormant
        );
    }
    assert!(mgr.active_count() <= MAX_ACTIVE);
    assert_eq!(mgr.active_count(), MAX_ACTIVE);

    println!(
        "[phase10_100k_scale] boot_ms={boot_ms:.2} registry_bytes={registry_bytes} ({:.2} MiB) min_bucket={min_bucket} max_bucket={max_bucket} active_after_lru={}",
        registry_bytes as f64 / (1024.0 * 1024.0),
        mgr.active_count()
    );
}

#[test]
fn phase10_namespace_dst_200_seeds() {
    const SEEDS: u64 = 200;

    let guard = TempDirGuard::new("dst_200");
    let mut binding_checks = 0u64;
    let mut quota_checks = 0u64;
    let mut hibernate_cycles = 0u64;

    let id_engine = IdentityEngine::new_with_root("root_p10_secret", None).unwrap();
    let root = ActorContext::root();
    let (g_admin_role, _) = id_engine
        .create_role(
            &root,
            "sys_global_admin",
            false,
            0,
            Some(5000),
            PermMask::USER_ADMIN | PermMask::SELECT | PermMask::INSERT,
        )
        .unwrap();
    let (u_global, _) = id_engine
        .create_user(&root, "u_global_sys", "pw_g", g_admin_role, 0)
        .unwrap();

    for seed in 0..SEEDS {
        let mut rng =
            SimRng::new(0x5A45_4E10_0000_0000 ^ (seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)));
        let seed_dir = guard.path().join(format!("s_{seed}"));
        let mut mgr = NamespaceLifecycleManager::open(&seed_dir, 64, 8).unwrap();

        assert!(matches!(
            mgr.drop_namespace("system"),
            Err(ZenonError::InvalidArg(_))
        ));

        let ram_a = 4_096 + (rng.next_u64() % 16_384);
        let disk_a = 16_384 + (rng.next_u64() % 65_536);
        let ram_b = 8_192 + (rng.next_u64() % 32_768);
        let disk_b = 32_768 + (rng.next_u64() % 65_536);

        let ns_a_meta = mgr
            .registry
            .create_namespace(
                &format!("alpha_{seed}"),
                None,
                NamespaceQuota {
                    max_ram_bytes: ram_a,
                    max_disk_bytes: disk_a,
                    max_conns: 16,
                    _pad: 0,
                    max_wal_bytes_per_sec: 1_048_576,
                },
                100 + seed,
            )
            .unwrap();
        let ns_b_meta = mgr
            .registry
            .create_namespace(
                &format!("beta_{seed}"),
                None,
                NamespaceQuota {
                    max_ram_bytes: ram_b,
                    max_disk_bytes: disk_b,
                    max_conns: 16,
                    _pad: 0,
                    max_wal_bytes_per_sec: 1_048_576,
                },
                101 + seed,
            )
            .unwrap();
        let ns_drop_meta = mgr
            .registry
            .create_namespace(
                &format!("ephemeral_{seed}"),
                None,
                NamespaceQuota::default(),
                102 + seed,
            )
            .unwrap();

        let ns_a = ns_a_meta.ns_id;
        let ns_b = ns_b_meta.ns_id;
        let ns_drop = ns_drop_meta.ns_id;

        mgr.activate_lazy(ns_drop, 200).unwrap();
        let drop_dir = namespace_dir(&seed_dir, ns_drop);
        assert!(drop_dir.exists());
        assert_eq!(
            mgr.drop_namespace(&format!("ephemeral_{seed}")).unwrap(),
            ns_drop
        );
        assert!(!drop_dir.exists());
        assert!(mgr.registry.get_by_id(ns_drop).is_none());

        let mut reg_bytes = encode_registry_bin(&mgr.registry.list_all());
        let flip_pos = (rng.next_u64() as usize) % reg_bytes.len();
        let flip_bit = 1u8 << ((rng.next_u64() % 8) as u8);
        reg_bytes[flip_pos] ^= flip_bit;
        assert!(matches!(
            decode_registry_bin(&reg_bytes),
            Err(ZenonError::Corruption(_))
        ));

        let ns_a_id_scope = 10_000 + (seed as u32) * 2;
        let ns_b_id_scope = ns_a_id_scope + 1;

        let high_lvl = 100 + (rng.next_u64() % 400) as u16;
        let low_lvl = 1 + (rng.next_u64() % u64::from(high_lvl - 1)) as u16;
        let b_lvl = 10 + (rng.next_u64() % 400) as u16;

        let (r_a_high, _) = id_engine
            .create_role(
                &root,
                &format!("a_high_{seed}"),
                true,
                ns_a_id_scope,
                Some(high_lvl),
                PermMask::USER_ADMIN | PermMask::SELECT | PermMask::INSERT,
            )
            .unwrap();
        let (r_a_peer, _) = id_engine
            .create_role(
                &root,
                &format!("a_peer_{seed}"),
                true,
                ns_a_id_scope,
                Some(high_lvl),
                PermMask::USER_ADMIN | PermMask::SELECT,
            )
            .unwrap();
        let (r_a_low, _) = id_engine
            .create_role(
                &root,
                &format!("a_low_{seed}"),
                true,
                ns_a_id_scope,
                Some(low_lvl),
                PermMask::SELECT,
            )
            .unwrap();
        let (r_b_role, _) = id_engine
            .create_role(
                &root,
                &format!("b_role_{seed}"),
                true,
                ns_b_id_scope,
                Some(b_lvl),
                PermMask::USER_ADMIN | PermMask::SELECT,
            )
            .unwrap();

        let (u_a_high, _) = id_engine
            .create_user(&root, &format!("uh_{seed}"), "pw", r_a_high, ns_a_id_scope)
            .unwrap();
        let (u_a_peer, _) = id_engine
            .create_user(&root, &format!("up_{seed}"), "pw", r_a_peer, ns_a_id_scope)
            .unwrap();
        let (u_target, _) = id_engine
            .create_user(&root, &format!("ut_{seed}"), "pw", r_a_low, ns_a_id_scope)
            .unwrap();

        let snap = id_engine.snapshot();
        assert!(snap.can_access_system(u_global));
        assert!(snap.resolve_session_for_namespace(u_global, 0).is_ok());
        assert!(matches!(
            snap.resolve_session_for_namespace(u_global, ns_a_id_scope),
            Err(ZenonError::NotFound(_))
        ));
        assert!(matches!(
            snap.resolve_session_for_namespace(u_global, ns_b_id_scope),
            Err(ZenonError::NotFound(_))
        ));
        assert!(!snap.can_access_system(u_a_high));
        assert!(matches!(
            snap.resolve_session_for_namespace(u_a_high, 0),
            Err(ZenonError::NotFound(_))
        ));
        assert!(matches!(
            snap.resolve_session_for_namespace(u_a_high, ns_b_id_scope),
            Err(ZenonError::NotFound(_))
        ));

        let actor_high = snap
            .resolve_session_for_namespace(u_a_high, ns_a_id_scope)
            .unwrap()
            .to_actor();
        let actor_peer = snap
            .resolve_session_for_namespace(u_a_peer, ns_a_id_scope)
            .unwrap()
            .to_actor();

        assert!(matches!(
            id_engine.bind_user_namespace(&actor_peer, u_a_high, ns_a_id_scope, r_a_low),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            id_engine.unbind_user_namespace(&actor_peer, u_a_high, ns_a_id_scope),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            id_engine.bind_user_namespace(&actor_high, u_target, ns_b_id_scope, r_b_role),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            id_engine.bind_user_namespace(&actor_high, u_target, 0, g_admin_role),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            id_engine.bind_user_namespace(&actor_high, u_target, ns_a_id_scope, r_a_peer),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            id_engine.bind_user_namespace(&actor_high, u_target, ns_a_id_scope, RoleId::ROOT),
            Err(ZenonError::AuthFailed(_))
        ));
        assert!(matches!(
            id_engine.unbind_user_namespace(&root, UserId::ROOT_USER_ID, 0),
            Err(ZenonError::AuthFailed(_))
        ));

        id_engine
            .bind_user_namespace(&root, u_target, ns_b_id_scope, r_b_role)
            .unwrap();
        let snap2 = id_engine.snapshot();
        let target_bindings = snap2.list_user_namespaces(u_target);
        let unique_ns: HashSet<u32> = target_bindings.iter().map(|&(n, _)| n).collect();
        assert_eq!(unique_ns.len(), target_bindings.len());
        assert_eq!(target_bindings.len(), 2);

        let sess_a = snap2
            .resolve_session_for_namespace(u_target, ns_a_id_scope)
            .unwrap();
        let sess_b = snap2
            .resolve_session_for_namespace(u_target, ns_b_id_scope)
            .unwrap();
        assert_eq!(sess_a.role_id, r_a_low);
        assert_eq!(sess_a.role_level, low_lvl);
        assert!(!check_base_perm_fast(
            &sess_a,
            snap2.epoch,
            PermMask::USER_ADMIN
        ));
        assert!(check_base_perm_fast(&sess_a, snap2.epoch, PermMask::SELECT));
        assert_eq!(sess_b.role_id, r_b_role);
        assert_eq!(sess_b.role_level, b_lvl);
        assert!(check_base_perm_fast(
            &sess_b,
            snap2.epoch,
            PermMask::USER_ADMIN
        ));

        let mut plan_cache = PlanCache::new(16);
        let cat_a = MockNsCatalog {
            ns_id: ns_a_id_scope,
            schema: test_schema(ns_a_id_scope, TableId(10)),
        };
        let cat_b = MockNsCatalog {
            ns_id: ns_b_id_scope,
            schema: test_schema(ns_b_id_scope, TableId(20)),
        };
        let p_a =
            plan_sql_cached(&cat_a, &mut plan_cache, "SELECT id FROM items WHERE id = 1").unwrap();
        let p_b =
            plan_sql_cached(&cat_b, &mut plan_cache, "SELECT id FROM items WHERE id = 1").unwrap();
        assert!(matches!(
            p_a.plan,
            PhysicalPlan::PkPointLookup {
                table_id: TableId(10),
                ..
            }
        ));
        assert!(matches!(
            p_b.plan,
            PhysicalPlan::PkPointLookup {
                table_id: TableId(20),
                ..
            }
        ));

        let epoch_after_unbind = id_engine
            .unbind_user_namespace(&root, u_target, ns_b_id_scope)
            .unwrap();
        assert!(!check_base_perm_fast(
            &sess_b,
            epoch_after_unbind,
            PermMask::SELECT
        ));
        assert!(matches!(
            id_engine
                .snapshot()
                .resolve_session_for_namespace(u_target, ns_b_id_scope),
            Err(ZenonError::NotFound(_))
        ));
        binding_checks += 12;

        mgr.activate_lazy(ns_a, 300).unwrap();
        mgr.activate_lazy(ns_b, 301).unwrap();
        mgr.record_ram_usage(ns_a, ram_a);
        assert!(matches!(
            mgr.check_ram_quota(ns_a, 1),
            Err(ZenonError::QuotaExceeded(_))
        ));
        assert!(matches!(
            mgr.check_disk_quota(ns_a, disk_a + 1),
            Err(ZenonError::QuotaExceeded(_))
        ));
        assert!(mgr.check_ram_quota(ns_b, ram_b).is_ok());
        assert!(mgr.check_disk_quota(ns_b, disk_b).is_ok());
        assert!(mgr.is_active(ns_b));
        quota_checks += 4;

        let table_id = TableId(7);
        let tablet_id = TabletId(1);
        let schema_a = test_schema(ns_a, table_id);
        let cold_v1 = seal_sample_tablet(&schema_a, tablet_id, seed, 1);
        let cold_v2 = seal_sample_tablet(&schema_a, tablet_id, seed, 2);

        {
            let slot = mgr.activate_lazy(ns_a, 400).unwrap();
            slot.pax_store
                .commit_checkpoint(&[(table_id, &cold_v1)], Lsn(100))
                .unwrap();
        }
        let snap_dir = mgr.create_hardlink_snapshot(ns_a, "snap_v1", 401).unwrap();

        let disk_bytes = mgr
            .hibernate_namespace(ns_a, &[(table_id, &cold_v2)], Lsn(200), 402)
            .unwrap();
        assert!(disk_bytes > 0);
        assert!(!mgr.is_active(ns_a));
        assert_eq!(
            mgr.registry.get_by_id(ns_a).unwrap().state,
            NamespaceState::Dormant
        );

        let (reactivated_lsn, reactivated_tablets) = mgr
            .activate_lazy(ns_a, 410)
            .unwrap()
            .pax_store
            .load_all_tablets()
            .unwrap();
        assert_eq!(reactivated_lsn, Lsn(200));
        assert_eq!(reactivated_tablets.len(), 1);
        assert_eq!(reactivated_tablets[0].0, table_id);
        assert_eq!(reactivated_tablets[0].1, cold_v2);

        let snap_tablets = load_snapshot_tablets(&snap_dir);
        assert_eq!(snap_tablets.len(), 1);
        assert_eq!(snap_tablets[0].0, table_id);
        assert_eq!(snap_tablets[0].1, cold_v1);
        hibernate_cycles += 1;
    }

    println!(
        "[phase10_dst_200] seeds={SEEDS} binding_checks={binding_checks} quota_checks={quota_checks} hibernate_cycles={hibernate_cycles}"
    );
}
