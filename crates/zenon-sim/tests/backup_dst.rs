use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use zenon_backup::{
    BackupProfile, BackupProfileRegistry, BackupRequest, BackupTarget, BackupTargetKind,
    CoreWalArchiveQueue, LocalFsTarget, PitrGapReason, RestoreRequest, WalArchiveEntry,
    ZBK_FOOTER_LEN, ZBK_HEADER_LEN, chunk_object_path, decode_chunk_index, decode_footer,
    decode_profiles_bin, decode_wal_archive_segment, encode_profiles_bin, manifest_object_path,
    run_parallel_backup, run_parallel_restore, verify_backup,
};
use zenon_core::{
    ColDef, ColType, DbId, Lsn, NamespaceId, Result, TableId, TableSchema, TabletId, TxId, Value,
    ZenonError, encode_key_into, encode_tuple_into,
};
use zenon_sim::SimRng;
use zenon_storage::{
    ColdPaxTablet, HotSealRow, NamespaceLifecycleManager, NamespaceQuota, RowVersionMeta,
    decode_cold_pax_tablet, decode_manifest, namespace_dir,
};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("zenon_p11_{tag}_{}_{seq}", std::process::id()));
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

struct RangeCountingTarget {
    inner: LocalFsTarget,
    read_bytes: AtomicUsize,
}

impl RangeCountingTarget {
    fn new(dir: &Path) -> Self {
        Self {
            inner: LocalFsTarget::new(dir.to_path_buf()),
            read_bytes: AtomicUsize::new(0),
        }
    }

    fn reset_counters(&self) {
        self.read_bytes.store(0, Ordering::Relaxed);
    }
}

impl BackupTarget for RangeCountingTarget {
    fn put_object(&self, rel_path: &str, data: &[u8]) -> Result<String> {
        self.inner.put_object(rel_path, data)
    }

    fn get_object(&self, rel_path: &str) -> Result<Vec<u8>> {
        let bytes = self.inner.get_object(rel_path)?;
        self.read_bytes.fetch_add(bytes.len(), Ordering::Relaxed);
        Ok(bytes)
    }

    fn object_len(&self, rel_path: &str) -> Result<u64> {
        self.inner.object_len(rel_path)
    }

    fn put_wal_archive(&self, name: &str, data: &[u8]) -> Result<()> {
        self.inner.put_wal_archive(name, data)
    }

    fn list_wal_archives(&self) -> Result<Vec<String>> {
        self.inner.list_wal_archives()
    }

    fn get_wal_archive(&self, name: &str) -> Result<Vec<u8>> {
        self.inner.get_wal_archive(name)
    }
}

struct FaultyWalTarget {
    inner: LocalFsTarget,
    online: AtomicBool,
}

impl FaultyWalTarget {
    fn new(dir: &Path) -> Self {
        Self {
            inner: LocalFsTarget::new(dir.to_path_buf()),
            online: AtomicBool::new(true),
        }
    }

    fn set_online(&self, online: bool) {
        self.online.store(online, Ordering::Relaxed);
    }
}

impl BackupTarget for FaultyWalTarget {
    fn put_object(&self, rel_path: &str, data: &[u8]) -> Result<String> {
        self.inner.put_object(rel_path, data)
    }

    fn get_object(&self, rel_path: &str) -> Result<Vec<u8>> {
        self.inner.get_object(rel_path)
    }

    fn object_len(&self, rel_path: &str) -> Result<u64> {
        self.inner.object_len(rel_path)
    }

    fn put_wal_archive(&self, name: &str, data: &[u8]) -> Result<()> {
        if !self.online.load(Ordering::Relaxed) {
            return Err(ZenonError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "simulated backup target blackhole",
            )));
        }
        self.inner.put_wal_archive(name, data)
    }

    fn list_wal_archives(&self) -> Result<Vec<String>> {
        self.inner.list_wal_archives()
    }

    fn get_wal_archive(&self, name: &str) -> Result<Vec<u8>> {
        self.inner.get_wal_archive(name)
    }
}

fn seed_multi_ns_source(root: &Path, rng: &mut SimRng) {
    fs::create_dir_all(root.join("namespaces")).unwrap();
    fs::write(root.join("namespaces/registry.bin"), b"ZNS1_REGISTRY_P11").unwrap();
    fs::write(root.join("identity.bin"), b"ZID1_IDENTITY_P11").unwrap();
    fs::write(root.join("config.lkg.bin"), b"ZCF1_CONFIG_P11").unwrap();

    let mut prof_reg = BackupProfileRegistry::open(root).unwrap();
    prof_reg
        .upsert(BackupProfile {
            name: "dr-s3".into(),
            target: BackupTargetKind::S3 {
                endpoint: "s3.dr.local:9000".into(),
                bucket: "zenon-backups".into(),
                prefix: "prod".into(),
                region: "us-east-1".into(),
                access_key: "AKIA_P11".into(),
                secret_key: "SECRET_P11_REDACTED".into(),
                use_tls: true,
            },
            aead_key: Some([0x7Au8; 32]),
            zstd_level: 3,
            chunk_size_bytes: 16_384,
            pitr_enabled: true,
            archive_timeout_ms: 30_000,
            archive_max_ram_bytes: 8 * 1024 * 1024,
            cron_schedule: Some("0 2 * * *".into()),
            created_at_ms: 1_700_000_000_000,
        })
        .unwrap();

    for ns_id in [1u32, 2, 3] {
        let pax_dir = namespace_dir(root, ns_id).join("pax");
        fs::create_dir_all(&pax_dir).unwrap();
        fs::write(
            pax_dir.join("manifest_a.bin"),
            format!("MANIFEST_NS_{ns_id}_GEN1").into_bytes(),
        )
        .unwrap();

        for seg in 1u64..=2 {
            let len = 24_576 + ((rng.next_u64() as usize) % 16_384);
            let mut buf = vec![0u8; len];
            for (i, b) in buf.iter_mut().enumerate() {
                *b = ((ns_id as u8).wrapping_mul(37))
                    ^ ((seg as u8).wrapping_mul(19))
                    ^ ((i.wrapping_mul(13)) as u8);
            }
            fs::write(pax_dir.join(format!("pax_{seg:016x}.pax")), &buf).unwrap();
        }
    }
}

fn collect_tree_files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(rd) = fs::read_dir(cur) else {
            return;
        };
        for entry in rd {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                walk(base, &path, out);
            } else if path.is_file() {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn cow_schema(ns_id: u32, table_id: TableId) -> TableSchema {
    TableSchema::new(
        table_id,
        NamespaceId(ns_id),
        DbId(1),
        "accounts".into(),
        vec![
            ColDef::new("id", ColType::Int64, false),
            ColDef::new("bal", ColType::Int64, false),
            ColDef::new("memo", ColType::Text, true),
        ],
        vec![0],
        zenon_core::PartitionSpec {
            cols: vec![0],
            bucket_count: 1,
            pure_range: true,
        },
    )
}

fn seal_cow_tablet(
    schema: &TableSchema,
    tablet_id: TabletId,
    seed: u64,
    ver: i64,
) -> ColdPaxTablet {
    let mut rows: Vec<(Vec<u8>, RowVersionMeta, Vec<u8>)> = Vec::with_capacity(8);
    for id in 0..8i64 {
        let mut pk = Vec::with_capacity(9);
        encode_key_into(&[Value::Int64(id)], &mut pk);
        let bal = (seed as i64).wrapping_mul(100) + ver * 1_000 + id;
        let memo = format!("s{seed}_v{ver}_r{id}");
        let mut payload = Vec::new();
        encode_tuple_into(
            schema,
            &[Value::Int64(id), Value::Int64(bal), Value::Text(memo)],
            &mut payload,
        )
        .unwrap();
        rows.push((
            pk,
            RowVersionMeta {
                tx_id: TxId(ver as u64),
                undo_ptr: 0,
                flags: zenon_core::RowMetaFlags::LIVE,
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
        TxId(ver as u64 + 1),
        Vec::new(),
        Vec::new(),
    )
    .unwrap())
    .clone()
}

fn read_snapshot_tablets(snap_dir: &Path) -> Vec<(TableId, ColdPaxTablet)> {
    let manifest = decode_manifest(&fs::read(snap_dir.join("manifest.bin")).unwrap()).unwrap();
    let mut out = Vec::with_capacity(manifest.entries.len());
    for entry in &manifest.entries {
        let mut raw =
            fs::read(snap_dir.join(format!("pax_{:016x}.pax", entry.pax_file_id))).unwrap();
        raw.truncate(entry.file_bytes as usize);
        let (tid, tablet) = decode_cold_pax_tablet(&raw).unwrap();
        assert_eq!(tid, entry.table_id);
        out.push((tid, tablet));
    }
    out
}

#[test]
fn zbk1_tamper_restore_dst() {
    let mut rng = SimRng::new(0x5A42_4B31_0000_0011);
    let guard = TempDirGuard::new("zbk1_fuzz");
    let src_dir = guard.path().join("src");
    let target_dir = guard.path().join("target");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();

    seed_multi_ns_source(&src_dir, &mut rng);
    let expected_full = collect_tree_files(&src_dir);
    let aead_key = [0xA5u8; 32];
    let wrong_key = [0x5Au8; 32];
    let target = RangeCountingTarget::new(&target_dir);

    let mut full_archive_name = String::new();
    let mut full_archive_bytes = 0u64;
    for (idx, workers) in [1usize, 2, 4].into_iter().enumerate() {
        let backup_id = 100 + idx as u64;
        let report = run_parallel_backup(
            &BackupRequest {
                data_dir: src_dir.clone(),
                backup_id,
                base_archive: None,
                namespace_filter: None,
                worker_threads: workers,
                zstd_level: 1,
                chunk_size_bytes: 16_384,
                aead_key: Some(aead_key),
                checkpoint_lsn: 500 + idx as u64,
            },
            &target,
        )
        .unwrap();
        assert_eq!(report.reused_chunks, 0);
        assert!(report.total_chunks >= 8);

        let verify = verify_backup(&report.archive_name, Some(aead_key), &target, workers).unwrap();
        assert_eq!(verify.verified_chunks, report.total_chunks);
        assert_eq!(verify.master_sha256_hex, report.master_sha256_hex);

        let restore_dir = guard.path().join(format!("restore_w{workers}"));
        let rrep = run_parallel_restore(
            &RestoreRequest {
                archive_name: report.archive_name.clone(),
                base_archive: None,
                target_data_dir: restore_dir.clone(),
                namespace_filter: None,
                aead_key: Some(aead_key),
                worker_threads: workers,
                pitr_to_tx: None,
                pitr_to_ts_ms: None,
            },
            &target,
        )
        .unwrap();
        assert_eq!(rrep.restored_chunks, report.total_chunks);
        assert_eq!(collect_tree_files(&restore_dir), expected_full);

        full_archive_name = report.archive_name;
        full_archive_bytes = report.archive_bytes;
    }

    let orig_manifest = fs::read(target_dir.join(manifest_object_path(&full_archive_name))).unwrap();
    let footer = decode_footer(&orig_manifest[orig_manifest.len() - ZBK_FOOTER_LEN..]).unwrap();
    let idx_start = footer.index_offset as usize;
    let idx_end = idx_start + footer.index_len as usize;
    let index_entries = decode_chunk_index(&orig_manifest[idx_start..idx_end]).unwrap();
    assert!(index_entries.len() >= 4);

    let live_dir = guard.path().join("live_protected");
    fs::create_dir_all(&live_dir).unwrap();
    let sentinel_path = live_dir.join("sentinel.keep");
    fs::write(&sentinel_path, b"MUST_NEVER_BE_CORRUPTED").unwrap();

    let tamper_dir = guard.path().join("tamper_target");
    fs::create_dir_all(&tamper_dir).unwrap();
    let tamper_target = LocalFsTarget::new(tamper_dir.clone());

    const TAMPER_CASES: usize = 200;
    for case in 0..TAMPER_CASES {
        let name = format!("tampered_{case:03}");
        let case_dir = tamper_dir.join(&name);
        fs::create_dir_all(&case_dir).unwrap();
        for entry in fs::read_dir(target_dir.join(&full_archive_name)).unwrap() {
            let entry = entry.unwrap();
            fs::copy(entry.path(), case_dir.join(entry.file_name())).unwrap();
        }
        let mut test_key = Some(aead_key);

        match case % 6 {
            0 => {
                let m_path = tamper_dir.join(manifest_object_path(&name));
                let mut m = orig_manifest.clone();
                let pos = (rng.next_u64() as usize) % ZBK_HEADER_LEN;
                m[pos] ^= 1u8 << ((rng.next_u64() % 8) as u8);
                fs::write(&m_path, &m).unwrap();
            }
            1 => {
                let pick = (rng.next_u64() as usize) % index_entries.len();
                let c_path = tamper_dir.join(chunk_object_path(&name, index_entries[pick].chunk_id));
                let mut c = fs::read(&c_path).unwrap();
                let pos = (rng.next_u64() as usize) % c.len();
                c[pos] ^= 1u8 << ((rng.next_u64() % 8) as u8);
                fs::write(&c_path, &c).unwrap();
            }
            2 => {
                let m_path = tamper_dir.join(manifest_object_path(&name));
                let mut m = orig_manifest.clone();
                let pos = idx_start + ((rng.next_u64() as usize) % (idx_end - idx_start));
                m[pos] ^= 1u8 << ((rng.next_u64() % 8) as u8);
                fs::write(&m_path, &m).unwrap();
            }
            3 => {
                let m_path = tamper_dir.join(manifest_object_path(&name));
                let mut m = orig_manifest.clone();
                let pos = idx_end + ((rng.next_u64() as usize) % ZBK_FOOTER_LEN);
                m[pos] ^= 1u8 << ((rng.next_u64() % 8) as u8);
                fs::write(&m_path, &m).unwrap();
            }
            4 => {
                let m_path = tamper_dir.join(manifest_object_path(&name));
                let mut m = orig_manifest.clone();
                let cut = (rng.next_u64() as usize) % m.len();
                m.truncate(cut);
                fs::write(&m_path, &m).unwrap();
            }
            _ => {
                if case % 12 == 5 {
                    test_key = Some(wrong_key);
                } else if case % 18 == 11 {
                    test_key = None;
                } else {
                    let a_path = tamper_dir.join(chunk_object_path(&name, index_entries[0].chunk_id));
                    let b_path = tamper_dir.join(chunk_object_path(
                        &name,
                        index_entries[index_entries.len() - 1].chunk_id,
                    ));
                    let bytes_a = fs::read(&a_path).unwrap();
                    let bytes_b = fs::read(&b_path).unwrap();
                    fs::write(&a_path, &bytes_b).unwrap();
                    fs::write(&b_path, &bytes_a).unwrap();
                }
            }
        }

        assert!(
            verify_backup(&name, test_key, &tamper_target, 2).is_err(),
            "verify_backup accepted tampered backup case {case}"
        );
        assert!(
            run_parallel_restore(
                &RestoreRequest {
                    archive_name: name.clone(),
                    base_archive: None,
                    target_data_dir: live_dir.clone(),
                    namespace_filter: None,
                    aead_key: test_key,
                    worker_threads: 2,
                    pitr_to_tx: None,
                    pitr_to_ts_ms: None,
                },
                &tamper_target,
            )
            .is_err(),
            "run_parallel_restore accepted tampered backup case {case}"
        );
        assert_eq!(
            fs::read(&sentinel_path).unwrap(),
            b"MUST_NEVER_BE_CORRUPTED"
        );
        let _ = fs::remove_dir_all(&case_dir);
    }

    let valid_profiles = encode_profiles_bin(&[BackupProfile {
        name: "zbp-fuzz".into(),
        target: BackupTargetKind::LocalFs {
            path: "/mnt/dr".into(),
        },
        aead_key: Some(aead_key),
        zstd_level: 3,
        chunk_size_bytes: 65_536,
        pitr_enabled: true,
        archive_timeout_ms: 15_000,
        archive_max_ram_bytes: 4 * 1024 * 1024,
        cron_schedule: Some("*/30 * * * *".into()),
        created_at_ms: 42,
    }])
    .unwrap();
    assert_eq!(decode_profiles_bin(&valid_profiles).unwrap().len(), 1);

    const ZBP_FUZZ_CASES: usize = 60;
    for case in 0..ZBP_FUZZ_CASES {
        let mut bad = valid_profiles.clone();
        if case % 2 == 0 {
            let pos = (rng.next_u64() as usize) % bad.len();
            bad[pos] ^= 1u8 << ((rng.next_u64() % 8) as u8);
        } else {
            let cut = (rng.next_u64() as usize) % bad.len();
            bad.truncate(cut);
        }
        assert!(
            matches!(decode_profiles_bin(&bad), Err(ZenonError::Corruption(_))),
            "decode_profiles_bin accepted corrupted ZBP1 case {case}"
        );
    }

    let ns2_pax_dir = namespace_dir(&src_dir, 2).join("pax");
    fs::write(ns2_pax_dir.join("manifest_a.bin"), b"MANIFEST_NS_2_GEN2").unwrap();
    fs::write(
        ns2_pax_dir.join("pax_0000000000000002.pax"),
        vec![0xEEu8; 29_000],
    )
    .unwrap();
    let expected_inc = collect_tree_files(&src_dir);

    let inc_report = run_parallel_backup(
        &BackupRequest {
            data_dir: src_dir.clone(),
            backup_id: 200,
            base_archive: Some(full_archive_name.clone()),
            namespace_filter: None,
            worker_threads: 4,
            zstd_level: 1,
            chunk_size_bytes: 16_384,
            aead_key: Some(aead_key),
            checkpoint_lsn: 600,
        },
        &target,
    )
    .unwrap();
    assert!(inc_report.reused_chunks > 0);

    let inc_restore_dir = guard.path().join("restore_inc");
    run_parallel_restore(
        &RestoreRequest {
            archive_name: inc_report.archive_name.clone(),
            base_archive: Some(full_archive_name.clone()),
            target_data_dir: inc_restore_dir.clone(),
            namespace_filter: None,
            aead_key: Some(aead_key),
            worker_threads: 4,
            pitr_to_tx: None,
            pitr_to_ts_ms: None,
        },
        &target,
    )
    .unwrap();
    assert_eq!(collect_tree_files(&inc_restore_dir), expected_inc);

    let sel_dir = guard.path().join("restore_selective");
    let ns1_keep = namespace_dir(&sel_dir, 1).join("pax/keep_ns1.bin");
    let ns3_keep = namespace_dir(&sel_dir, 3).join("pax/keep_ns3.bin");
    fs::create_dir_all(ns1_keep.parent().unwrap()).unwrap();
    fs::create_dir_all(ns3_keep.parent().unwrap()).unwrap();
    fs::write(&ns1_keep, b"NS1_UNTOUCHED").unwrap();
    fs::write(&ns3_keep, b"NS3_UNTOUCHED").unwrap();

    target.reset_counters();
    run_parallel_restore(
        &RestoreRequest {
            archive_name: full_archive_name.clone(),
            base_archive: None,
            target_data_dir: sel_dir.clone(),
            namespace_filter: Some(NamespaceId(2)),
            aead_key: Some(aead_key),
            worker_threads: 2,
            pitr_to_tx: None,
            pitr_to_ts_ms: None,
        },
        &target,
    )
    .unwrap();

    assert!(target.read_bytes.load(Ordering::Relaxed) < full_archive_bytes as usize);
    assert_eq!(fs::read(&ns1_keep).unwrap(), b"NS1_UNTOUCHED");
    assert_eq!(fs::read(&ns3_keep).unwrap(), b"NS3_UNTOUCHED");

    let ns2_prefix = "namespaces/00/02/ns_00000002/";
    for (rel, bytes) in &expected_full {
        if rel.starts_with(ns2_prefix) {
            assert_eq!(fs::read(sel_dir.join(rel)).unwrap(), *bytes);
        }
    }

    println!(
        "[phase11_zbk1_fuzz_dst] tamper_cases={TAMPER_CASES} zbp_fuzz={ZBP_FUZZ_CASES} reused_inc_chunks={} selective_read_bytes={}/{}",
        inc_report.reused_chunks,
        target.read_bytes.load(Ordering::Relaxed),
        full_archive_bytes
    );
}

#[test]
fn pitr_cow_snapshot_dst() {
    const SEEDS: u64 = 150;

    let guard = TempDirGuard::new("pitr_cow_dst");
    let aead_key = [0x3Cu8; 32];
    let mut total_wal_archived = 0u64;
    let mut total_wal_gaps_timeout = 0u64;
    let mut total_wal_gaps_ram = 0u64;
    let mut total_cow_cycles = 0u64;

    for seed in 0..SEEDS {
        let mut rng = SimRng::new(0x5A57_414C_0000_0000 ^ seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let seed_dir = guard.path().join(format!("s_{seed}"));
        let wal_target_dir = seed_dir.join("wal_target");
        let data_dir = seed_dir.join("data");
        fs::create_dir_all(&wal_target_dir).unwrap();
        fs::create_dir_all(&data_dir).unwrap();

        let target = FaultyWalTarget::new(&wal_target_dir);
        let max_ram = 4_096 + ((rng.next_u64() as usize) % 8_192);
        let timeout_ms = 500 + (rng.next_u64() % 1_000);
        let mut queue = CoreWalArchiveQueue::new((seed % 8) as u16, max_ram, timeout_ms);

        let mut expected_transient: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut now_ms = 1_000u64;
        let mut enqueued = 0u64;

        target.set_online(false);
        for seq in 0..3u64 {
            let sz = 512 + ((rng.next_u64() as usize) % 768);
            let mut raw = vec![0u8; sz];
            for (i, b) in raw.iter_mut().enumerate() {
                *b = ((seed as u8).wrapping_add(seq as u8)) ^ (i as u8);
            }
            let entry = WalArchiveEntry {
                core_id: queue.core_id,
                segment_seq: seq,
                min_lsn: seq * 100 + 1,
                max_lsn: (seq + 1) * 100,
                max_tx_id: (seq + 1) * 10,
                sealed_at_ms: now_ms,
                raw_bytes: raw.clone(),
            };
            let ok = queue.enqueue_sealed_segment(entry);
            enqueued += 1;
            assert!(queue.current_ram_bytes <= queue.max_ram_bytes);
            if ok {
                expected_transient.push((seq, raw));
            }
            now_ms += 10;
            let uploaded = queue.poll_upload(now_ms, &target, Some(aead_key), 1);
            assert_eq!(uploaded, 0);
            assert!(queue.current_ram_bytes <= queue.max_ram_bytes);
        }

        target.set_online(true);
        now_ms += 20;
        let recovered = queue.poll_upload(now_ms, &target, Some(aead_key), 1);
        assert_eq!(recovered, expected_transient.len());
        assert_eq!(queue.pending_count(), 0);
        assert_eq!(queue.current_ram_bytes, 0);

        let archived_names = target.list_wal_archives().unwrap();
        assert_eq!(archived_names.len(), expected_transient.len());
        for (name, (_, expected_raw)) in archived_names.iter().zip(expected_transient.iter()) {
            let frame = target.get_wal_archive(name).unwrap();
            let decoded = decode_wal_archive_segment(&frame, Some(aead_key)).unwrap();
            assert_eq!(decoded, *expected_raw);
        }

        target.set_online(false);
        let blackhole_start = now_ms + 100;
        now_ms = blackhole_start;
        for seq in 10..26u64 {
            let sz = 1_024 + ((rng.next_u64() as usize) % 1_536);
            let entry = WalArchiveEntry {
                core_id: queue.core_id,
                segment_seq: seq,
                min_lsn: seq * 100 + 1,
                max_lsn: (seq + 1) * 100,
                max_tx_id: (seq + 1) * 10,
                sealed_at_ms: now_ms,
                raw_bytes: vec![(seq & 0xFF) as u8; sz],
            };
            queue.enqueue_sealed_segment(entry);
            enqueued += 1;
            assert!(queue.current_ram_bytes <= queue.max_ram_bytes);
            now_ms += 5;
        }

        now_ms += timeout_ms + 50;
        let uploaded_after_blackhole = queue.poll_upload(now_ms, &target, Some(aead_key), 1);
        assert_eq!(uploaded_after_blackhole, 0);
        assert_eq!(queue.pending_count(), 0);
        assert_eq!(queue.current_ram_bytes, 0);
        assert_eq!(queue.archived_count + queue.gaps.len() as u64, enqueued);
        assert!(
            queue
                .gaps
                .iter()
                .any(|g| g.reason == PitrGapReason::Timeout)
        );
        assert!(
            queue
                .gaps
                .iter()
                .any(|g| g.reason == PitrGapReason::RamBudgetFull)
        );
        assert!(!data_dir.join("wal_spill").exists());

        total_wal_archived += queue.archived_count;
        total_wal_gaps_timeout += queue
            .gaps
            .iter()
            .filter(|g| g.reason == PitrGapReason::Timeout)
            .count() as u64;
        total_wal_gaps_ram += queue
            .gaps
            .iter()
            .filter(|g| g.reason == PitrGapReason::RamBudgetFull)
            .count() as u64;

        let mut mgr = NamespaceLifecycleManager::open(&data_dir, 64, 16).unwrap();
        let ns_a = mgr
            .registry
            .create_namespace(&format!("ns_a_{seed}"), None, NamespaceQuota::default(), 1)
            .unwrap()
            .ns_id;
        let ns_b = mgr
            .registry
            .create_namespace(&format!("ns_b_{seed}"), None, NamespaceQuota::default(), 2)
            .unwrap()
            .ns_id;

        let tid = TableId(1);
        let tab = TabletId(1);
        let schema_a = cow_schema(ns_a, tid);
        let schema_b = cow_schema(ns_b, tid);

        let a_v1 = seal_cow_tablet(&schema_a, tab, seed, 1);
        let a_v2 = seal_cow_tablet(&schema_a, tab, seed, 2);
        let a_v3 = seal_cow_tablet(&schema_a, tab, seed, 3);
        let a_v4 = seal_cow_tablet(&schema_a, tab, seed, 4);
        let b_v1 = seal_cow_tablet(&schema_b, tab, seed + 999, 1);

        mgr.activate_lazy(ns_a, 10)
            .unwrap()
            .pax_store
            .commit_checkpoint(&[(tid, &a_v1)], Lsn(10))
            .unwrap();
        mgr.activate_lazy(ns_b, 11)
            .unwrap()
            .pax_store
            .commit_checkpoint(&[(tid, &b_v1)], Lsn(11))
            .unwrap();

        mgr.create_hardlink_snapshot(ns_a, "s1", 12).unwrap();

        mgr.activate_lazy(ns_a, 13)
            .unwrap()
            .pax_store
            .commit_checkpoint(&[(tid, &a_v2)], Lsn(20))
            .unwrap();
        let s2_dir = mgr.create_hardlink_snapshot(ns_a, "s2", 14).unwrap();

        let ns_clone = mgr
            .clone_from_snapshot(ns_a, "s1", &format!("clone_a_{seed}"), 15)
            .unwrap();

        mgr.rollback_to_snapshot(ns_a, "s1", 16).unwrap();
        let (_, a_after_rb) = mgr
            .activate_lazy(ns_a, 17)
            .unwrap()
            .pax_store
            .load_all_tablets()
            .unwrap();
        assert_eq!(a_after_rb, vec![(tid, a_v1.clone())]);

        mgr.activate_lazy(ns_clone, 18)
            .unwrap()
            .pax_store
            .commit_checkpoint(&[(tid, &a_v3)], Lsn(30))
            .unwrap();

        mgr.drop_snapshot(ns_a, "s1").unwrap();
        assert!(
            mgr.list_snapshots(ns_a)
                .unwrap()
                .iter()
                .all(|s| s.name != "s1")
        );

        mgr.activate_lazy(ns_a, 19)
            .unwrap()
            .pax_store
            .commit_checkpoint(&[(tid, &a_v4)], Lsn(40))
            .unwrap();

        let (_, a_final) = mgr
            .activate_lazy(ns_a, 20)
            .unwrap()
            .pax_store
            .load_all_tablets()
            .unwrap();
        let (_, clone_final) = mgr
            .activate_lazy(ns_clone, 21)
            .unwrap()
            .pax_store
            .load_all_tablets()
            .unwrap();
        let (_, b_final) = mgr
            .activate_lazy(ns_b, 22)
            .unwrap()
            .pax_store
            .load_all_tablets()
            .unwrap();
        let s2_tablets = read_snapshot_tablets(&s2_dir);

        assert_eq!(a_final, vec![(tid, a_v4)]);
        assert_eq!(clone_final, vec![(tid, a_v3)]);
        assert_eq!(b_final, vec![(tid, b_v1)]);
        assert_eq!(s2_tablets, vec![(tid, a_v2)]);
        total_cow_cycles += 1;
    }

    println!(
        "[phase11_pitr_cow_dst] seeds={SEEDS} wal_archived={total_wal_archived} gaps_timeout={total_wal_gaps_timeout} gaps_ram={total_wal_gaps_ram} cow_cycles={total_cow_cycles}"
    );
}
