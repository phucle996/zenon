pub mod engine;
pub mod format;
pub mod pitr;
pub mod profile;
pub mod target;

pub use engine::{
    BackupReport, BackupRequest, RestoreReport, RestoreRequest, VerifyReport, run_parallel_backup,
    run_parallel_restore, verify_backup,
};
pub use format::{
    AlignedChunkSlab, BackupChunkKind, ChunkIndexEntry, ZBK_END_MAGIC, ZBK_FLAG_AES256GCM,
    ZBK_FLAG_INCREMENTAL, ZBK_FLAG_ZSTD, ZBK_FOOTER_LEN, ZBK_HEADER_LEN, ZBK_MAGIC, ZBK_VERSION,
    ZbkFooter, ZbkHeader, compute_master_sha256, decode_chunk_frame, decode_chunk_index,
    decode_footer, decode_header, encode_chunk_frame, encode_chunk_index, encode_footer,
    encode_header, hex_encode, nt_stage_backup_chunk_asm, sha256_bytes, zbk_parse_footer_asm,
};
pub use pitr::{
    CoreWalArchiveQueue, PitrArchiveGap, PitrGapReason, WalArchiveEntry, WalArchiveHeader,
    ZWAL_MAGIC, ZWAL_VERSION, collect_pitr_wal_segments, decode_wal_archive_segment,
    decode_wal_archive_with_header, encode_wal_archive_segment, replay_archived_wal,
};
pub use profile::{
    BackupProfile, BackupProfileRegistry, BackupTargetKind, DEFAULT_ARCHIVE_MAX_RAM_BYTES,
    DEFAULT_ARCHIVE_TIMEOUT_MS, DEFAULT_CHUNK_SIZE_BYTES, RedactedBackupProfile, ZBP_MAGIC,
    ZBP_VERSION, decode_profiles_bin, encode_profiles_bin, profile_registry_path,
};
pub use target::{BackupTarget, LocalFsTarget, S3Target, TargetBackend};

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use zenon_core::{Lsn, NamespaceId, RaftTerm, Result, TabletId, TxId, ZenonError};
    use zenon_storage::namespace_dir;
    use zenon_wal::{WalRecord, WalRecordKind, encode_record_into, encoded_record_len};

    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("zenon_backup_{label}_{}_{seq}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn seed_multi_ns_data_dir(root: &std::path::Path) {
        std::fs::create_dir_all(root.join("namespaces")).unwrap();
        std::fs::write(root.join("namespaces/registry.bin"), b"ZNS1_REGISTRY_BLOB").unwrap();
        std::fs::write(root.join("identity.bin"), b"ZID1_IDENTITY_BLOB").unwrap();
        std::fs::write(root.join("config.lkg.bin"), b"ZCFG_LKG_BLOB").unwrap();

        let ns0 = namespace_dir(root, 0);
        std::fs::create_dir_all(&ns0).unwrap();
        std::fs::write(
            ns0.join("backup_profiles.bin"),
            b"ZBP1_PROFILES_PLACEHOLDER",
        )
        .unwrap();

        for (ns_id, fill_byte) in [(1u32, 0x31u8), (2u32, 0x62u8)] {
            let pax_dir = namespace_dir(root, ns_id).join("pax");
            std::fs::create_dir_all(&pax_dir).unwrap();
            std::fs::write(
                pax_dir.join("manifest_a.bin"),
                format!("MANIFEST_NS_{ns_id}").into_bytes(),
            )
            .unwrap();
            let mut pax_a = vec![0u8; 40_000];
            for (i, b) in pax_a.iter_mut().enumerate() {
                *b = fill_byte.wrapping_add((i % 251) as u8);
            }
            std::fs::write(pax_dir.join("pax_0000000000000001.pax"), &pax_a).unwrap();

            let mut pax_b = vec![0u8; 18_500];
            for (i, b) in pax_b.iter_mut().enumerate() {
                *b = fill_byte ^ ((i * 13) as u8);
            }
            std::fs::write(pax_dir.join("pax_0000000000000002.pax"), &pax_b).unwrap();
        }
    }

    struct RangeCountingTarget {
        inner: LocalFsTarget,
        range_bytes: AtomicUsize,
        read_all_calls: AtomicUsize,
    }

    impl BackupTarget for RangeCountingTarget {
        fn write_single_archive(&self, name: &str, parts: &[Vec<u8>]) -> Result<String> {
            self.inner.write_single_archive(name, parts)
        }

        fn read_range(&self, name: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
            self.range_bytes.fetch_add(len, Ordering::Relaxed);
            self.inner.read_range(name, offset, len)
        }

        fn read_all(&self, name: &str) -> Result<Vec<u8>> {
            self.read_all_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.read_all(name)
        }

        fn object_len(&self, name: &str) -> Result<u64> {
            self.inner.object_len(name)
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

    #[test]
    fn zbp1_profile_roundtrip_and_redaction() {
        let dir = TempDirGuard::new("zbp1");
        let mut reg = BackupProfileRegistry::open(&dir.0).unwrap();
        assert!(reg.list_redacted().is_empty());

        let secret_aead = [0x42u8; 32];
        let s3_secret = "SUPER_SECRET_KEY_DO_NOT_LEAK";
        reg.upsert(BackupProfile {
            name: "prod-s3".into(),
            target: BackupTargetKind::S3 {
                endpoint: "s3.internal:9000".into(),
                bucket: "zenon-dr".into(),
                prefix: "cluster-a".into(),
                region: "us-east-1".into(),
                access_key: "AKIA_TEST".into(),
                secret_key: s3_secret.into(),
                use_tls: true,
            },
            aead_key: Some(secret_aead),
            zstd_level: 3,
            chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
            pitr_enabled: true,
            archive_timeout_ms: 45_000,
            archive_max_ram_bytes: 64 * 1024 * 1024,
            created_at_ms: 1_700_000_000_000,
        })
        .unwrap();
        reg.upsert(BackupProfile {
            name: "local-nfs".into(),
            target: BackupTargetKind::LocalFs {
                path: "/mnt/nfs/zenon".into(),
            },
            aead_key: None,
            zstd_level: 1,
            chunk_size_bytes: 65_536,
            pitr_enabled: false,
            archive_timeout_ms: 10_000,
            archive_max_ram_bytes: 8 * 1024 * 1024,
            created_at_ms: 1_700_000_001_000,
        })
        .unwrap();

        let bin_path = profile_registry_path(&dir.0);
        let mode = std::fs::metadata(&bin_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let reloaded = BackupProfileRegistry::open(&dir.0).unwrap();
        assert_eq!(reloaded.get("prod-s3").unwrap().aead_key, Some(secret_aead));
        assert!(reloaded.get("local-nfs").is_some());

        let redacted = reloaded.list_redacted();
        assert_eq!(redacted.len(), 2);
        let redacted_json = serde_json::to_string(&redacted).unwrap();
        assert!(!redacted_json.contains(s3_secret));
        assert!(!redacted_json.contains("AKIA_TEST"));
        assert!(
            redacted
                .iter()
                .any(|r| r.name == "prod-s3" && r.encryption_enabled)
        );

        let mut raw = std::fs::read(&bin_path).unwrap();
        raw[16] ^= 0x01;
        assert!(matches!(
            decode_profiles_bin(&raw),
            Err(ZenonError::Corruption(_))
        ));

        let mut reg2 = reloaded;
        assert!(reg2.remove("local-nfs").unwrap());
        assert!(!reg2.remove("missing").unwrap());
        assert_eq!(reg2.list_redacted().len(), 1);
    }

    #[test]
    fn zbk1_parallel_backup_verify_restore_and_selective_ns() {
        let src = TempDirGuard::new("src");
        let bk = TempDirGuard::new("bk");
        let full_dst = TempDirGuard::new("full_dst");
        let sel_dst = TempDirGuard::new("sel_dst");
        let inc_dst = TempDirGuard::new("inc_dst");

        seed_multi_ns_data_dir(&src.0);
        let key = [0x9Au8; 32];
        let target = RangeCountingTarget {
            inner: LocalFsTarget::new(bk.0.clone()),
            range_bytes: AtomicUsize::new(0),
            read_all_calls: AtomicUsize::new(0),
        };

        let report = run_parallel_backup(
            &BackupRequest {
                data_dir: src.0.clone(),
                backup_id: 1001,
                base_archive: None,
                namespace_filter: None,
                worker_threads: 4,
                zstd_level: 3,
                chunk_size_bytes: 16 * 1024,
                aead_key: Some(key),
                checkpoint_lsn: 55_000,
            },
            &target,
        )
        .unwrap();
        assert!(report.total_chunks >= 8);
        assert_eq!(report.reused_chunks, 0);

        let verify = verify_backup(&report.archive_name, Some(key), &target, 4).unwrap();
        assert_eq!(verify.verified_chunks, report.total_chunks);
        assert_eq!(verify.master_sha256_hex, report.master_sha256_hex);

        let archive_path = bk.0.join(&report.archive_name);
        let mut tampered = std::fs::read(&archive_path).unwrap();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        std::fs::write(bk.0.join("tampered.zbk"), &tampered).unwrap();
        assert!(matches!(
            verify_backup("tampered.zbk", Some(key), &target, 4),
            Err(ZenonError::Corruption(_))
        ));

        let full_res = run_parallel_restore(
            &RestoreRequest {
                archive_name: report.archive_name.clone(),
                base_archive: None,
                target_data_dir: full_dst.0.clone(),
                namespace_filter: None,
                aead_key: Some(key),
                worker_threads: 4,
                pitr_to_tx: None,
                pitr_to_ts_ms: None,
            },
            &target,
        )
        .unwrap();
        assert_eq!(full_res.restored_chunks, report.total_chunks);
        for rel in [
            "namespaces/registry.bin",
            "identity.bin",
            "config.lkg.bin",
            "namespaces/00/01/ns_00000001/pax/pax_0000000000000001.pax",
            "namespaces/00/02/ns_00000002/pax/pax_0000000000000002.pax",
        ] {
            assert_eq!(
                std::fs::read(src.0.join(rel)).unwrap(),
                std::fs::read(full_dst.0.join(rel)).unwrap()
            );
        }

        let ns1_sibling_marker = sel_dst
            .0
            .join("namespaces/00/01/ns_00000001/pax/keep.marker");
        std::fs::create_dir_all(ns1_sibling_marker.parent().unwrap()).unwrap();
        std::fs::write(&ns1_sibling_marker, b"UNTOUCHED").unwrap();
        target.range_bytes.store(0, Ordering::Relaxed);
        target.read_all_calls.store(0, Ordering::Relaxed);

        let sel_res = run_parallel_restore(
            &RestoreRequest {
                archive_name: report.archive_name.clone(),
                base_archive: None,
                target_data_dir: sel_dst.0.clone(),
                namespace_filter: Some(NamespaceId(2)),
                aead_key: Some(key),
                worker_threads: 4,
                pitr_to_tx: None,
                pitr_to_ts_ms: None,
            },
            &target,
        )
        .unwrap();
        assert_eq!(target.read_all_calls.load(Ordering::Relaxed), 0);
        assert!(target.range_bytes.load(Ordering::Relaxed) < report.archive_bytes as usize);
        assert!(sel_res.restored_files >= 3);
        assert_eq!(std::fs::read(&ns1_sibling_marker).unwrap(), b"UNTOUCHED");
        assert!(!sel_dst.0.join("identity.bin").exists());
        assert_eq!(
            std::fs::read(
                src.0
                    .join("namespaces/00/02/ns_00000002/pax/pax_0000000000000001.pax")
            )
            .unwrap(),
            std::fs::read(
                sel_dst
                    .0
                    .join("namespaces/00/02/ns_00000002/pax/pax_0000000000000001.pax")
            )
            .unwrap()
        );

        let ns2_pax = namespace_dir(&src.0, 2).join("pax/pax_0000000000000002.pax");
        let mut updated_pax = std::fs::read(&ns2_pax).unwrap();
        updated_pax[0] ^= 0xFF;
        std::fs::write(&ns2_pax, &updated_pax).unwrap();

        let inc_report = run_parallel_backup(
            &BackupRequest {
                data_dir: src.0.clone(),
                backup_id: 1002,
                base_archive: Some(report.archive_name.clone()),
                namespace_filter: None,
                worker_threads: 4,
                zstd_level: 3,
                chunk_size_bytes: 16 * 1024,
                aead_key: Some(key),
                checkpoint_lsn: 60_000,
            },
            &target,
        )
        .unwrap();
        assert!(inc_report.reused_chunks >= 4);
        assert!(inc_report.archive_bytes < report.archive_bytes);

        run_parallel_restore(
            &RestoreRequest {
                archive_name: inc_report.archive_name.clone(),
                base_archive: Some(report.archive_name),
                target_data_dir: inc_dst.0.clone(),
                namespace_filter: None,
                aead_key: Some(key),
                worker_threads: 4,
                pitr_to_tx: None,
                pitr_to_ts_ms: None,
            },
            &target,
        )
        .unwrap();
        assert_eq!(
            std::fs::read(&ns2_pax).unwrap(),
            std::fs::read(
                inc_dst
                    .0
                    .join("namespaces/00/02/ns_00000002/pax/pax_0000000000000002.pax")
            )
            .unwrap()
        );
        assert_eq!(
            std::fs::read(
                src.0
                    .join("namespaces/00/01/ns_00000001/pax/pax_0000000000000001.pax")
            )
            .unwrap(),
            std::fs::read(
                inc_dst
                    .0
                    .join("namespaces/00/01/ns_00000001/pax/pax_0000000000000001.pax")
            )
            .unwrap()
        );
    }

    #[derive(Default)]
    struct MockS3State {
        objects: HashMap<String, Vec<u8>>,
        uploads: HashMap<String, (String, HashMap<usize, Vec<u8>>)>,
        sigv4_seen: usize,
        create_mpu_calls: usize,
        upload_part_calls: usize,
        complete_mpu_calls: usize,
        range_get_calls: usize,
    }

    fn spawn_mock_s3() -> (
        String,
        Arc<Mutex<MockS3State>>,
        Arc<AtomicBool>,
        thread::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let state = Arc::new(Mutex::new(MockS3State::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let st_clone = Arc::clone(&state);
        let stop_clone = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let st = Arc::clone(&st_clone);
                        thread::spawn(move || {
                            handle_mock_s3_conn(&mut stream, &st);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        (addr, state, stop, handle)
    }

    fn handle_mock_s3_conn(stream: &mut std::net::TcpStream, state: &Arc<Mutex<MockS3State>>) {
        let mut raw = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end;
        loop {
            let Ok(n) = stream.read(&mut tmp) else {
                return;
            };
            if n == 0 {
                return;
            }
            raw.extend_from_slice(&tmp[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
        }
        let head = String::from_utf8_lossy(&raw[..header_end - 4]).into_owned();
        let mut lines = head.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("/");
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let content_len: usize = headers
            .get("content-length")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut body = raw[header_end..].to_vec();
        if body.len() < content_len {
            let have = body.len();
            body.resize(content_len, 0);
            let _ = stream.read_exact(&mut body[have..content_len]);
        }

        let (path, query_str) = target.split_once('?').unwrap_or((target, ""));
        let mut query = HashMap::new();
        for pair in query_str.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            query.insert(k.to_string(), v.to_string());
        }

        let mut guard = state.lock().unwrap();
        if headers
            .get("authorization")
            .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256 "))
        {
            guard.sigv4_seen += 1;
        }

        let (status, resp_headers, resp_body): (&str, Vec<(&str, String)>, Vec<u8>) = match method {
            "POST" if query.contains_key("uploads") => {
                guard.create_mpu_calls += 1;
                let uid = format!("uid-{}", guard.create_mpu_calls);
                guard
                    .uploads
                    .insert(uid.clone(), (path.to_string(), HashMap::new()));
                (
                        "200 OK",
                        vec![],
                        format!("<InitiateMultipartUploadResult><UploadId>{uid}</UploadId></InitiateMultipartUploadResult>").into_bytes(),
                    )
            }
            "PUT" if query.contains_key("uploadId") => {
                guard.upload_part_calls += 1;
                let uid = query.get("uploadId").unwrap();
                let pnum: usize = query.get("partNumber").unwrap().parse().unwrap();
                if let Some((_, map)) = guard.uploads.get_mut(uid) {
                    map.insert(pnum, body);
                }
                let etag = format!("\"etag-{pnum}\"");
                ("200 OK", vec![("ETag", etag)], Vec::new())
            }
            "POST" if query.contains_key("uploadId") => {
                guard.complete_mpu_calls += 1;
                let uid = query.get("uploadId").unwrap();
                if let Some((obj_path, map)) = guard.uploads.remove(uid) {
                    let mut pnums: Vec<usize> = map.keys().copied().collect();
                    pnums.sort();
                    let mut assembled = Vec::new();
                    for p in pnums {
                        assembled.extend_from_slice(&map[&p]);
                    }
                    guard.objects.insert(obj_path, assembled);
                }
                (
                    "200 OK",
                    vec![],
                    b"<CompleteMultipartUploadResult/>".to_vec(),
                )
            }
            "PUT" => {
                guard.objects.insert(path.to_string(), body);
                ("200 OK", vec![], Vec::new())
            }
            "HEAD" => match guard.objects.get(path) {
                Some(obj) => (
                    "200 OK",
                    vec![("Content-Length", obj.len().to_string())],
                    Vec::new(),
                ),
                None => ("404 Not Found", vec![], Vec::new()),
            },
            "GET" if query.get("list-type").map(String::as_str) == Some("2") => {
                let prefix = query
                    .get("prefix")
                    .cloned()
                    .unwrap_or_default()
                    .replace("%2F", "/");
                let bucket_prefix = format!("{path}/");
                let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                for full_path in guard.objects.keys() {
                    if let Some(key) = full_path.strip_prefix(&bucket_prefix)
                        && key.starts_with(&prefix)
                    {
                        xml.push_str("<Contents><Key>");
                        xml.push_str(key);
                        xml.push_str("</Key></Contents>");
                    }
                }
                xml.push_str("</ListBucketResult>");
                ("200 OK", vec![], xml.into_bytes())
            }
            "GET" => match guard.objects.get(path).cloned() {
                Some(obj) => {
                    if let Some(range) = headers.get("range") {
                        guard.range_get_calls += 1;
                        let spec = range.strip_prefix("bytes=").unwrap();
                        let (s, e) = spec.split_once('-').unwrap();
                        let start: usize = s.parse().unwrap();
                        let end: usize = e.parse().unwrap();
                        ("206 Partial Content", vec![], obj[start..=end].to_vec())
                    } else {
                        ("200 OK", vec![], obj)
                    }
                }
                None => ("404 Not Found", vec![], Vec::new()),
            },
            _ => ("400 Bad Request", vec![], Vec::new()),
        };
        drop(guard);

        let mut resp = format!("HTTP/1.1 {status}\r\nConnection: close\r\n");
        let has_cl = resp_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
        if !has_cl {
            resp.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
        }
        for (k, v) in resp_headers {
            resp.push_str(&format!("{k}: {v}\r\n"));
        }
        resp.push_str("\r\n");
        let _ = stream.write_all(resp.as_bytes());
        if !resp_body.is_empty() {
            let _ = stream.write_all(&resp_body);
        }
        let _ = stream.flush();
    }

    #[test]
    fn s3_multipart_sigv4_and_range_restore() {
        let src = TempDirGuard::new("s3_src");
        let dst = TempDirGuard::new("s3_dst");
        seed_multi_ns_data_dir(&src.0);

        let (addr, state, stop, server_handle) = spawn_mock_s3();
        let s3 = S3Target {
            endpoint: addr,
            bucket: "zenon-bucket".into(),
            prefix: "node1".into(),
            region: "us-east-1".into(),
            access_key: "AKIA_MOCK".into(),
            secret_key: "SECRET_MOCK".into(),
            use_tls: false,
            upload_threads: 4,
            min_multipart_bytes: 0,
            tls_ca_pem: None,
        };
        let key = [0x33u8; 32];

        let report = run_parallel_backup(
            &BackupRequest {
                data_dir: src.0.clone(),
                backup_id: 2026,
                base_archive: None,
                namespace_filter: None,
                worker_threads: 4,
                zstd_level: 1,
                chunk_size_bytes: 16 * 1024,
                aead_key: Some(key),
                checkpoint_lsn: 999,
            },
            &s3,
        )
        .unwrap();

        let sel = run_parallel_restore(
            &RestoreRequest {
                archive_name: report.archive_name.clone(),
                base_archive: None,
                target_data_dir: dst.0.clone(),
                namespace_filter: Some(NamespaceId(1)),
                aead_key: Some(key),
                worker_threads: 4,
                pitr_to_tx: None,
                pitr_to_ts_ms: None,
            },
            &s3,
        )
        .unwrap();
        assert!(sel.restored_files >= 3);
        assert_eq!(
            std::fs::read(
                src.0
                    .join("namespaces/00/01/ns_00000001/pax/pax_0000000000000001.pax")
            )
            .unwrap(),
            std::fs::read(
                dst.0
                    .join("namespaces/00/01/ns_00000001/pax/pax_0000000000000001.pax")
            )
            .unwrap()
        );
        assert!(
            !dst.0
                .join("namespaces/00/02/ns_00000002/pax/manifest_a.bin")
                .exists()
        );

        stop.store(true, Ordering::Relaxed);
        server_handle.join().unwrap();

        let st = state.lock().unwrap();
        assert!(st.sigv4_seen >= 6);
        assert_eq!(st.create_mpu_calls, 1);
        assert!(st.upload_part_calls >= 4);
        assert_eq!(st.complete_mpu_calls, 1);
        assert!(st.range_get_calls >= 4);
    }

    struct FlakyTarget {
        inner: LocalFsTarget,
        fail_uploads: AtomicBool,
    }

    impl BackupTarget for FlakyTarget {
        fn write_single_archive(&self, name: &str, parts: &[Vec<u8>]) -> Result<String> {
            self.inner.write_single_archive(name, parts)
        }

        fn read_range(&self, name: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
            self.inner.read_range(name, offset, len)
        }

        fn read_all(&self, name: &str) -> Result<Vec<u8>> {
            self.inner.read_all(name)
        }

        fn object_len(&self, name: &str) -> Result<u64> {
            self.inner.object_len(name)
        }

        fn put_wal_archive(&self, name: &str, data: &[u8]) -> Result<()> {
            if self.fail_uploads.load(Ordering::Relaxed) {
                return Err(ZenonError::Timeout("target blackholed".into()));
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

    fn encode_wal_segment_records(recs: &[WalRecord]) -> Vec<u8> {
        let mut out = Vec::new();
        for rec in recs {
            let stride = encoded_record_len(rec.payload.len());
            let mut buf = vec![0u8; stride];
            encode_record_into(&mut buf, rec, rec.tablet_lsn);
            out.extend_from_slice(&buf);
        }
        out
    }

    #[test]
    fn pitr_in_ram_queue_retry_timeout_and_zero_spill() {
        let dir = TempDirGuard::new("pitr");
        let key = [0x77u8; 32];
        let target = FlakyTarget {
            inner: LocalFsTarget::new(dir.0.clone()),
            fail_uploads: AtomicBool::new(true),
        };

        let mut q = CoreWalArchiveQueue::new(0, 1024, 5_000);
        let rec1 = WalRecord {
            kind: WalRecordKind::Put,
            tablet_id: TabletId(1),
            raft_term: RaftTerm(1),
            tablet_lsn: Lsn(10),
            tx_id: TxId(100),
            payload: b"row-1".to_vec(),
        };
        let rec2 = WalRecord {
            kind: WalRecordKind::TxCommit,
            tablet_id: TabletId(1),
            raft_term: RaftTerm(1),
            tablet_lsn: Lsn(20),
            tx_id: TxId(200),
            payload: b"row-2".to_vec(),
        };
        let seg1 = encode_wal_segment_records(std::slice::from_ref(&rec1));
        let seg2 = encode_wal_segment_records(&[rec2]);

        assert!(q.enqueue_sealed_segment(WalArchiveEntry {
            core_id: 0,
            segment_seq: 1,
            min_lsn: 10,
            max_lsn: 10,
            max_tx_id: 100,
            sealed_at_ms: 1_000,
            raw_bytes: seg1,
        }));
        assert_eq!(q.poll_upload(2_000, &target, Some(key), 1), 0);
        assert_eq!(q.pending_count(), 1);
        assert!(q.gaps.is_empty());

        target.fail_uploads.store(false, Ordering::Relaxed);
        assert_eq!(q.poll_upload(3_000, &target, Some(key), 1), 1);
        assert_eq!(q.pending_count(), 0);
        assert_eq!(q.current_ram_bytes, 0);
        assert_eq!(q.archived_count, 1);

        assert!(q.enqueue_sealed_segment(WalArchiveEntry {
            core_id: 0,
            segment_seq: 2,
            min_lsn: 20,
            max_lsn: 20,
            max_tx_id: 200,
            sealed_at_ms: 4_000,
            raw_bytes: seg2,
        }));
        assert_eq!(q.poll_upload(4_100, &target, Some(key), 1), 1);

        target.fail_uploads.store(true, Ordering::Relaxed);
        assert!(q.enqueue_sealed_segment(WalArchiveEntry {
            core_id: 0,
            segment_seq: 3,
            min_lsn: 30,
            max_lsn: 35,
            max_tx_id: 300,
            sealed_at_ms: 10_000,
            raw_bytes: vec![0xAA; 400],
        }));
        assert!(!q.enqueue_sealed_segment(WalArchiveEntry {
            core_id: 0,
            segment_seq: 4,
            min_lsn: 36,
            max_lsn: 40,
            max_tx_id: 400,
            sealed_at_ms: 10_100,
            raw_bytes: vec![0xBB; 900],
        }));
        assert_eq!(q.gaps.len(), 1);
        assert_eq!(q.gaps[0].reason, PitrGapReason::RamBudgetFull);
        assert!(q.current_ram_bytes <= q.max_ram_bytes);

        assert_eq!(q.poll_upload(15_000, &target, Some(key), 1), 0);
        assert_eq!(q.pending_count(), 0);
        assert_eq!(q.current_ram_bytes, 0);
        assert_eq!(q.gaps.len(), 2);
        assert_eq!(q.gaps[1].reason, PitrGapReason::Timeout);

        let (segs, recs) = replay_archived_wal(&target, Some(key), Some(150), None).unwrap();
        assert_eq!(segs.len(), 1);
        assert_eq!(recs, vec![rec1]);
    }
}
