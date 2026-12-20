use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use zenon_config::{
    LKG_MAGIC, LKG_VERSION, ZenonConfig, decode_lkg, encode_lkg, load_lkg, load_with_lkg_fallback,
};
use zenon_core::{ZenonError, bootstrap_probe};
use zenon_transport::{
    CtlOp, CtlStatus, UDS_CTL_HEADER_SIZE, UDS_CTL_MAX_PAYLOAD, UdsClient, UdsListener,
    decode_ctl_frame, encode_ctl_frame, read_ctl_frame, write_ctl_frame,
};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("zenon_p9_{tag}_{}_{seq}", std::process::id()));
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

fn gen_invalid_toml(rng: &mut Rng, idx: usize) -> String {
    let sections = [
        "node",
        "topology",
        "transport",
        "wal",
        "storage",
        "identity",
        "tls",
    ];
    let sec = sections[rng.range(sections.len())];
    match idx % 10 {
        0 => format!("[{sec}]\nunknown_key_{idx} = {}\n", rng.next_u64() % 1000),
        1 => format!("[unknown_sec_{idx}]\nfoo = \"bar\"\n"),
        2 => format!("top_level_{idx} = 42\n[{sec}]\n"),
        3 => format!(
            "[node]\nnode_id = {}\nnode_id = {}\n",
            1 + rng.range(10),
            11 + rng.range(10)
        ),
        4 => format!("[node]\nnode_id = \"not_an_int_{idx}\"\n"),
        5 => format!("[node]\ncores = -{}\n", 1 + rng.range(64)),
        6 => format!("[node]\ndata_dir = \"unterminated_{idx}\n"),
        7 => format!("[node]\ncores = 1__{}\n", rng.range(99)),
        8 => {
            let depth = 9 + rng.range(6);
            format!(
                "[node]\nnode_id = {}1{}\n",
                "[".repeat(depth),
                "]".repeat(depth)
            )
        }
        _ => {
            let base = "[node]\nnode_id = 1\ndata_dir = \"/tmp/z\"\n[wal]\nsegment_size_mb = 64\n[[topology.peers]]\nid = 1\npeer_addr = \"127.0.0.1:9432\"\n";
            let cut = 1 + rng.range(base.len() - 1);
            let mut s = base[..cut].to_string();
            s.push_str(&format!("\x07 = \"bad\\q{idx}"));
            s
        }
    }
}

#[test]
fn theorem16_toml_lkg_and_zctl_fuzz_invariants() {
    let mut rng = Rng::new(0x5A45_4E4F_4E5F_0016);

    for i in 0..300 {
        let bad_toml = gen_invalid_toml(&mut rng, i);
        let res = ZenonConfig::from_toml_str(&bad_toml);
        assert!(
            matches!(res, Err(ZenonError::InvalidArg(_))),
            "expected InvalidArg for malformed TOML #{i}: {bad_toml:?}, got {res:?}"
        );
    }

    let mut hw_no_ktls = bootstrap_probe().unwrap().clone();
    hw_no_ktls.kernel.ktls_available = false;

    let mut force_ktls = ZenonConfig::default();
    force_ktls.tls.ktls_mode = "force".into();
    assert!(matches!(
        force_ktls.validate_against_sot(&hw_no_ktls),
        Err(ZenonError::KernelUnsupported(_))
    ));

    let mut bad_wal = ZenonConfig::default();
    bad_wal.wal.batch_buf_kb = 10;
    assert!(matches!(
        bad_wal.validate_against_sot(&hw_no_ktls),
        Err(ZenonError::InvalidArg(_))
    ));

    let mut bad_quorum = ZenonConfig::default();
    bad_quorum.topology.mode = "quorum".into();
    bad_quorum.topology.peer_listen = Some("127.0.0.1:9432".into());
    assert!(matches!(
        bad_quorum.validate_against_sot(&hw_no_ktls),
        Err(ZenonError::InvalidArg(_))
    ));

    let mut bad_mtls = ZenonConfig::default();
    bad_mtls.tls.cert_path = Some(PathBuf::from("/etc/zenon/s.crt"));
    bad_mtls.tls.key_path = Some(PathBuf::from("/etc/zenon/s.key"));
    bad_mtls.tls.client_auth = "mtls-cert".into();
    assert!(matches!(
        bad_mtls.validate_against_sot(&hw_no_ktls),
        Err(ZenonError::InvalidArg(_))
    ));

    let mut sample_cfg = ZenonConfig::default();
    sample_cfg.node.node_id = 42;
    sample_cfg.wal.segment_size_mb = 256;
    let valid_lkg = encode_lkg(&sample_cfg).unwrap();
    assert_eq!(&valid_lkg[0..4], &LKG_MAGIC);
    assert_eq!(valid_lkg[4], LKG_VERSION);
    assert_eq!(decode_lkg(&valid_lkg).unwrap(), sample_cfg);

    for i in 0..120 {
        let mut mutated = valid_lkg.clone();
        match i % 4 {
            0 => {
                let byte_idx = rng.range(mutated.len());
                let bit = 1u8 << rng.range(8);
                mutated[byte_idx] ^= bit;
            }
            1 => {
                let cut = rng.range(mutated.len());
                mutated.truncate(cut);
            }
            2 => {
                mutated.push((rng.next_u64() & 0xFF) as u8);
            }
            _ => {
                mutated[rng.range(5)] ^= 0xFF;
            }
        }
        assert!(
            matches!(decode_lkg(&mutated), Err(ZenonError::Corruption(_))),
            "expected Corruption for mutated ZCF1 LKG #{i}"
        );
    }

    let all_ops = [
        CtlOp::Ping,
        CtlOp::Status,
        CtlOp::Hardware,
        CtlOp::Metrics,
        CtlOp::Topology,
        CtlOp::IdentityEpoch,
        CtlOp::Seal,
        CtlOp::Snapshot,
        CtlOp::TransferLeader,
        CtlOp::TlsReload,
        CtlOp::TlsRevoke,
        CtlOp::WalStats,
        CtlOp::Shutdown,
    ];
    let all_statuses = [
        CtlStatus::Ok,
        CtlStatus::InvalidArg,
        CtlStatus::Unauthorized,
        CtlStatus::NotFound,
        CtlStatus::InternalError,
        CtlStatus::Unsupported,
    ];
    let mut frame_buf = Vec::new();
    for (idx, &op) in all_ops.iter().enumerate() {
        let status = all_statuses[idx % all_statuses.len()];
        let payload = format!("{{\"op\":\"{}\",\"i\":{idx}}}", op.as_str());
        encode_ctl_frame(op, status, payload.as_bytes(), &mut frame_buf).unwrap();
        assert_eq!(frame_buf.len(), UDS_CTL_HEADER_SIZE + payload.len());
        let (hdr, body) = decode_ctl_frame(&frame_buf).unwrap();
        assert_eq!(hdr.op, op);
        assert_eq!(hdr.status, status);
        assert_eq!(hdr.payload_len as usize, payload.len());
        assert_eq!(body, payload.as_bytes());
    }

    let mut valid_ctl = Vec::new();
    encode_ctl_frame(
        CtlOp::WalStats,
        CtlStatus::Ok,
        b"{\"active_slot\":3,\"lsn\":99123}",
        &mut valid_ctl,
    )
    .unwrap();

    for i in 0..150 {
        let mut mutated = valid_ctl.clone();
        match i % 5 {
            0 => {
                let byte_idx = rng.range(mutated.len());
                let bit = 1u8 << rng.range(8);
                mutated[byte_idx] ^= bit;
            }
            1 => {
                let cut = rng.range(mutated.len());
                mutated.truncate(cut);
            }
            2 => {
                let bad_op = 14u16 + (rng.range(60000) as u16);
                mutated[4..6].copy_from_slice(&bad_op.to_le_bytes());
            }
            3 => {
                let bad_status = 6u16 + (rng.range(60000) as u16);
                mutated[6..8].copy_from_slice(&bad_status.to_le_bytes());
            }
            _ => {
                let too_big = (UDS_CTL_MAX_PAYLOAD as u32) + 1 + (rng.range(1024) as u32);
                mutated[8..12].copy_from_slice(&too_big.to_le_bytes());
            }
        }
        assert!(
            matches!(decode_ctl_frame(&mutated), Err(ZenonError::Corruption(_))),
            "expected Corruption for mutated ZCTL frame #{i}"
        );
    }

    let guard = TempDirGuard::new("lkg_uds");
    let toml_path = guard.path().join("zenon.toml");
    let lkg_path = guard.path().join("config.lkg.bin");

    for gen_id in 1u32..=5 {
        let seg_mb = 64u64 * u64::from(gen_id);
        let max_conns = 512u32 * gen_id;
        let valid_toml = format!(
            "[node]\nnode_id = {gen_id}\ndata_dir = \"/tmp/zenon_g{gen_id}\"\ncores = 1\n[transport]\nmax_conns = {max_conns}\n[wal]\nsegment_size_mb = {seg_mb}\nbatch_buf_kb = 256\n"
        );
        fs::write(&toml_path, &valid_toml).unwrap();
        let (cfg, used_lkg) = load_with_lkg_fallback(&toml_path, &lkg_path, &hw_no_ktls).unwrap();
        assert!(!used_lkg);
        assert_eq!(cfg.node.node_id, gen_id);
        assert_eq!(cfg.wal.segment_size_mb, seg_mb);
        assert_eq!(load_lkg(&lkg_path).unwrap(), cfg);

        let faults = [
            "[node]\ndata_dir = \"truncated\n",
            "[node]\nunknown_bad_field = 999\n",
            "[node]\nnode_id = 9\n[tls]\nktls_mode = \"force\"\n",
        ];
        for fault in faults {
            fs::write(&toml_path, fault).unwrap();
            let (recovered, used_lkg) =
                load_with_lkg_fallback(&toml_path, &lkg_path, &hw_no_ktls).unwrap();
            assert!(used_lkg);
            assert_eq!(recovered, cfg);
        }
    }

    let mut hw_ktls_on = hw_no_ktls.clone();
    hw_ktls_on.kernel.ktls_available = true;
    fs::write(
        &toml_path,
        "[node]\nnode_id = 77\ncores = 1\n[tls]\nktls_mode = \"force\"\n",
    )
    .unwrap();
    let (_, used_lkg) = load_with_lkg_fallback(&toml_path, &lkg_path, &hw_ktls_on).unwrap();
    assert!(!used_lkg);

    fs::write(&toml_path, "[node]\nbogus_after_sot = 1\n").unwrap();
    assert!(load_with_lkg_fallback(&toml_path, &lkg_path, &hw_no_ktls).is_err());

    let mut corrupt_lkg = fs::read(&lkg_path).unwrap();
    let flip_idx = corrupt_lkg.len() / 2;
    corrupt_lkg[flip_idx] ^= 0x40;
    fs::write(&lkg_path, &corrupt_lkg).unwrap();
    assert!(load_with_lkg_fallback(&toml_path, &lkg_path, &hw_ktls_on).is_err());

    let regular_path = guard.path().join("do_not_clobber.dat");
    fs::write(&regular_path, b"important_user_data").unwrap();
    assert!(matches!(
        UdsListener::bind(&regular_path),
        Err(ZenonError::InvalidArg(_))
    ));
    assert_eq!(fs::read(&regular_path).unwrap(), b"important_user_data");

    let symlink_path = guard.path().join("dangling.sock");
    symlink(guard.path().join("missing_target"), &symlink_path).unwrap();
    assert!(matches!(
        UdsListener::bind(&symlink_path),
        Err(ZenonError::InvalidArg(_))
    ));
    assert!(fs::symlink_metadata(&symlink_path).is_ok());

    let sock_path = guard.path().join("zenond.sock");
    let listener = UdsListener::bind(&sock_path).unwrap();
    let mode = fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(listener.accept_verified().unwrap().is_none());

    let expected_uid = listener.allowed_uid();
    let expected_pid = std::process::id() as i32;

    let server = thread::spawn(move || {
        for expected_op in [CtlOp::Ping, CtlOp::Status] {
            let (mut stream, cred) = loop {
                if let Some(pair) = listener.accept_verified().unwrap() {
                    break pair;
                }
                thread::yield_now();
            };
            assert_eq!(cred.uid, expected_uid);
            assert_eq!(cred.pid, expected_pid);

            let mut req_payload = Vec::new();
            let hdr = read_ctl_frame(&mut stream, &mut req_payload).unwrap();
            assert_eq!(hdr.op, expected_op);

            let mut scratch = Vec::new();
            write_ctl_frame(
                &mut stream,
                hdr.op,
                CtlStatus::Ok,
                &req_payload,
                &mut scratch,
            )
            .unwrap();
        }
    });

    for (op, msg) in [
        (CtlOp::Ping, b"ping-check".as_slice()),
        (CtlOp::Status, b"status-check".as_slice()),
    ] {
        let mut client = UdsClient::connect(&sock_path).unwrap();
        let (status, resp) = client.request(op, msg).unwrap();
        assert_eq!(status, CtlStatus::Ok);
        assert_eq!(resp, msg);
    }

    server.join().unwrap();
    assert!(!sock_path.exists());
}
