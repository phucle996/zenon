pub mod lkg;
pub mod schema;
mod toml_parser;

pub use lkg::{
    LKG_MAGIC, LKG_VERSION, decode_lkg, encode_lkg, load_lkg, load_with_lkg_fallback, save_lkg,
};
pub use schema::{
    IdentityConfig, NodeConfig, ObservabilityConfig, PeerConfigEntry, StorageConfig, StreamConfig,
    StreamSinkConfig, TlsConfig, TopologyConfig, TransportConfig, WalFileConfig, ZenonConfig,
};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use zenon_core::{ZenonError, bootstrap_probe};

    use super::*;
    use crate::toml_parser::{TomlValue, parse_toml};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(tag: &str) -> PathBuf {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("zenon_config_{tag}_{}_{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parse_example() {
        let example = include_str!("../../../docs/zenon.example.toml");
        let cfg = ZenonConfig::from_toml_str(example).unwrap();
        let hw = bootstrap_probe().unwrap();
        cfg.validate_against_sot(hw).unwrap();

        assert_eq!(cfg, ZenonConfig::default());
        assert_eq!(
            cfg.effective_uds_socket(),
            PathBuf::from("./zenon_data/zenond.sock")
        );
    }

    #[test]
    fn parse_toml_primitives() {
        let doc = parse_toml(
            r#"
# leading comment
[sec]
escaped = "a\"b\\c\nd\te#notcomment" # trailing comment
flag_t = true
flag_f = false
signed = -1_024
arr = ["x,y", "z]w", 42, true,]
"#,
        )
        .unwrap();

        assert_eq!(doc.tables.len(), 1);
        let entries = &doc.tables[0].entries;
        assert_eq!(
            entries[0].value,
            TomlValue::Str("a\"b\\c\nd\te#notcomment".into())
        );
        assert_eq!(entries[1].value, TomlValue::Bool(true));
        assert_eq!(entries[2].value, TomlValue::Bool(false));
        assert_eq!(entries[3].value, TomlValue::Int(-1024));
        assert_eq!(
            entries[4].value,
            TomlValue::Array(vec![
                TomlValue::Str("x,y".into()),
                TomlValue::Str("z]w".into()),
                TomlValue::Int(42),
                TomlValue::Bool(true),
            ])
        );
    }

    #[test]
    fn parse_quorum_config() {
        let src = r#"
[node]
node_id = 2
data_dir = "/var/lib/zenon/n2"
uds_socket = "/run/zenon/n2.sock"
admin_http = "127.0.0.1:9080"

[topology]
mode = "quorum"
peer_listen = "10.0.0.2:9432"
peer_psk = "secret-psk"
max_staleness_ms = 2_500

[[topology.peers]]
id = 1
peer_addr = "10.0.0.1:9432"
client_addr = "10.0.0.1:5432"
role = "voter"
region = "us-east-1"
zone = "us-east-1a"
rack = "r1"

[[topology.peers]]
id = 2
peer_addr = "10.0.0.2:9432"
client_addr = "10.0.0.2:5432"
role = "voter"
region = "us-east-1"
zone = "us-east-1b"
rack = "r2"

[[topology.peers]]
id = 3
peer_addr = "10.0.0.3:9432"
client_addr = "10.0.0.3:5432"
role = "learner"
region = "us-east-1"
zone = "us-east-1c"
rack = "r3"

[transport]
listen = "0.0.0.0:5432"
max_conns = 2_048

[wal]
segment_size_mb = 128
batch_buf_kb = 512

[storage]
seal_threshold = 8_192
logistics_interval_ms = 1_500
max_namespaces = 50_000
max_active_namespaces = 128
ns_idle_evict_ms = 60_000

[identity]
auth_mode = "scram"
user = "admin"
password = "pw"

[tls]
cert_path = "/etc/zenon/server.crt"
key_path = "/etc/zenon/server.key"
client_ca_path = "/etc/zenon/client-ca.crt"
client_auth = "mtls-scram"
ktls_mode = "off"
peer_cert_path = "/etc/zenon/peer.crt"
peer_key_path = "/etc/zenon/peer.key"
peer_ca_path = "/etc/zenon/cluster-ca.crt"
"#;

        let cfg = ZenonConfig::from_toml_str(src).unwrap();
        let hw = bootstrap_probe().unwrap();
        cfg.validate_against_sot(hw).unwrap();

        assert_eq!(cfg.node.node_id, 2);
        assert_eq!(
            cfg.effective_uds_socket(),
            PathBuf::from("/run/zenon/n2.sock")
        );
        assert_eq!(cfg.transport.listen, "0.0.0.0:5432");
        assert_eq!(cfg.topology.peers.len(), 3);
        assert_eq!(cfg.topology.peers[2].role, "learner");
        assert_eq!(cfg.storage.max_namespaces, 50_000);
        assert_eq!(cfg.storage.max_active_namespaces, 128);
        assert_eq!(cfg.storage.ns_idle_evict_ms, 60_000);
    }

    #[test]
    fn reject_invalid_config() {
        let err = ZenonConfig::from_toml_str("[node]\nbogus_key = 1\n").unwrap_err();
        assert!(matches!(err, ZenonError::InvalidArg(ref m) if m.contains("zenon.toml:2:")));

        let err = ZenonConfig::from_toml_str("[unknown_sec]\na = 1\n").unwrap_err();
        assert!(matches!(err, ZenonError::InvalidArg(ref m) if m.contains("zenon.toml:1:")));

        let err = ZenonConfig::from_toml_str("[node]\nnode_id = 1\nnode_id = 2\n").unwrap_err();
        assert!(matches!(err, ZenonError::InvalidArg(ref m) if m.contains("zenon.toml:3:")));

        let err = ZenonConfig::from_toml_str("[node]\ndata_dir = \"unterminated\n").unwrap_err();
        assert!(matches!(err, ZenonError::InvalidArg(ref m) if m.contains("zenon.toml:2:")));

        let err = ZenonConfig::from_toml_str("[node]\nnode_id = 1__2\n").unwrap_err();
        assert!(matches!(err, ZenonError::InvalidArg(ref m) if m.contains("zenon.toml:2:")));

        let mut hw = bootstrap_probe().unwrap().clone();
        hw.kernel.ktls_available = false;

        let mut no_peers = ZenonConfig::default();
        no_peers.topology.mode = "quorum".into();
        no_peers.topology.peer_listen = Some("127.0.0.1:9432".into());
        assert!(matches!(
            no_peers.validate_against_sot(&hw),
            Err(ZenonError::InvalidArg(_))
        ));

        let mut cert_only = ZenonConfig::default();
        cert_only.tls.cert_path = Some(PathBuf::from("/etc/zenon/server.crt"));
        assert!(matches!(
            cert_only.validate_against_sot(&hw),
            Err(ZenonError::InvalidArg(_))
        ));

        let mut mtls_no_ca = ZenonConfig::default();
        mtls_no_ca.tls.cert_path = Some(PathBuf::from("/etc/zenon/server.crt"));
        mtls_no_ca.tls.key_path = Some(PathBuf::from("/etc/zenon/server.key"));
        mtls_no_ca.tls.client_auth = "mtls-cert".into();
        assert!(matches!(
            mtls_no_ca.validate_against_sot(&hw),
            Err(ZenonError::InvalidArg(_))
        ));

        let mut force_ktls = ZenonConfig::default();
        force_ktls.tls.ktls_mode = "force".into();
        assert!(matches!(
            force_ktls.validate_against_sot(&hw),
            Err(ZenonError::KernelUnsupported(_))
        ));

        let mut bad_wal = ZenonConfig::default();
        bad_wal.wal.batch_buf_kb = 6;
        assert!(matches!(
            bad_wal.validate_against_sot(&hw),
            Err(ZenonError::InvalidArg(_))
        ));

        let mut bad_max_ns = ZenonConfig::default();
        bad_max_ns.storage.max_namespaces = 0;
        assert!(matches!(
            bad_max_ns.validate_against_sot(&hw),
            Err(ZenonError::InvalidArg(_))
        ));

        let mut bad_active_ns = ZenonConfig::default();
        bad_active_ns.storage.max_active_namespaces = 0;
        assert!(matches!(
            bad_active_ns.validate_against_sot(&hw),
            Err(ZenonError::InvalidArg(_))
        ));
    }

    #[test]
    fn lkg_roundtrip_and_fallback() {
        let dir = temp_test_dir("lkg");
        let toml_path = dir.join("zenon.toml");
        let lkg_path = dir.join("config.lkg.bin");
        let hw = bootstrap_probe().unwrap();

        let mut cfg = ZenonConfig::default();
        cfg.node.node_id = 7;
        cfg.wal.segment_size_mb = 128;
        let encoded = encode_lkg(&cfg).unwrap();
        assert_eq!(&encoded[0..4], &LKG_MAGIC);
        assert_eq!(encoded[4], LKG_VERSION);
        assert_eq!(decode_lkg(&encoded).unwrap(), cfg);

        let mut tampered = encoded.clone();
        let mid = encoded.len() / 2;
        tampered[mid] ^= 0x01;
        assert!(matches!(
            decode_lkg(&tampered),
            Err(ZenonError::Corruption(_))
        ));

        let valid_toml = "[node]\nnode_id = 7\n[wal]\nsegment_size_mb = 128\n";
        fs::write(&toml_path, valid_toml).unwrap();
        let (loaded, used_lkg) = load_with_lkg_fallback(&toml_path, &lkg_path, hw).unwrap();
        assert!(!used_lkg);
        assert_eq!(loaded.node.node_id, 7);
        assert_eq!(loaded.wal.segment_size_mb, 128);
        assert_eq!(load_lkg(&lkg_path).unwrap(), loaded);

        fs::write(&toml_path, "[node]\nunknown_broken_key = 999\n").unwrap();
        let (recovered, used_lkg) = load_with_lkg_fallback(&toml_path, &lkg_path, hw).unwrap();
        assert!(used_lkg);
        assert_eq!(recovered, loaded);

        let mut broken_lkg = fs::read(&lkg_path).unwrap();
        broken_lkg[10] ^= 0x80;
        fs::write(&lkg_path, broken_lkg).unwrap();
        assert!(load_with_lkg_fallback(&toml_path, &lkg_path, hw).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_transport_listen() {
        let hw = bootstrap_probe().unwrap();
        let cfg = ZenonConfig::from_toml_str(
            r#"
[transport]
listen = "127.0.0.1:5434"
"#,
        )
        .unwrap();
        cfg.validate_against_sot(hw).unwrap();
        assert_eq!(cfg.transport.listen, "127.0.0.1:5434");

        let mut bad_listen = ZenonConfig::default();
        bad_listen.transport.listen = "not-a-socket".into();
        assert!(matches!(
            bad_listen.validate_against_sot(hw),
            Err(ZenonError::InvalidArg(_))
        ));

        for legacy in ["pg_listen", "l4_listen", "native_listen"] {
            let err = ZenonConfig::from_toml_str(&format!(
                "[transport]\n{legacy} = \"127.0.0.1:5432\"\n"
            ))
            .unwrap_err();
            assert!(matches!(err, ZenonError::InvalidArg(_)));
        }
    }
}
