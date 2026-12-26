use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use zenon_config::{ZenonConfig, load_with_lkg_fallback, save_lkg};
use zenon_core::probe::bootstrap_probe;
use zenon_identity::{DEFAULT_SCRAM_ITERATIONS, ScramCredentials};
use zenon_server::{
    AuthMode, NodeId, PeerSpec, ServerConfig, TopologyMode, ZenonServer, parse_peer_specs,
    parse_topology_mode,
};
use zenon_tls::{ALPN_ZENON_NATIVE, ALPN_ZENON_PEER, ClientAuthMode, TlsEngine, TlsFilePaths};

static STOP_SIGNAL: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_SIGNAL.store(true, Ordering::Release);
}

#[derive(Default)]
struct CliOverrides {
    config_path: Option<PathBuf>,
    lkg_fallback: bool,
    listen_addr: Option<SocketAddr>,
    data_dir: Option<PathBuf>,
    uds_socket: Option<PathBuf>,
    admin_addr: Option<SocketAddr>,
    seal_threshold: Option<usize>,
    topology_mode: Option<TopologyMode>,
    node_id: Option<NodeId>,
    peer_listen_addr: Option<SocketAddr>,
    peers: Option<Vec<PeerSpec>>,
    peer_psk: Option<Vec<u8>>,
    max_staleness_ms: Option<u64>,
    dead_node_timeout_ms: Option<u64>,
    raft_heartbeat_ms: Option<u64>,
    raft_standby_timeout_ms: Option<u64>,
    raft_election_timeout_ms: Option<u64>,
    auth_kind: Option<String>,
    user: Option<String>,
    password: Option<String>,
    root_password: Option<String>,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    tls_client_ca: Option<PathBuf>,
    tls_client_auth: Option<ClientAuthMode>,
    enable_ktls: Option<bool>,
    peer_tls_cert: Option<PathBuf>,
    peer_tls_key: Option<PathBuf>,
    peer_tls_ca: Option<PathBuf>,
}

fn parse_args() -> std::result::Result<ServerConfig, String> {
    let mut cli = CliOverrides::default();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "zenond — Zenon OLTP Database Server\n\n\
                     Options:\n\
                     \x20 --config <path>          Declarative zenon.toml configuration file\n\
                     \x20 --lkg-fallback           Recover from <data_dir>/config.lkg.bin if --config fails\n\
                     \x20 --uds-socket <path>      Local Unix Domain Socket debugger/control path (0600)\n\
                     \x20 --listen <addr>          Native ZNW1 client listen address (default 127.0.0.1:5432)\n\
                     \x20 --data-dir <path>        Data directory (default ./zenon_data)\n\
                     \x20 --auth <mode>            Authentication mode: trust|cleartext|scram|identity (default trust)\n\
                     \x20 --user <name>            Username for auth (default zenon)\n\
                     \x20 --password <pass>        Password for scram/cleartext/identity auth\n\
                     \x20 --root-password <pass>   Root password for identity auth (defaults to --password or 'zenon')\n\
                     \x20 --admin-addr <addr>      Optional HTTP admin listen address\n\
                     \x20 --seal-threshold <rows>  Hot row count threshold to auto-seal Cold-PAX\n\
                     \x20 --topology <mode>        Topology mode: standalone|quorum|local_async (default standalone)\n\
                     \x20 --node-id <id>           Cluster node ID (default 1)\n\
                     \x20 --peer-listen <addr>     Peer mesh TCP listen address\n\
                     \x20 --peers <specs>          Peers: id=peer_addr:client_addr:role,...\n\
                     \x20 --peer-psk <secret>      Optional pre-shared key for peer authentication\n\
                     \x20 --max-staleness-ms <ms>  Bounded staleness for follower/learner reads (default 5000)\n\
                     \x20 --dead-node-timeout-ms <ms> Dead peer timeout before autonomous live migration (default 3000)\n\
                     \x20 --raft-heartbeat-ms <ms> Raft leader heartbeat interval in ms (default 50)\n\
                     \x20 --raft-standby-timeout-ms <ms> Raft hot-standby election timeout in ms (default 150)\n\
                     \x20 --raft-election-timeout-ms <ms> Raft follower election timeout in ms (default 300)\n\
                     \x20 --tls-cert <path>        Server TLS 1.3 certificate PEM path (ZNW1)\n\
                     \x20 --tls-key <path>         Server TLS 1.3 private key PEM path\n\
                     \x20 --tls-client-ca <path>   Client CA PEM path for mTLS\n\
                     \x20 --tls-client-auth <mode> Client auth: none|mtls-scram|mtls-cert (default none)\n\
                     \x20 --tls-ktls               Enable Linux kTLS offload (auto-detected by default)\n\
                     \x20 --no-ktls                Disable Linux kTLS offload\n\
                     \x20 --peer-tls-cert <path>   Peer mesh mTLS certificate PEM path\n\
                     \x20 --peer-tls-key <path>    Peer mesh mTLS private key PEM path\n\
                     \x20 --peer-tls-ca <path>     Cluster CA PEM path for peer mesh mTLS"
                );
                process::exit(0);
            }
            "--config" => {
                let val = args.next().ok_or("--config requires a path")?;
                cli.config_path = Some(PathBuf::from(val));
            }
            "--lkg-fallback" => {
                cli.lkg_fallback = true;
            }
            "--uds-socket" => {
                let val = args.next().ok_or("--uds-socket requires a path")?;
                cli.uds_socket = Some(PathBuf::from(val));
            }
            "--listen" => {
                let val = args.next().ok_or("--listen requires an address")?;
                cli.listen_addr = Some(
                    val.parse::<SocketAddr>()
                        .map_err(|e| format!("invalid --listen '{val}': {e}"))?,
                );
            }
            "--data-dir" => {
                let val = args.next().ok_or("--data-dir requires a path")?;
                cli.data_dir = Some(PathBuf::from(val));
            }
            "--auth" => {
                cli.auth_kind = Some(
                    args.next()
                        .ok_or("--auth requires trust|cleartext|scram|identity")?
                        .to_ascii_lowercase(),
                );
            }
            "--user" => {
                cli.user = Some(args.next().ok_or("--user requires a username")?);
            }
            "--password" => {
                cli.password = Some(args.next().ok_or("--password requires a password")?);
            }
            "--root-password" => {
                cli.root_password = Some(args.next().ok_or("--root-password requires a password")?);
            }
            "--admin-addr" => {
                let val = args.next().ok_or("--admin-addr requires an address")?;
                cli.admin_addr = Some(
                    val.parse::<SocketAddr>()
                        .map_err(|e| format!("invalid --admin-addr '{val}': {e}"))?,
                );
            }
            "--seal-threshold" => {
                let val = args.next().ok_or("--seal-threshold requires a number")?;
                cli.seal_threshold = Some(
                    val.parse::<usize>()
                        .map_err(|e| format!("invalid --seal-threshold '{val}': {e}"))?,
                );
            }
            "--topology" => {
                let val = args.next().ok_or("--topology requires a mode")?;
                cli.topology_mode = Some(parse_topology_mode(&val)?);
            }
            "--node-id" => {
                let val = args.next().ok_or("--node-id requires a u32")?;
                let id = val
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --node-id '{val}': {e}"))?;
                if id == 0 {
                    return Err("--node-id must be > 0".into());
                }
                cli.node_id = Some(NodeId(id));
            }
            "--peer-listen" => {
                let val = args.next().ok_or("--peer-listen requires an address")?;
                cli.peer_listen_addr = Some(
                    val.parse::<SocketAddr>()
                        .map_err(|e| format!("invalid --peer-listen '{val}': {e}"))?,
                );
            }
            "--peers" => {
                let val = args.next().ok_or("--peers requires a peer list")?;
                cli.peers = Some(parse_peer_specs(&val)?);
            }
            "--peer-psk" => {
                let val = args.next().ok_or("--peer-psk requires a secret")?;
                if val.is_empty() {
                    return Err("--peer-psk must not be empty".into());
                }
                cli.peer_psk = Some(val.into_bytes());
            }
            "--max-staleness-ms" => {
                let val = args.next().ok_or("--max-staleness-ms requires a number")?;
                cli.max_staleness_ms = Some(
                    val.parse::<u64>()
                        .map_err(|e| format!("invalid --max-staleness-ms '{val}': {e}"))?,
                );
            }
            "--dead-node-timeout-ms" => {
                let val = args
                    .next()
                    .ok_or("--dead-node-timeout-ms requires a number")?;
                cli.dead_node_timeout_ms = Some(
                    val.parse::<u64>()
                        .map_err(|e| format!("invalid --dead-node-timeout-ms '{val}': {e}"))?,
                );
            }
            "--raft-heartbeat-ms" => {
                let val = args.next().ok_or("--raft-heartbeat-ms requires a number")?;
                cli.raft_heartbeat_ms = Some(
                    val.parse::<u64>()
                        .map_err(|e| format!("invalid --raft-heartbeat-ms '{val}': {e}"))?,
                );
            }
            "--raft-standby-timeout-ms" => {
                let val = args
                    .next()
                    .ok_or("--raft-standby-timeout-ms requires a number")?;
                cli.raft_standby_timeout_ms = Some(
                    val.parse::<u64>()
                        .map_err(|e| format!("invalid --raft-standby-timeout-ms '{val}': {e}"))?,
                );
            }
            "--raft-election-timeout-ms" => {
                let val = args
                    .next()
                    .ok_or("--raft-election-timeout-ms requires a number")?;
                cli.raft_election_timeout_ms = Some(
                    val.parse::<u64>()
                        .map_err(|e| format!("invalid --raft-election-timeout-ms '{val}': {e}"))?,
                );
            }
            "--tls-cert" => {
                let val = args.next().ok_or("--tls-cert requires a path")?;
                cli.tls_cert = Some(PathBuf::from(val));
            }
            "--tls-key" => {
                let val = args.next().ok_or("--tls-key requires a path")?;
                cli.tls_key = Some(PathBuf::from(val));
            }
            "--tls-client-ca" => {
                let val = args.next().ok_or("--tls-client-ca requires a path")?;
                cli.tls_client_ca = Some(PathBuf::from(val));
            }
            "--tls-client-auth" => {
                let val = args
                    .next()
                    .ok_or("--tls-client-auth requires none|mtls-scram|mtls-cert")?
                    .to_ascii_lowercase();
                cli.tls_client_auth = Some(match val.as_str() {
                    "none" => ClientAuthMode::None,
                    "mtls-scram" => ClientAuthMode::MtlsWithScram,
                    "mtls-cert" => ClientAuthMode::MtlsCertIdentity,
                    other => {
                        return Err(format!(
                            "unsupported --tls-client-auth '{other}' (expected none|mtls-scram|mtls-cert)"
                        ));
                    }
                });
            }
            "--tls-ktls" => {
                cli.enable_ktls = Some(true);
            }
            "--no-ktls" => {
                cli.enable_ktls = Some(false);
            }
            "--peer-tls-cert" => {
                let val = args.next().ok_or("--peer-tls-cert requires a path")?;
                cli.peer_tls_cert = Some(PathBuf::from(val));
            }
            "--peer-tls-key" => {
                let val = args.next().ok_or("--peer-tls-key requires a path")?;
                cli.peer_tls_key = Some(PathBuf::from(val));
            }
            "--peer-tls-ca" => {
                let val = args.next().ok_or("--peer-tls-ca requires a path")?;
                cli.peer_tls_ca = Some(PathBuf::from(val));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let hw = bootstrap_probe().map_err(|e| format!("hardware probe failed: {e}"))?;
    let mut cfg = if let Some(ref config_path) = cli.config_path {
        let lkg_path = if let Some(ref dir) = cli.data_dir {
            dir.join("config.lkg.bin")
        } else if let Ok(parsed) = ZenonConfig::from_toml_file(config_path) {
            parsed.node.data_dir.join("config.lkg.bin")
        } else if let Some(candidate) = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("config.lkg.bin"))
            .filter(|p| p.exists())
        {
            candidate
        } else {
            ZenonConfig::default().node.data_dir.join("config.lkg.bin")
        };

        let zcfg = if cli.lkg_fallback {
            let (loaded, used_lkg) = load_with_lkg_fallback(config_path, &lkg_path, hw)
                .map_err(|e| format!("failed to load config '{}': {e}", config_path.display()))?;
            if used_lkg {
                eprintln!(
                    "zenond warning: config '{}' invalid, recovered from LKG '{}'",
                    config_path.display(),
                    lkg_path.display()
                );
            }
            loaded
        } else {
            let loaded = ZenonConfig::from_toml_file(config_path)
                .map_err(|e| format!("failed to parse config '{}': {e}", config_path.display()))?;
            loaded
                .validate_against_sot(hw)
                .map_err(|e| format!("config validation failed: {e}"))?;
            save_lkg(&lkg_path, &loaded)
                .map_err(|e| format!("failed to persist LKG '{}': {e}", lkg_path.display()))?;
            loaded
        };

        ServerConfig::from_zenon_config(&zcfg, hw)
            .map_err(|e| format!("failed to build server config from zenon.toml: {e}"))?
    } else {
        ServerConfig::default()
    };

    if let Some(addr) = cli.listen_addr {
        cfg.listen_addr = addr;
    }
    if let Some(dir) = cli.data_dir {
        cfg.data_dir = dir;
    }
    cfg.cores = hw.cpu.frontline_cores.len().max(1);
    if let Some(sock) = cli.uds_socket {
        cfg.uds_socket = Some(sock);
    }
    if let Some(addr) = cli.admin_addr {
        cfg.admin_addr = Some(addr);
    }
    if let Some(threshold) = cli.seal_threshold {
        cfg.seal_threshold = threshold;
    }
    if let Some(mode) = cli.topology_mode {
        cfg.topology_mode = mode;
    }
    if let Some(id) = cli.node_id {
        cfg.node_id = id;
    }
    if let Some(addr) = cli.peer_listen_addr {
        cfg.peer_listen_addr = Some(addr);
    }
    if let Some(peers) = cli.peers {
        cfg.peers = peers;
    }
    if let Some(psk) = cli.peer_psk {
        cfg.peer_psk = Some(psk);
    }
    if let Some(ms) = cli.max_staleness_ms {
        cfg.max_staleness_ms = ms;
    }
    if let Some(ms) = cli.dead_node_timeout_ms {
        cfg.dead_node_timeout_ms = ms;
    } else if let Ok(raw) = env::var("ZENON_DEAD_NODE_TIMEOUT_MS")
        && let Ok(ms) = raw.parse::<u64>()
    {
        cfg.dead_node_timeout_ms = ms;
    }
    if let Some(ms) = cli.raft_heartbeat_ms {
        cfg.raft_config.heartbeat_interval_ns = ms.saturating_mul(1_000_000);
    }
    if let Some(ms) = cli.raft_standby_timeout_ms {
        cfg.raft_config.standby_election_timeout_ns = ms.saturating_mul(1_000_000);
        let lease_ms = ms.saturating_sub(20).max(20);
        cfg.raft_config.lease_duration_ns = lease_ms.saturating_mul(1_000_000);
    }
    if let Some(ms) = cli.raft_election_timeout_ms {
        cfg.raft_config.election_timeout_ns = ms.saturating_mul(1_000_000);
    }
    cfg.raft_config
        .validate()
        .map_err(|e| format!("invalid raft timing configuration: {e}"))?;

    let enable_ktls = cli.enable_ktls.unwrap_or(hw.kernel.ktls_available);
    let tls_client_auth = cli.tls_client_auth.unwrap_or(ClientAuthMode::None);

    if cli.tls_cert.is_some() || cli.tls_key.is_some() {
        let cert_path = cli
            .tls_cert
            .ok_or("--tls-cert is required when --tls-key is set")?;
        let key_path = cli
            .tls_key
            .ok_or("--tls-key is required when --tls-cert is set")?;
        let paths = TlsFilePaths {
            cert_path,
            key_path,
            client_ca_path: cli.tls_client_ca,
            peer_ca_path: None,
        };
        let client_engine = TlsEngine::from_files(
            paths,
            tls_client_auth,
            vec![ALPN_ZENON_NATIVE.to_vec()],
            enable_ktls,
        )
        .map_err(|e| format!("failed to initialize client TLS engine: {e}"))?;
        cfg.client_tls = Some(Arc::new(client_engine));
    }

    if cli.peer_tls_cert.is_some() || cli.peer_tls_key.is_some() || cli.peer_tls_ca.is_some() {
        let cert_path = cli
            .peer_tls_cert
            .ok_or("--peer-tls-cert is required for peer mTLS")?;
        let key_path = cli
            .peer_tls_key
            .ok_or("--peer-tls-key is required for peer mTLS")?;
        let ca_path = cli
            .peer_tls_ca
            .ok_or("--peer-tls-ca is required for peer mTLS")?;
        let paths = TlsFilePaths {
            cert_path,
            key_path,
            client_ca_path: Some(ca_path.clone()),
            peer_ca_path: Some(ca_path),
        };
        let peer_engine = TlsEngine::from_files(
            paths,
            ClientAuthMode::MtlsCertIdentity,
            vec![ALPN_ZENON_PEER.to_vec()],
            enable_ktls,
        )
        .map_err(|e| format!("failed to initialize peer TLS engine: {e}"))?;
        cfg.peer_tls = Some(Arc::new(peer_engine));
    }

    if cli.config_path.is_none()
        || cli.auth_kind.is_some()
        || cli.user.is_some()
        || cli.password.is_some()
        || cli.root_password.is_some()
    {
        let auth_kind = cli.auth_kind.unwrap_or_else(|| String::from("trust"));
        let user = cli.user.unwrap_or_else(|| String::from("zenon"));
        let password = cli.password.unwrap_or_default();
        cfg.auth = match auth_kind.as_str() {
            "trust" => AuthMode::Trust,
            "cleartext" => AuthMode::Cleartext { user, password },
            "scram" | "scram-sha-256" => {
                let creds = ScramCredentials::from_password_random_salt(
                    &password,
                    DEFAULT_SCRAM_ITERATIONS,
                )
                .map_err(|e| format!("failed to derive SCRAM credentials: {e}"))?;
                AuthMode::ScramSha256 { user, creds }
            }
            "identity" => {
                let pw = cli
                    .root_password
                    .filter(|s| !s.is_empty())
                    .or_else(|| (!password.is_empty()).then_some(password))
                    .unwrap_or_else(|| String::from("zenon"));
                AuthMode::Identity { root_password: pw }
            }
            other => return Err(format!("unsupported --auth mode '{other}'")),
        };
    }

    Ok(cfg)
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
            process::exit(2);
        }
    };

    // SAFETY: handle_signal only performs a single lock-free atomic store.
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
    }

    let server = match ZenonServer::start(cfg) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("zenond failed to start: {e}");
            process::exit(1);
        }
    };

    println!("zenond hardware: {}", server.hardware().summary_line());
    println!("zenond listening on {} (ZNW1)", server.listen_addr());
    if let Some(peer) = server.peer_listen_addr() {
        println!("zenond peer mesh listening on {peer}");
    }
    if let Some(uds) = server.uds_socket_path() {
        println!("zenond UDS control socket listening on {}", uds.display());
    }
    if let Some(admin) = server.admin_addr() {
        println!("zenond admin HTTP listening on http://{admin}");
    }

    while !STOP_SIGNAL.load(Ordering::Acquire) && !server.is_shutdown() {
        thread::sleep(Duration::from_millis(100));
    }

    println!("zenond shutting down...");
    server.shutdown();
}
