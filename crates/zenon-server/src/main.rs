use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use zenon_server::{
    AuthMode, NodeId, ServerConfig, ZenonServer, parse_peer_specs, parse_topology_mode,
};
use zenon_wire::{DEFAULT_SCRAM_ITERATIONS, ScramCredentials};

static STOP_SIGNAL: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_SIGNAL.store(true, Ordering::Release);
}

fn parse_args() -> std::result::Result<ServerConfig, String> {
    let mut cfg = ServerConfig::default();
    let mut auth_kind = String::from("trust");
    let mut user = String::from("zenon");
    let mut password = String::new();
    let mut root_password: Option<String> = None;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "zenond — Zenon OLTP Database Server\n\n\
                     Options:\n\
                     \x20 --listen <addr>          PGv3 listen address (default 127.0.0.1:5432)\n\
                     \x20 --l4-listen <addr>       Optional L4 32 KiB binary chunk listen address\n\
                     \x20 --data-dir <path>        Data directory (default ./zenon_data)\n\
                     \x20 --cores <n>              CPU core count (default 1)\n\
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
                     \x20 --max-staleness-ms <ms>  Bounded staleness for follower/learner reads (default 5000)"
                );
                process::exit(0);
            }
            "--listen" => {
                let val = args.next().ok_or("--listen requires an address")?;
                cfg.listen_addr = val
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid --listen '{val}': {e}"))?;
            }
            "--l4-listen" => {
                let val = args.next().ok_or("--l4-listen requires an address")?;
                let addr = val
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid --l4-listen '{val}': {e}"))?;
                cfg.l4_listen_addr = Some(addr);
            }
            "--data-dir" => {
                let val = args.next().ok_or("--data-dir requires a path")?;
                cfg.data_dir = PathBuf::from(val);
            }
            "--cores" => {
                let val = args.next().ok_or("--cores requires a number")?;
                cfg.cores = val
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --cores '{val}': {e}"))?
                    .max(1);
            }
            "--auth" => {
                auth_kind = args
                    .next()
                    .ok_or("--auth requires trust|cleartext|scram|identity")?
                    .to_ascii_lowercase();
            }
            "--user" => {
                user = args.next().ok_or("--user requires a username")?;
            }
            "--password" => {
                password = args.next().ok_or("--password requires a password")?;
            }
            "--root-password" => {
                root_password = Some(args.next().ok_or("--root-password requires a password")?);
            }
            "--admin-addr" => {
                let val = args.next().ok_or("--admin-addr requires an address")?;
                let addr = val
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid --admin-addr '{val}': {e}"))?;
                cfg.admin_addr = Some(addr);
            }
            "--seal-threshold" => {
                let val = args.next().ok_or("--seal-threshold requires a number")?;
                cfg.seal_threshold = val
                    .parse::<usize>()
                    .map_err(|e| format!("invalid --seal-threshold '{val}': {e}"))?;
            }
            "--topology" => {
                let val = args.next().ok_or("--topology requires a mode")?;
                cfg.topology_mode = parse_topology_mode(&val)?;
            }
            "--node-id" => {
                let val = args.next().ok_or("--node-id requires a u32")?;
                let id = val
                    .parse::<u32>()
                    .map_err(|e| format!("invalid --node-id '{val}': {e}"))?;
                if id == 0 {
                    return Err("--node-id must be > 0".into());
                }
                cfg.node_id = NodeId(id);
            }
            "--peer-listen" => {
                let val = args.next().ok_or("--peer-listen requires an address")?;
                let addr = val
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid --peer-listen '{val}': {e}"))?;
                cfg.peer_listen_addr = Some(addr);
            }
            "--peers" => {
                let val = args.next().ok_or("--peers requires a peer list")?;
                cfg.peers = parse_peer_specs(&val)?;
            }
            "--peer-psk" => {
                let val = args.next().ok_or("--peer-psk requires a secret")?;
                if val.is_empty() {
                    return Err("--peer-psk must not be empty".into());
                }
                cfg.peer_psk = Some(val.into_bytes());
            }
            "--max-staleness-ms" => {
                let val = args.next().ok_or("--max-staleness-ms requires a number")?;
                cfg.max_staleness_ms = val
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --max-staleness-ms '{val}': {e}"))?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    cfg.auth = match auth_kind.as_str() {
        "trust" => AuthMode::Trust,
        "cleartext" => AuthMode::Cleartext { user, password },
        "scram" | "scram-sha-256" => {
            let creds =
                ScramCredentials::from_password_random_salt(&password, DEFAULT_SCRAM_ITERATIONS)
                    .map_err(|e| format!("failed to derive SCRAM credentials: {e}"))?;
            AuthMode::ScramSha256 { user, creds }
        }
        "identity" => {
            let pw = root_password
                .filter(|s| !s.is_empty())
                .or_else(|| (!password.is_empty()).then_some(password))
                .unwrap_or_else(|| String::from("zenon"));
            AuthMode::Identity { root_password: pw }
        }
        other => return Err(format!("unsupported --auth mode '{other}'")),
    };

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
    println!("zenond listening on {}", server.listen_addr());
    if let Some(l4) = server.l4_listen_addr() {
        println!("zenond L4 binary chunk listening on {l4}");
    }
    if let Some(peer) = server.peer_listen_addr() {
        println!("zenond peer mesh listening on {peer}");
    }
    if let Some(admin) = server.admin_addr() {
        println!("zenond admin HTTP listening on http://{admin}");
    }

    while !STOP_SIGNAL.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(100));
    }

    println!("zenond shutting down...");
    server.shutdown();
}
