use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use zenon_server::{AuthMode, ServerConfig, ZenonServer};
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

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "zenond — Zenon OLTP Database Server\n\n\
                     Options:\n\
                     \x20 --listen <addr>          PGv3 listen address (default 127.0.0.1:5432)\n\
                     \x20 --data-dir <path>        Data directory (default ./zenon_data)\n\
                     \x20 --cores <n>              CPU core count (default 1)\n\
                     \x20 --auth <trust|scram>     Authentication mode (default trust)\n\
                     \x20 --user <name>            Username for auth (default zenon)\n\
                     \x20 --password <pass>        Password for scram/cleartext auth\n\
                     \x20 --admin-addr <addr>      Optional HTTP admin listen address\n\
                     \x20 --seal-threshold <rows>  Hot row count threshold to auto-seal Cold-PAX"
                );
                process::exit(0);
            }
            "--listen" => {
                let val = args.next().ok_or("--listen requires an address")?;
                cfg.listen_addr = val
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid --listen '{val}': {e}"))?;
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
                    .ok_or("--auth requires trust|scram|cleartext")?
                    .to_ascii_lowercase();
            }
            "--user" => {
                user = args.next().ok_or("--user requires a username")?;
            }
            "--password" => {
                password = args.next().ok_or("--password requires a password")?;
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

    let caps = server.kernel_caps();
    println!(
        "zenond listening on {} (io_uring: single_issuer={} defer_taskrun={} fixed_files={} send_zc={} accept_multi={} recv_multi={})",
        server.listen_addr(),
        caps.single_issuer,
        caps.defer_taskrun,
        caps.fixed_files,
        caps.send_zc,
        caps.accept_multi,
        caps.recv_multi,
    );
    if let Some(admin) = server.admin_addr() {
        println!("zenond admin HTTP listening on http://{admin}");
    }

    while !STOP_SIGNAL.load(Ordering::Acquire) {
        thread::sleep(Duration::from_millis(100));
    }

    println!("zenond shutting down...");
    server.shutdown();
}
