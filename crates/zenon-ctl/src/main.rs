use std::env;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process;

use zenon_config::ZenonConfig;
use zenon_core::probe::bootstrap_probe;
use zenon_transport::{CtlOp, CtlStatus, UdsClient};

const DEFAULT_UDS_SOCKET: &str = "./zenon_data/zenond.sock";

fn usage_text() -> &'static str {
    "zenonctl — Standalone Zenon UDS Debugger & Control CLI\n\n\
     Usage:\n\
     \x20 zenonctl config validate <zenon.toml>\n\
     \x20 zenonctl attach <socket_path>\n\
     \x20 zenonctl [--socket <path>] [--pretty] <command> [args...]\n\n\
     Commands:\n\
     \x20 ping                       Health check over UDS\n\
     \x20 status                     Node status, epochs, PAX manifest generation\n\
     \x20 hardware                   Probed BootstrapHardwareProfile JSON\n\
     \x20 metrics                    Full AdminStats JSON\n\
     \x20 topology                   Cluster topology & Raft view JSON\n\
     \x20 identity                   Identity epoch & user/role counts\n\
     \x20 namespaces                 Namespace registry, states, and RAM/PAX usage\n\
     \x20 wal                        WAL & PAX checkpoint stats\n\
     \x20 seal                       Force synchronous Cold-PAX seal & checkpoint\n\
     \x20 snapshot <name>            Capture CoW snapshot\n\
     \x20 transfer-leader <node_id>  Transfer Raft leadership to target node\n\
     \x20 tls reload                 Hot-reload TLS certificates from files\n\
     \x20 tls revoke <hex_serial>    Revoke client/peer certificate serial immediately\n\
     \x20 shutdown                   Gracefully shut down zenond\n\
     \x20 attach [socket_path]       Open interactive debugger REPL (alias: repl)\n\
     \x20 config validate <path>     Validate zenon.toml offline against hardware SOT"
}

fn repl_help_text() -> &'static str {
    "Commands:\n\
     \x20 ping | status | hardware | metrics | topology | identity | namespaces | wal\n\
     \x20 seal | snapshot <name> | transfer-leader <node_id>\n\
     \x20 tls reload | tls revoke <hex_serial> | shutdown\n\
     \x20 config validate <path> | help | quit | exit"
}

fn status_name(status: CtlStatus) -> &'static str {
    match status {
        CtlStatus::Ok => "ok",
        CtlStatus::InvalidArg => "invalid-arg",
        CtlStatus::Unauthorized => "unauthorized",
        CtlStatus::NotFound => "not-found",
        CtlStatus::InternalError => "internal-error",
        CtlStatus::Unsupported => "unsupported",
    }
}

fn validate_config_file(path: &Path) -> Result<String, String> {
    let hw = bootstrap_probe().map_err(|e| format!("hardware probe failed: {e}"))?;
    let cfg = ZenonConfig::from_toml_file(path).map_err(|e| e.to_string())?;
    cfg.validate_against_sot(hw).map_err(|e| e.to_string())?;
    let l4 = cfg.transport.l4_listen.as_deref().unwrap_or("disabled");
    Ok(format!(
        "OK node_id={} mode={} cores={} pg={} l4={} uds={}",
        cfg.node.node_id,
        cfg.topology.mode,
        hw.cpu.frontline_cores.len().max(1),
        cfg.transport.pg_listen,
        l4,
        cfg.effective_uds_socket().display()
    ))
}

fn parse_ctl_command(tokens: &[&str]) -> Result<(CtlOp, Vec<u8>), String> {
    match tokens {
        ["ping"] => Ok((CtlOp::Ping, Vec::new())),
        ["status"] => Ok((CtlOp::Status, Vec::new())),
        ["hardware"] => Ok((CtlOp::Hardware, Vec::new())),
        ["metrics"] => Ok((CtlOp::Metrics, Vec::new())),
        ["topology"] => Ok((CtlOp::Topology, Vec::new())),
        ["identity"] => Ok((CtlOp::IdentityEpoch, Vec::new())),
        ["namespaces"] => Ok((CtlOp::Namespaces, Vec::new())),
        ["wal"] => Ok((CtlOp::WalStats, Vec::new())),
        ["seal"] => Ok((CtlOp::Seal, Vec::new())),
        ["snapshot", name] => {
            if name.is_empty() {
                return Err("snapshot requires a non-empty <name>".into());
            }
            Ok((CtlOp::Snapshot, name.as_bytes().to_vec()))
        }
        ["snapshot", ..] => Err("usage: snapshot <name>".into()),
        ["transfer-leader", node_id] => {
            let parsed = node_id
                .parse::<u32>()
                .map_err(|_| format!("invalid node_id '{node_id}' (expected positive integer)"))?;
            if parsed == 0 {
                return Err("node_id must be > 0".into());
            }
            Ok((CtlOp::TransferLeader, parsed.to_string().into_bytes()))
        }
        ["transfer-leader", ..] => Err("usage: transfer-leader <node_id>".into()),
        ["tls", "reload"] => Ok((CtlOp::TlsReload, Vec::new())),
        ["tls", "revoke", hex_serial] => {
            if hex_serial.is_empty() {
                return Err("tls revoke requires <hex_serial>".into());
            }
            Ok((CtlOp::TlsRevoke, hex_serial.as_bytes().to_vec()))
        }
        ["tls", ..] => Err("usage: tls reload | tls revoke <hex_serial>".into()),
        ["shutdown"] => Ok((CtlOp::Shutdown, Vec::new())),
        [] => Err("missing command".into()),
        [cmd, ..] => Err(format!("unknown command '{cmd}'")),
    }
}

fn format_response_body(body: &[u8], pretty: bool) -> String {
    if pretty
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(body)
        && let Ok(formatted) = serde_json::to_string_pretty(&val)
    {
        return formatted;
    }
    String::from_utf8_lossy(body).into_owned()
}

fn print_ctl_reply(status: CtlStatus, body: &[u8], pretty: bool) -> bool {
    let text = format_response_body(body, pretty);
    if status == CtlStatus::Ok {
        println!("{text}");
        true
    } else {
        eprintln!("[{}] {text}", status_name(status));
        false
    }
}

fn run_repl(socket_path: &Path, pretty: bool) -> i32 {
    let mut client = match UdsClient::connect(socket_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to connect to {}: {e}", socket_path.display());
            return 1;
        }
    };

    let stdin = io::stdin();
    let interactive = stdin.is_terminal();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout();
    let mut line = String::new();

    loop {
        if interactive {
            let _ = write!(stdout, "zenon> ");
            let _ = stdout.flush();
        }
        line.clear();
        let n = match reader.read_line(&mut line) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("error: stdin read failed: {e}");
                return 1;
            }
        };
        if n == 0 {
            break;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        match tokens.as_slice() {
            ["quit"] | ["exit"] => break,
            ["help"] => {
                println!("{}", repl_help_text());
                continue;
            }
            ["config", "validate", path] => match validate_config_file(Path::new(path)) {
                Ok(summary) => println!("{summary}"),
                Err(msg) => eprintln!("error: {msg}"),
            },
            ["config", ..] => {
                eprintln!("error: usage: config validate <zenon.toml>");
            }
            _ => {
                let (op, payload) = match parse_ctl_command(&tokens) {
                    Ok(cmd) => cmd,
                    Err(msg) => {
                        eprintln!("error: {msg}");
                        continue;
                    }
                };
                match client.request(op, &payload) {
                    Ok((status, body)) => {
                        let ok = print_ctl_reply(status, &body, pretty);
                        if ok && op == CtlOp::Shutdown {
                            break;
                        }
                    }
                    Err(first_err) => {
                        if op == CtlOp::Shutdown {
                            eprintln!("error: {first_err}");
                            break;
                        }
                        match UdsClient::connect(socket_path).and_then(|mut fresh| {
                            let res = fresh.request(op, &payload)?;
                            Ok((fresh, res))
                        }) {
                            Ok((fresh, (status, body))) => {
                                client = fresh;
                                print_ctl_reply(status, &body, pretty);
                            }
                            Err(e) => {
                                eprintln!("error: {e}");
                            }
                        }
                    }
                }
            }
        }
    }
    0
}

fn run() -> i32 {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() {
        eprintln!("{}", usage_text());
        return 2;
    }

    let mut socket_path: Option<PathBuf> = None;
    let mut pretty = false;
    let mut positional: Vec<&str> = Vec::with_capacity(raw_args.len());

    let mut idx = 0usize;
    while idx < raw_args.len() {
        let arg = raw_args[idx].as_str();
        match arg {
            "-h" | "--help" => {
                println!("{}", usage_text());
                return 0;
            }
            "--pretty" => {
                pretty = true;
                idx += 1;
            }
            "-s" | "--socket" => {
                let Some(val) = raw_args.get(idx + 1) else {
                    eprintln!("error: {arg} requires a socket path");
                    return 2;
                };
                socket_path = Some(PathBuf::from(val));
                idx += 2;
            }
            _ if arg.starts_with("--socket=") => {
                let val = &arg["--socket=".len()..];
                if val.is_empty() {
                    eprintln!("error: --socket requires a non-empty path");
                    return 2;
                }
                socket_path = Some(PathBuf::from(val));
                idx += 1;
            }
            _ => {
                positional.push(arg);
                idx += 1;
            }
        }
    }

    match positional.as_slice() {
        [] => {
            eprintln!("{}", usage_text());
            2
        }
        ["help"] => {
            println!("{}", usage_text());
            0
        }
        ["config", "validate", path] => match validate_config_file(Path::new(path)) {
            Ok(summary) => {
                println!("{summary}");
                0
            }
            Err(msg) => {
                eprintln!("{msg}");
                1
            }
        },
        ["config", ..] => {
            eprintln!("error: usage: zenonctl config validate <zenon.toml>");
            2
        }
        ["attach"] | ["repl"] => {
            let sock = socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_UDS_SOCKET));
            run_repl(&sock, pretty)
        }
        ["attach", path] | ["repl", path] => run_repl(Path::new(path), pretty),
        ["attach", ..] | ["repl", ..] => {
            eprintln!("error: usage: zenonctl attach <socket_path>");
            2
        }
        _ => {
            let (op, payload) = match parse_ctl_command(&positional) {
                Ok(cmd) => cmd,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return 2;
                }
            };
            let sock = socket_path.unwrap_or_else(|| PathBuf::from(DEFAULT_UDS_SOCKET));
            let mut client = match UdsClient::connect(&sock) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: failed to connect to {}: {e}", sock.display());
                    return 1;
                }
            };
            match client.request(op, &payload) {
                Ok((status, body)) => {
                    if print_ctl_reply(status, &body, pretty) {
                        0
                    } else {
                        1
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
    }
}

fn main() {
    process::exit(run());
}
