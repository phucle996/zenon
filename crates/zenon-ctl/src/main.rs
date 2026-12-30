mod config_cmd;
mod connect;
mod line_edit;
mod restore;
mod term;
mod uds;

#[cfg(test)]
mod tests;

use std::env;
use std::path::{Path, PathBuf};
use std::process;

const DEFAULT_UDS_SOCKET: &str = "./zenon_data/zenond.sock";

fn usage_text() -> &'static str {
    "zenonctl — Standalone Zenon Client Shell & UDS Control CLI\n\n\
     Usage:\n\
     \x20 zenonctl connect [zenon://[user[:pass]@]host[:port][/namespace]] [options]\n\
     \x20 zenonctl config validate <zenon.toml>\n\
     \x20 zenonctl restore --from <zbk_path_or_dir> [--archive <name>] --data-dir <dir> [--force] [--key <64-hex> | --key-file <path>] [--base <archive>] [--namespace <ns_id>]\n\
     \x20 zenonctl attach [socket_path]\n\
     \x20 zenonctl [--socket <path>] [--pretty] <command> [args...]\n\n\
     Commands:\n\
     \x20 connect [uri] [opts]                                Open interactive ZNW1 SQL/Watch/Notify shell (aliases: sql, login)\n\
     \x20 ping                                                Health check over UDS\n\
     \x20 status                                              Node status, epochs, PAX manifest generation\n\
     \x20 hardware                                            Probed BootstrapHardwareProfile JSON\n\
     \x20 metrics                                             Full AdminStats JSON\n\
     \x20 slowlog                                             Recent slow SQL query samples JSON\n\
     \x20 topology                                            Cluster topology & Raft view JSON\n\
     \x20 identity                                            Identity epoch & user/role counts\n\
     \x20 namespaces                                          Namespace registry, states, and RAM/PAX usage\n\
     \x20 wal                                                 WAL & PAX checkpoint stats\n\
     \x20 seal                                                Force synchronous Cold-PAX seal & checkpoint\n\
     \x20 snapshot <name>                                     Capture legacy CoW snapshot\n\
     \x20 snapshot create <ns> <snap>                         Create local CoW hardlink namespace snapshot\n\
     \x20 snapshot list <ns>                                  List local namespace snapshots\n\
     \x20 snapshot rollback <ns> <snap>                       Rollback namespace to local snapshot\n\
     \x20 snapshot clone <src_ns> <snap> <dst_ns>             Clone namespace from local snapshot\n\
     \x20 snapshot drop <ns> <snap>                           Drop local namespace snapshot\n\
     \x20 backup --profile <name> [--namespace <ns>] [--base <archive>]\n\
     \x20                                                     Trigger multi-core off-node backup\n\
     \x20 backup verify --profile <name> --archive <name>     Verify backup archive integrity\n\
     \x20 restore-ns --profile <name> --archive <name> --namespace <ns> [--owner <user>] [--base <archive>]\n\
     \x20                                                     Online selective single-namespace restore\n\
     \x20 restore --from <path_or_dir> [--archive <name>] --data-dir <dir> [opts...]\n\
     \x20                                                     Offline bare-metal full-node DR restore\n\
     \x20 transfer-leader [node_id]                           Transfer Raft leadership (auto-select if omitted)\n\
     \x20 tls reload                                          Hot-reload TLS certificates from files\n\
     \x20 tls revoke <hex_serial>                             Revoke client/peer certificate serial immediately\n\
     \x20 shutdown                                            Gracefully shut down zenond\n\
     \x20 attach [socket_path]                                Open interactive debugger REPL (alias: repl)\n\
     \x20 config validate <path>                              Validate zenon.toml offline against hardware SOT"
}

pub(crate) struct ParsedGlobalArgs<'a> {
    pub(crate) socket_path: Option<PathBuf>,
    pub(crate) pretty: bool,
    pub(crate) show_help: bool,
    pub(crate) subcommand_idx: usize,
    pub(crate) rest: &'a [String],
}

pub(crate) fn parse_global_args(raw_args: &[String]) -> Result<ParsedGlobalArgs<'_>, String> {
    let mut socket_path: Option<PathBuf> = None;
    let mut pretty = false;
    let mut idx = 0usize;

    while idx < raw_args.len() {
        let arg = raw_args[idx].as_str();
        match arg {
            "-h" | "--help" => {
                return Ok(ParsedGlobalArgs {
                    socket_path,
                    pretty,
                    show_help: true,
                    subcommand_idx: idx,
                    rest: &raw_args[idx..],
                });
            }
            "--pretty" => {
                pretty = true;
                idx += 1;
            }
            "-s" | "--socket" => {
                let Some(val) = raw_args.get(idx + 1) else {
                    return Err(format!("{arg} requires a socket path"));
                };
                if val.is_empty() || val.starts_with('-') {
                    return Err(format!("{arg} requires a valid socket path, got '{val}'"));
                }
                socket_path = Some(PathBuf::from(val));
                idx += 2;
            }
            _ if arg.starts_with("--socket=") => {
                let val = &arg["--socket=".len()..];
                if val.is_empty() {
                    return Err("--socket requires a non-empty path".into());
                }
                socket_path = Some(PathBuf::from(val));
                idx += 1;
            }
            _ if arg.starts_with('-') => {
                return Err(format!("unknown global option '{arg}'"));
            }
            _ => break,
        }
    }

    Ok(ParsedGlobalArgs {
        socket_path,
        pretty,
        show_help: false,
        subcommand_idx: idx,
        rest: &raw_args[idx..],
    })
}

fn run() -> i32 {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() {
        eprintln!("{}", usage_text());
        return 2;
    }

    let parsed = match parse_global_args(&raw_args) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 2;
        }
    };
    if parsed.show_help {
        println!("{}", usage_text());
        return 0;
    }
    let Some(cmd) = parsed.rest.first().map(String::as_str) else {
        eprintln!("{}", usage_text());
        return 2;
    };

    if matches!(cmd, "connect" | "sql" | "login") {
        if parsed.subcommand_idx > 0 {
            eprintln!("error: global flags (--socket/--pretty) do not apply to '{cmd}'");
            return 2;
        }
        return connect::run_connect(&parsed.rest[1..]);
    }

    let positional: Vec<&str> = parsed.rest.iter().map(String::as_str).collect();
    match positional.as_slice() {
        ["help"] | [_, "--help"] | [_, "-h"] => {
            println!("{}", usage_text());
            0
        }
        ["config", "validate", path] => match config_cmd::validate_config_file(Path::new(path)) {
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
        ["restore", rest @ ..] => match restore::run_offline_restore(rest, parsed.pretty) {
            Ok(out) => {
                println!("{out}");
                0
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                1
            }
        },
        ["attach"] | ["repl"] => {
            let sock = parsed
                .socket_path
                .unwrap_or_else(|| PathBuf::from(DEFAULT_UDS_SOCKET));
            uds::repl::run_repl(&sock, parsed.pretty)
        }
        ["attach", path] | ["repl", path] => uds::repl::run_repl(Path::new(path), parsed.pretty),
        ["attach", ..] | ["repl", ..] => {
            eprintln!("error: usage: zenonctl attach [socket_path]");
            2
        }
        _ => {
            let sock = parsed
                .socket_path
                .unwrap_or_else(|| PathBuf::from(DEFAULT_UDS_SOCKET));
            uds::run_uds_command(&positional, &sock, parsed.pretty)
        }
    }
}

fn main() {
    process::exit(run());
}
