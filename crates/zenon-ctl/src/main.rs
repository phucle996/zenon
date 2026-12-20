use std::env;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process;

use zenon_backup::{
    BackupTargetKind, LocalFsTarget, RestoreRequest, TargetBackend, run_parallel_restore,
};
use zenon_config::ZenonConfig;
use zenon_core::{NamespaceId, probe::bootstrap_probe};
use zenon_transport::{CtlOp, CtlStatus, UdsClient};

const DEFAULT_UDS_SOCKET: &str = "./zenon_data/zenond.sock";

fn usage_text() -> &'static str {
    "zenonctl — Standalone Zenon UDS Debugger & Control CLI\n\n\
     Usage:\n\
     \x20 zenonctl config validate <zenon.toml>\n\
     \x20 zenonctl restore --from <zbk_path_or_dir> [--archive <name>] --data-dir <dir> [--key <64-hex>] [--base <archive>] [--namespace <ns_id>] [--to-tx <id>] [--to-time <ms>]\n\
     \x20 zenonctl attach <socket_path>\n\
     \x20 zenonctl [--socket <path>] [--pretty] <command> [args...]\n\n\
     Commands:\n\
     \x20 ping                                                Health check over UDS\n\
     \x20 status                                              Node status, epochs, PAX manifest generation\n\
     \x20 hardware                                            Probed BootstrapHardwareProfile JSON\n\
     \x20 metrics                                             Full AdminStats JSON\n\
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
     \x20 restore-ns --profile <name> --archive <name> --namespace <ns> [--base <archive>]\n\
     \x20                                                     Online selective single-namespace restore\n\
     \x20 restore --from <path_or_dir> --archive <name> --data-dir <dir> [opts...]\n\
     \x20                                                     Offline bare-metal full-node DR restore\n\
     \x20 transfer-leader <node_id>                           Transfer Raft leadership to target node\n\
     \x20 tls reload                                          Hot-reload TLS certificates from files\n\
     \x20 tls revoke <hex_serial>                             Revoke client/peer certificate serial immediately\n\
     \x20 shutdown                                            Gracefully shut down zenond\n\
     \x20 attach [socket_path]                                Open interactive debugger REPL (alias: repl)\n\
     \x20 config validate <path>                              Validate zenon.toml offline against hardware SOT"
}

fn repl_help_text() -> &'static str {
    "Commands:\n\
     \x20 ping | status | hardware | metrics | topology | identity | namespaces | wal\n\
     \x20 seal | snapshot <name> | snapshot create|list|rollback|clone|drop ...\n\
     \x20 backup --profile <name> [--namespace <ns>] [--base <archive>]\n\
     \x20 backup verify --profile <name> --archive <name>\n\
     \x20 restore-ns --profile <name> --archive <name> --namespace <ns> [--base <archive>]\n\
     \x20 transfer-leader <node_id> | tls reload | tls revoke <hex_serial> | shutdown\n\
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

fn parse_hex_32(hex: &str) -> Result<[u8; 32], String> {
    let trimmed = hex.trim();
    let raw = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if raw.len() != 64 {
        return Err("AEAD key must be exactly 64 hex characters (32 bytes)".into());
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            b'A'..=b'F' => bytes[i * 2] - b'A' + 10,
            _ => return Err("invalid hex digit in --key".into()),
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            b'A'..=b'F' => bytes[i * 2 + 1] - b'A' + 10,
            _ => return Err("invalid hex digit in --key".into()),
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn next_flag_val<'a>(tokens: &[&'a str], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    let Some(&val) = tokens.get(*idx + 1) else {
        return Err(format!("{flag} requires a value"));
    };
    *idx += 2;
    Ok(val)
}

fn parse_backup_command(args: &[&str]) -> Result<(CtlOp, Vec<u8>), String> {
    if let Some(&"verify") = args.first() {
        let mut profile: Option<&str> = None;
        let mut archive: Option<&str> = None;
        let mut idx = 1usize;
        while idx < args.len() {
            let flag = args[idx];
            match flag {
                "--profile" | "-p" => profile = Some(next_flag_val(args, &mut idx, flag)?),
                "--archive" | "-a" => archive = Some(next_flag_val(args, &mut idx, flag)?),
                other => return Err(format!("unknown backup verify flag '{other}'")),
            }
        }
        let Some(profile) = profile.filter(|s| !s.is_empty()) else {
            return Err("usage: backup verify --profile <name> --archive <name>".into());
        };
        let Some(archive) = archive.filter(|s| !s.is_empty()) else {
            return Err("usage: backup verify --profile <name> --archive <name>".into());
        };
        let body = serde_json::json!({
            "profile": profile,
            "archive": archive,
        })
        .to_string()
        .into_bytes();
        return Ok((CtlOp::BackupVerify, body));
    }

    let mut profile: Option<&str> = None;
    let mut namespace: Option<&str> = None;
    let mut base_archive: Option<&str> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let flag = args[idx];
        match flag {
            "--profile" | "-p" => profile = Some(next_flag_val(args, &mut idx, flag)?),
            "--namespace" | "-n" => namespace = Some(next_flag_val(args, &mut idx, flag)?),
            "--base" | "-b" => base_archive = Some(next_flag_val(args, &mut idx, flag)?),
            other if !other.starts_with('-') && profile.is_none() => {
                profile = Some(other);
                idx += 1;
            }
            other => return Err(format!("unknown backup argument '{other}'")),
        }
    }
    let Some(profile) = profile.filter(|s| !s.is_empty()) else {
        return Err("usage: backup --profile <name> [--namespace <ns>] [--base <archive>]".into());
    };
    let body = serde_json::json!({
        "profile": profile,
        "namespace": namespace,
        "base_archive": base_archive,
    })
    .to_string()
    .into_bytes();
    Ok((CtlOp::Backup, body))
}

fn parse_snapshot_command(args: &[&str]) -> Result<(CtlOp, Vec<u8>), String> {
    match args {
        ["create", ns, snap] => {
            let body = serde_json::json!({
                "action": "create",
                "namespace": ns,
                "snapshot": snap,
            })
            .to_string()
            .into_bytes();
            Ok((CtlOp::NamespaceSnapshot, body))
        }
        ["list", ns] => {
            let body = serde_json::json!({
                "action": "list",
                "namespace": ns,
            })
            .to_string()
            .into_bytes();
            Ok((CtlOp::NamespaceSnapshot, body))
        }
        ["rollback", ns, snap] => {
            let body = serde_json::json!({
                "action": "rollback",
                "namespace": ns,
                "snapshot": snap,
            })
            .to_string()
            .into_bytes();
            Ok((CtlOp::NamespaceSnapshot, body))
        }
        ["clone", src_ns, snap, dst_ns] => {
            let body = serde_json::json!({
                "action": "clone",
                "namespace": src_ns,
                "snapshot": snap,
                "target_namespace": dst_ns,
            })
            .to_string()
            .into_bytes();
            Ok((CtlOp::NamespaceSnapshot, body))
        }
        ["drop", ns, snap] => {
            let body = serde_json::json!({
                "action": "drop",
                "namespace": ns,
                "snapshot": snap,
            })
            .to_string()
            .into_bytes();
            Ok((CtlOp::NamespaceSnapshot, body))
        }
        ["create" | "list" | "rollback" | "clone" | "drop", ..] => Err(
            "usage: snapshot create <ns> <snap> | list <ns> | rollback <ns> <snap> | clone <src_ns> <snap> <dst_ns> | drop <ns> <snap>".into(),
        ),
        [name] => {
            if name.is_empty() {
                return Err("snapshot requires a non-empty <name>".into());
            }
            Ok((CtlOp::Snapshot, name.as_bytes().to_vec()))
        }
        _ => Err(
            "usage: snapshot <name> | snapshot create|list|rollback|clone|drop ...".into(),
        ),
    }
}

fn parse_restore_ns_command(args: &[&str]) -> Result<(CtlOp, Vec<u8>), String> {
    let mut profile: Option<&str> = None;
    let mut archive: Option<&str> = None;
    let mut namespace: Option<&str> = None;
    let mut base_archive: Option<&str> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let flag = args[idx];
        match flag {
            "--profile" | "-p" => profile = Some(next_flag_val(args, &mut idx, flag)?),
            "--archive" | "-a" => archive = Some(next_flag_val(args, &mut idx, flag)?),
            "--namespace" | "-n" => namespace = Some(next_flag_val(args, &mut idx, flag)?),
            "--base" | "-b" => base_archive = Some(next_flag_val(args, &mut idx, flag)?),
            other => return Err(format!("unknown restore-ns argument '{other}'")),
        }
    }
    let Some(profile) = profile.filter(|s| !s.is_empty()) else {
        return Err(
            "usage: restore-ns --profile <name> --archive <name> --namespace <ns> [--base <archive>]".into(),
        );
    };
    let Some(archive) = archive.filter(|s| !s.is_empty()) else {
        return Err(
            "usage: restore-ns --profile <name> --archive <name> --namespace <ns> [--base <archive>]".into(),
        );
    };
    let Some(namespace) = namespace.filter(|s| !s.is_empty()) else {
        return Err(
            "usage: restore-ns --profile <name> --archive <name> --namespace <ns> [--base <archive>]".into(),
        );
    };
    let body = serde_json::json!({
        "profile": profile,
        "archive": archive,
        "namespace": namespace,
        "base_archive": base_archive,
    })
    .to_string()
    .into_bytes();
    Ok((CtlOp::RestoreNamespace, body))
}

fn run_offline_restore(args: &[&str], pretty: bool) -> Result<String, String> {
    let mut from: Option<&str> = None;
    let mut archive: Option<String> = None;
    let mut data_dir: Option<&str> = None;
    let mut key_hex: Option<&str> = None;
    let mut base_archive: Option<String> = None;
    let mut namespace_id: Option<NamespaceId> = None;
    let mut pitr_to_tx: Option<u64> = None;
    let mut pitr_to_ts_ms: Option<u64> = None;
    let mut s3_access: Option<&str> = None;
    let mut s3_secret: Option<&str> = None;
    let mut s3_region: Option<&str> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx] {
            "--from" => from = Some(next_flag_val(args, &mut idx, "--from")?),
            "--archive" => archive = Some(next_flag_val(args, &mut idx, "--archive")?.to_owned()),
            "--data-dir" => data_dir = Some(next_flag_val(args, &mut idx, "--data-dir")?),
            "--key" => key_hex = Some(next_flag_val(args, &mut idx, "--key")?),
            "--base" => base_archive = Some(next_flag_val(args, &mut idx, "--base")?.to_owned()),
            "--namespace" => {
                let raw = next_flag_val(args, &mut idx, "--namespace")?;
                let id = raw
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --namespace '{raw}' (expected u32 ns_id)"))?;
                namespace_id = Some(NamespaceId(id));
            }
            "--to-tx" => {
                let raw = next_flag_val(args, &mut idx, "--to-tx")?;
                let tx = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --to-tx '{raw}' (expected u64)"))?;
                pitr_to_tx = Some(tx);
            }
            "--to-time" => {
                let raw = next_flag_val(args, &mut idx, "--to-time")?;
                let ts = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --to-time '{raw}' (expected epoch ms u64)"))?;
                pitr_to_ts_ms = Some(ts);
            }
            "--s3-access" => s3_access = Some(next_flag_val(args, &mut idx, "--s3-access")?),
            "--s3-secret" => s3_secret = Some(next_flag_val(args, &mut idx, "--s3-secret")?),
            "--s3-region" => s3_region = Some(next_flag_val(args, &mut idx, "--s3-region")?),
            other => return Err(format!("unknown restore flag '{other}'")),
        }
    }

    let Some(from_str) = from.filter(|s| !s.is_empty()) else {
        return Err(
            "usage: zenonctl restore --from <zbk_path_or_dir> [--archive <name>] --data-dir <dir> [--key <64-hex>] [--base <archive>] [--namespace <ns_id>] [--to-tx <id>] [--to-time <ms>]".into(),
        );
    };
    let Some(target_dir) = data_dir.filter(|s| !s.is_empty()) else {
        return Err("restore requires --data-dir <target_dir>".into());
    };
    let aead_key = match key_hex {
        Some(h) => Some(parse_hex_32(h)?),
        None => None,
    };
    let worker_threads = std::thread::available_parallelism().map_or(1, |n| n.get());

    let s3_parsed = if let Some(rest) = from_str.strip_prefix("s3://") {
        Some((rest, true))
    } else if let Some(rest) = from_str.strip_prefix("https://") {
        Some((rest, true))
    } else {
        from_str.strip_prefix("http://").map(|rest| (rest, false))
    };

    let (target, archive_name): (TargetBackend, String) = if let Some((rest, use_tls)) = s3_parsed {
        let Some(arch) = archive.filter(|s| !s.is_empty()) else {
            return Err("S3 offline restore requires --archive <name>".into());
        };
        let (endpoint, path_part) = rest
            .split_once('/')
            .ok_or_else(|| "S3 --from requires <host[:port]>/<bucket>[/<prefix>]".to_string())?;
        let (bucket, prefix_raw) = path_part.split_once('/').unwrap_or((path_part, ""));
        let access_key = s3_access
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "S3 offline restore requires --s3-access".to_string())?;
        let secret_key = s3_secret
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "S3 offline restore requires --s3-secret".to_string())?;
        let region = s3_region.filter(|s| !s.is_empty()).unwrap_or("us-east-1");
        let kind = BackupTargetKind::S3 {
            endpoint: endpoint.to_owned(),
            bucket: bucket.to_owned(),
            prefix: prefix_raw.trim_matches('/').to_owned(),
            region: region.to_owned(),
            access_key: access_key.to_owned(),
            secret_key: secret_key.to_owned(),
            use_tls,
        };
        (TargetBackend::from_kind(&kind, worker_threads), arch)
    } else {
        let clean_from = from_str.strip_prefix("file://").unwrap_or(from_str);
        let p = PathBuf::from(clean_from);
        let (dir, arch) = match archive.filter(|s| !s.is_empty()) {
            Some(a) => (p, a),
            None => {
                if p.is_file() || clean_from.ends_with(".zbk") {
                    let fname = p
                        .file_name()
                        .and_then(|s| s.to_str())
                        .ok_or_else(|| "invalid archive file path in --from".to_string())?
                        .to_owned();
                    let parent = p
                        .parent()
                        .filter(|d| !d.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."))
                        .to_path_buf();
                    (parent, fname)
                } else {
                    return Err(
                        "restore requires --archive <name> when --from is a directory".into(),
                    );
                }
            }
        };
        (TargetBackend::LocalFs(LocalFsTarget::new(dir)), arch)
    };

    let report = run_parallel_restore(
        &RestoreRequest {
            archive_name,
            base_archive,
            target_data_dir: PathBuf::from(target_dir),
            namespace_filter: namespace_id,
            aead_key,
            worker_threads,
            pitr_to_tx,
            pitr_to_ts_ms,
        },
        &target,
    )
    .map_err(|e| e.to_string())?;

    let val = serde_json::json!({
        "archive_name": report.archive_name,
        "target_data_dir": target_dir,
        "restored_files": report.restored_files,
        "restored_chunks": report.restored_chunks,
        "bytes_written": report.bytes_written,
        "elapsed_ms": report.elapsed_ms,
        "worker_threads": worker_threads,
        "pitr_wal_segments": report.pitr_wal_segments.len(),
        "pitr_records": report.pitr_records.len(),
    });
    if pretty {
        serde_json::to_string_pretty(&val).map_err(|e| e.to_string())
    } else {
        Ok(val.to_string())
    }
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
        ["snapshot", rest @ ..] => parse_snapshot_command(rest),
        ["backup", rest @ ..] => parse_backup_command(rest),
        ["restore-ns", rest @ ..] => parse_restore_ns_command(rest),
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
        ["restore", rest @ ..] => match run_offline_restore(rest, pretty) {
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
