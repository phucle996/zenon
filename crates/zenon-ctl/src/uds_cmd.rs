use std::path::Path;

use zenon_transport::{CtlOp, CtlStatus, UdsClient};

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

pub(crate) fn next_flag_val<'a>(
    tokens: &[&'a str],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a str, String> {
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

pub(crate) fn parse_uds_command(tokens: &[&str]) -> Result<(CtlOp, Vec<u8>), String> {
    match tokens {
        ["ping"] => Ok((CtlOp::Ping, Vec::new())),
        ["status"] => Ok((CtlOp::Status, Vec::new())),
        ["hardware"] => Ok((CtlOp::Hardware, Vec::new())),
        ["metrics"] => Ok((CtlOp::Metrics, Vec::new())),
        ["slowlog"] => Ok((CtlOp::SlowLog, Vec::new())),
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

pub(crate) fn print_ctl_reply(status: CtlStatus, body: &[u8], pretty: bool) -> bool {
    let text = format_response_body(body, pretty);
    if status == CtlStatus::Ok {
        println!("{text}");
        true
    } else {
        eprintln!("[{}] {text}", status_name(status));
        false
    }
}

pub(crate) fn run_uds_command(tokens: &[&str], socket_path: &Path, pretty: bool) -> i32 {
    let (op, payload) = match parse_uds_command(tokens) {
        Ok(cmd) => cmd,
        Err(msg) => {
            eprintln!("error: {msg}");
            return 2;
        }
    };
    let mut client = match UdsClient::connect(socket_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: failed to connect to {}: {e}", socket_path.display());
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
