use zenon_transport::CtlOp;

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

fn require_non_empty<'a>(val: &'a str, label: &str) -> Result<&'a str, String> {
    if val.trim().is_empty() {
        return Err(format!("{label} must not be empty"));
    }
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
            "--namespace" | "-n" => {
                namespace = Some(require_non_empty(
                    next_flag_val(args, &mut idx, flag)?,
                    "--namespace",
                )?)
            }
            "--base" | "-b" => {
                base_archive = Some(require_non_empty(
                    next_flag_val(args, &mut idx, flag)?,
                    "--base",
                )?)
            }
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
            require_non_empty(ns, "namespace")?;
            require_non_empty(snap, "snapshot")?;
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
            require_non_empty(ns, "namespace")?;
            let body = serde_json::json!({
                "action": "list",
                "namespace": ns,
            })
            .to_string()
            .into_bytes();
            Ok((CtlOp::NamespaceSnapshot, body))
        }
        ["rollback", ns, snap] => {
            require_non_empty(ns, "namespace")?;
            require_non_empty(snap, "snapshot")?;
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
            require_non_empty(src_ns, "source namespace")?;
            require_non_empty(snap, "snapshot")?;
            require_non_empty(dst_ns, "target namespace")?;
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
            require_non_empty(ns, "namespace")?;
            require_non_empty(snap, "snapshot")?;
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
            require_non_empty(name, "snapshot name")?;
            Ok((CtlOp::Snapshot, name.as_bytes().to_vec()))
        }
        _ => Err("usage: snapshot <name> | snapshot create|list|rollback|clone|drop ...".into()),
    }
}

fn parse_restore_ns_command(args: &[&str]) -> Result<(CtlOp, Vec<u8>), String> {
    let mut profile: Option<&str> = None;
    let mut archive: Option<&str> = None;
    let mut namespace: Option<&str> = None;
    let mut owner: Option<&str> = None;
    let mut base_archive: Option<&str> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let flag = args[idx];
        match flag {
            "--profile" | "-p" => profile = Some(next_flag_val(args, &mut idx, flag)?),
            "--archive" | "-a" => archive = Some(next_flag_val(args, &mut idx, flag)?),
            "--namespace" | "-n" => namespace = Some(next_flag_val(args, &mut idx, flag)?),
            "--owner" | "-o" => {
                owner = Some(require_non_empty(
                    next_flag_val(args, &mut idx, flag)?,
                    "--owner",
                )?)
            }
            "--base" | "-b" => {
                base_archive = Some(require_non_empty(
                    next_flag_val(args, &mut idx, flag)?,
                    "--base",
                )?)
            }
            other => return Err(format!("unknown restore-ns argument '{other}'")),
        }
    }
    let Some(profile) = profile.filter(|s| !s.is_empty()) else {
        return Err(
            "usage: restore-ns --profile <name> --archive <name> --namespace <ns> [--owner <user>] [--base <archive>]".into(),
        );
    };
    let Some(archive) = archive.filter(|s| !s.is_empty()) else {
        return Err(
            "usage: restore-ns --profile <name> --archive <name> --namespace <ns> [--owner <user>] [--base <archive>]".into(),
        );
    };
    let Some(namespace) = namespace.filter(|s| !s.is_empty()) else {
        return Err(
            "usage: restore-ns --profile <name> --archive <name> --namespace <ns> [--owner <user>] [--base <archive>]".into(),
        );
    };
    let body = serde_json::json!({
        "profile": profile,
        "archive": archive,
        "namespace": namespace,
        "owner": owner,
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
        ["transfer-leader"] => Ok((CtlOp::TransferLeader, Vec::new())),
        ["transfer-leader", node_id] => {
            let parsed = node_id
                .parse::<u32>()
                .map_err(|_| format!("invalid node_id '{node_id}' (expected positive integer)"))?;
            if parsed == 0 {
                return Err("node_id must be > 0".into());
            }
            Ok((CtlOp::TransferLeader, parsed.to_string().into_bytes()))
        }
        ["transfer-leader", ..] => Err("usage: transfer-leader [node_id]".into()),
        ["tls", "reload"] => Ok((CtlOp::TlsReload, Vec::new())),
        ["tls", "revoke", hex_serial] => {
            let clean = hex_serial
                .strip_prefix("0x")
                .or_else(|| hex_serial.strip_prefix("0X"))
                .unwrap_or(hex_serial);
            if clean.is_empty()
                || clean.len() > 64
                || !clean.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(format!(
                    "invalid hex serial '{hex_serial}' (expected 1..=64 hex digits)"
                ));
            }
            Ok((CtlOp::TlsRevoke, clean.as_bytes().to_vec()))
        }
        ["tls", ..] => Err("usage: tls reload | tls revoke <hex_serial>".into()),
        ["shutdown"] => Ok((CtlOp::Shutdown, Vec::new())),
        [] => Err("missing command".into()),
        [cmd, ..] => Err(format!("unknown command '{cmd}'")),
    }
}
