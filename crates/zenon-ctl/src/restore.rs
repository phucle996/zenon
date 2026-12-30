use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use zenon_backup::{
    BackupTargetKind, LocalFsTarget, RestoreRequest, TargetBackend, run_parallel_restore,
};
use zenon_core::{NamespaceId, parse_hex_32};

use crate::term::SecretKey32;
use crate::uds::parse::next_flag_val;

const RESTORE_USAGE: &str = "usage: zenonctl restore --from <zbk_path_or_dir> [--archive <name>] --data-dir <dir> [--force] [--key <64-hex> | --key-file <path>] [--base <archive>] [--namespace <ns_id>]";

pub(crate) fn validate_archive_name(name: &str, flag: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(format!(
            "invalid {flag} '{name}' (must be a single safe archive name without path separators)"
        ));
    }
    Ok(())
}

pub(crate) fn resolve_local_archive(
    clean_from: &str,
    explicit_archive: Option<String>,
) -> Result<(PathBuf, String), String> {
    let trimmed = clean_from.trim_end_matches('/');
    let p = PathBuf::from(if trimmed.is_empty() { "/" } else { trimmed });
    if let Some(arch) = explicit_archive.filter(|s| !s.is_empty()) {
        validate_archive_name(&arch, "--archive")?;
        return Ok((p, arch));
    }

    let is_manifest = p
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n == "manifest.zbm");
    if is_manifest {
        let Some(arch_dir) = p.parent() else {
            return Err("invalid manifest.zbm path in --from".into());
        };
        let arch = arch_dir
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "cannot infer archive name from manifest.zbm parent".to_string())?
            .to_owned();
        validate_archive_name(&arch, "--from")?;
        let base_dir = arch_dir
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        return Ok((base_dir, arch));
    }

    if p.is_file() || trimmed.ends_with(".zbk") {
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "invalid archive path in --from".to_string())?
            .to_owned();
        validate_archive_name(&fname, "--from")?;
        let parent = p
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        return Ok((parent, fname));
    }

    Err("restore requires --archive <name> when --from is a directory".into())
}

fn check_target_data_dir(target_dir: &Path, force: bool) -> Result<(), String> {
    if !target_dir.exists() {
        return Ok(());
    }
    if !target_dir.is_dir() {
        return Err(format!(
            "--data-dir '{}' exists and is not a directory",
            target_dir.display()
        ));
    }
    let mut entries = fs::read_dir(target_dir).map_err(|e| {
        format!(
            "cannot inspect --data-dir '{}': {e}",
            target_dir.display()
        )
    })?;
    if entries.next().is_some() && !force {
        return Err(format!(
            "--data-dir '{}' is not empty; pass --force to overwrite an existing data directory",
            target_dir.display()
        ));
    }
    Ok(())
}

pub(crate) fn run_offline_restore(args: &[&str], pretty: bool) -> Result<String, String> {
    let mut from: Option<&str> = None;
    let mut archive: Option<String> = None;
    let mut data_dir: Option<&str> = None;
    let mut key_hex: Option<String> = None;
    let mut key_file: Option<&str> = None;
    let mut base_archive: Option<String> = None;
    let mut namespace_id: Option<NamespaceId> = None;
    let mut pitr_to_tx: Option<u64> = None;
    let mut pitr_to_ts_ms: Option<u64> = None;
    let mut s3_access: Option<String> = None;
    let mut s3_secret: Option<String> = None;
    let mut s3_region: Option<String> = None;
    let mut force = false;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx] {
            "--from" => from = Some(next_flag_val(args, &mut idx, "--from")?),
            "--archive" => archive = Some(next_flag_val(args, &mut idx, "--archive")?.to_owned()),
            "--data-dir" => data_dir = Some(next_flag_val(args, &mut idx, "--data-dir")?),
            "--key" => key_hex = Some(next_flag_val(args, &mut idx, "--key")?.to_owned()),
            "--key-file" => key_file = Some(next_flag_val(args, &mut idx, "--key-file")?),
            "--base" => base_archive = Some(next_flag_val(args, &mut idx, "--base")?.to_owned()),
            "--force" => {
                force = true;
                idx += 1;
            }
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
            "--s3-access" => {
                s3_access = Some(next_flag_val(args, &mut idx, "--s3-access")?.to_owned())
            }
            "--s3-secret" => {
                s3_secret = Some(next_flag_val(args, &mut idx, "--s3-secret")?.to_owned())
            }
            "--s3-region" => {
                s3_region = Some(next_flag_val(args, &mut idx, "--s3-region")?.to_owned())
            }
            other => return Err(format!("unknown restore flag '{other}'")),
        }
    }

    if pitr_to_tx.is_some() || pitr_to_ts_ms.is_some() {
        return Err(
            "offline PITR (--to-tx / --to-time) cannot apply WAL records directly to PAX files yet; restore the base archive without PITR flags and replay WAL during node startup".into(),
        );
    }

    let Some(from_str) = from.filter(|s| !s.is_empty()) else {
        return Err(RESTORE_USAGE.into());
    };
    let Some(target_dir_str) = data_dir.filter(|s| !s.is_empty()) else {
        return Err("restore requires --data-dir <target_dir>".into());
    };
    if let Some(ref base) = base_archive {
        validate_archive_name(base, "--base")?;
    }
    if key_hex.is_some() && key_file.is_some() {
        return Err("specify either --key or --key-file, not both".into());
    }

    let key_source = if let Some(path) = key_file {
        Some(
            fs::read_to_string(path)
                .map_err(|e| format!("failed to read --key-file '{path}': {e}"))?,
        )
    } else if key_hex.is_some() {
        key_hex
    } else {
        env::var("ZENON_BACKUP_KEY").ok().filter(|s| !s.trim().is_empty())
    };
    let secret_key = match key_source {
        Some(ref hex) => {
            let parsed = parse_hex_32(hex).map_err(|e| e.to_string())?;
            Some(SecretKey32::new(parsed))
        }
        None => None,
    };

    let target_dir = PathBuf::from(target_dir_str);
    check_target_data_dir(&target_dir, force)?;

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
        validate_archive_name(&arch, "--archive")?;
        let (endpoint, path_part) = rest
            .split_once('/')
            .ok_or_else(|| "S3 --from requires <host[:port]>/<bucket>[/<prefix>]".to_string())?;
        let (bucket, prefix_raw) = path_part.split_once('/').unwrap_or((path_part, ""));
        if endpoint.is_empty() || bucket.is_empty() {
            return Err("S3 --from requires non-empty endpoint and bucket".into());
        }
        let access_key = s3_access
            .or_else(|| env::var("ZENON_S3_ACCESS_KEY").ok())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "S3 offline restore requires --s3-access or ZENON_S3_ACCESS_KEY".to_string()
            })?;
        let secret = s3_secret
            .or_else(|| env::var("ZENON_S3_SECRET_KEY").ok())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "S3 offline restore requires --s3-secret or ZENON_S3_SECRET_KEY".to_string()
            })?;
        let region = s3_region
            .or_else(|| env::var("ZENON_S3_REGION").ok())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "us-east-1".to_owned());
        let kind = BackupTargetKind::S3 {
            endpoint: endpoint.to_owned(),
            bucket: bucket.to_owned(),
            prefix: prefix_raw.trim_matches('/').to_owned(),
            region,
            access_key,
            secret_key: secret,
            use_tls,
        };
        (TargetBackend::from_kind(&kind, worker_threads), arch)
    } else {
        let clean_from = from_str.strip_prefix("file://").unwrap_or(from_str);
        let (dir, arch) = resolve_local_archive(clean_from, archive)?;
        (TargetBackend::LocalFs(LocalFsTarget::new(dir)), arch)
    };

    let report = run_parallel_restore(
        &RestoreRequest {
            archive_name,
            base_archive,
            target_data_dir: target_dir,
            namespace_filter: namespace_id,
            aead_key: secret_key.as_ref().map(SecretKey32::get),
            worker_threads,
            pitr_to_tx: None,
            pitr_to_ts_ms: None,
        },
        &target,
    )
    .map_err(|e| e.to_string())?;
    drop(secret_key);

    let val = serde_json::json!({
        "archive_name": report.archive_name,
        "target_data_dir": target_dir_str,
        "restored_files": report.restored_files,
        "restored_chunks": report.restored_chunks,
        "bytes_written": report.bytes_written,
        "elapsed_ms": report.elapsed_ms,
        "worker_threads": worker_threads,
    });
    if pretty {
        serde_json::to_string_pretty(&val).map_err(|e| e.to_string())
    } else {
        Ok(val.to_string())
    }
}
