use std::path::{Path, PathBuf};

use zenon_backup::{
    BackupTargetKind, LocalFsTarget, RestoreRequest, TargetBackend, run_parallel_restore,
};
use zenon_config::ZenonConfig;
use zenon_core::{NamespaceId, probe::bootstrap_probe};

use crate::uds_cmd::next_flag_val;

pub(crate) fn validate_config_file(path: &Path) -> Result<String, String> {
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

pub(crate) fn run_offline_restore(args: &[&str], pretty: bool) -> Result<String, String> {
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
