use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use zenon_core::{BootstrapHardwareProfile, Result, ZenonError, crc32c, fsync_dir};

use crate::schema::{ZenonConfig, zeroize_bytes};

pub const LKG_MAGIC: [u8; 4] = *b"ZCF1";
pub const LKG_VERSION: u8 = 1;

const LKG_HEADER_LEN: usize = 4 + 1 + 4;
const LKG_CRC_LEN: usize = 4;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn encode_lkg(cfg: &ZenonConfig) -> Result<Vec<u8>> {
    let mut payload = serde_json::to_vec(cfg)
        .map_err(|e| ZenonError::InvalidArg(format!("failed to encode LKG config: {e}")))?;
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| ZenonError::InvalidArg("LKG config payload exceeds u32::MAX".into()))?;

    let mut out = Vec::with_capacity(LKG_HEADER_LEN + payload.len() + LKG_CRC_LEN);
    out.extend_from_slice(&LKG_MAGIC);
    out.push(LKG_VERSION);
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&payload);
    zeroize_bytes(&mut payload);

    let checksum = crc32c(&out);
    out.extend_from_slice(&checksum.to_le_bytes());
    Ok(out)
}

pub fn decode_lkg(bytes: &[u8]) -> Result<ZenonConfig> {
    if bytes.len() < LKG_HEADER_LEN + LKG_CRC_LEN {
        return Err(ZenonError::Corruption(format!(
            "LKG file too short ({} bytes)",
            bytes.len()
        )));
    }
    if bytes[0..4] != LKG_MAGIC {
        return Err(ZenonError::Corruption("invalid LKG magic".into()));
    }
    if bytes[4] != LKG_VERSION {
        return Err(ZenonError::Corruption(format!(
            "unsupported LKG version {}",
            bytes[4]
        )));
    }

    let payload_len = u32::from_le_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) as usize;
    let expected_total = LKG_HEADER_LEN
        .checked_add(payload_len)
        .and_then(|n| n.checked_add(LKG_CRC_LEN));
    if expected_total != Some(bytes.len()) {
        return Err(ZenonError::Corruption(format!(
            "LKG length mismatch: header payload_len={payload_len}, total={}",
            bytes.len()
        )));
    }

    let body_end = LKG_HEADER_LEN + payload_len;
    let stored_crc = u32::from_le_bytes([
        bytes[body_end],
        bytes[body_end + 1],
        bytes[body_end + 2],
        bytes[body_end + 3],
    ]);
    let computed_crc = crc32c(&bytes[..body_end]);
    if stored_crc != computed_crc {
        return Err(ZenonError::Corruption(format!(
            "LKG CRC32C mismatch: stored=0x{stored_crc:08x}, computed=0x{computed_crc:08x}"
        )));
    }

    serde_json::from_slice(&bytes[LKG_HEADER_LEN..body_end])
        .map_err(|e| ZenonError::Corruption(format!("corrupt LKG payload: {e}")))
}

fn temp_path_for(path: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.lkg.bin");
    let tmp_name = format!(".{file_name}.tmp.{pid}.{seq}");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

pub(crate) fn write_lkg_bytes(path: &Path, encoded: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let tmp_path = temp_path_for(path);
    let write_res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut file = opts.open(&tmp_path)?;
        file.write_all(encoded)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        fsync_dir(dir)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

pub fn save_lkg(path: &Path, cfg: &ZenonConfig) -> Result<()> {
    let mut encoded = encode_lkg(cfg)?;
    let res = write_lkg_bytes(path, &encoded);
    zeroize_bytes(&mut encoded);
    res
}

pub fn load_lkg(path: &Path) -> Result<ZenonConfig> {
    let mut bytes = fs::read(path)?;
    let res = decode_lkg(&bytes);
    zeroize_bytes(&mut bytes);
    res
}

pub fn load_with_lkg_fallback(
    toml_path: &Path,
    lkg_path: &Path,
    hw: &BootstrapHardwareProfile,
) -> Result<(ZenonConfig, bool)> {
    let primary_res = ZenonConfig::from_toml_file(toml_path).and_then(|cfg| {
        cfg.validate_against_sot(hw)?;
        Ok(cfg)
    });

    match primary_res {
        Ok(cfg) => {
            save_lkg(lkg_path, &cfg)?;
            Ok((cfg, false))
        }
        Err(primary_err) => {
            if lkg_path.exists()
                && let Ok(lkg_cfg) = load_lkg(lkg_path)
                && lkg_cfg.validate_against_sot(hw).is_ok()
            {
                return Ok((lkg_cfg, true));
            }
            Err(primary_err)
        }
    }
}
