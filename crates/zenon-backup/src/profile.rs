use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zenon_core::{CronSpec, Result, ZenonError, crc32c};
use zenon_storage::{SYSTEM_NS_ID, namespace_dir};

pub const ZBP_MAGIC: [u8; 4] = *b"ZBP1";
pub const ZBP_VERSION: u8 = 2;
pub const DEFAULT_CHUNK_SIZE_BYTES: usize = 5 * 1024 * 1024;
pub const DEFAULT_ARCHIVE_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_ARCHIVE_MAX_RAM_BYTES: usize = 128 * 1024 * 1024;

const PROFILE_FILE_NAME: &str = "backup_profiles.bin";
const PROFILE_TMP_NAME: &str = "backup_profiles.bin.tmp";
const HEADER_LEN: usize = 12;
const CRC_LEN: usize = 4;
const TARGET_TAG_LOCAL_FS: u8 = 1;
const TARGET_TAG_S3: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackupTargetKind {
    LocalFs {
        path: String,
    },
    S3 {
        endpoint: String,
        bucket: String,
        prefix: String,
        region: String,
        access_key: String,
        secret_key: String,
        use_tls: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupProfile {
    pub name: String,
    pub target: BackupTargetKind,
    pub aead_key: Option<[u8; 32]>,
    pub zstd_level: i32,
    pub chunk_size_bytes: usize,
    pub pitr_enabled: bool,
    pub archive_timeout_ms: u64,
    pub archive_max_ram_bytes: usize,
    pub cron_schedule: Option<String>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedBackupProfile {
    pub name: String,
    pub target_kind: String,
    pub target_summary: String,
    pub encryption_enabled: bool,
    pub zstd_level: i32,
    pub chunk_size_bytes: usize,
    pub pitr_enabled: bool,
    pub archive_timeout_ms: u64,
    pub archive_max_ram_bytes: usize,
    pub cron_schedule: Option<String>,
    pub created_at_ms: u64,
}

pub struct BackupProfileRegistry {
    profiles: Vec<BackupProfile>,
    path: PathBuf,
}

#[inline]
pub fn profile_registry_path(data_dir: &Path) -> PathBuf {
    namespace_dir(data_dir, SYSTEM_NS_ID).join(PROFILE_FILE_NAME)
}

impl BackupProfile {
    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty() || self.name.len() > u16::MAX as usize {
            return Err(ZenonError::InvalidArg(
                "backup profile name must be 1..=65535 bytes".into(),
            ));
        }
        if self.chunk_size_bytes == 0 {
            return Err(ZenonError::InvalidArg(
                "backup profile chunk_size_bytes must be > 0".into(),
            ));
        }
        match &self.target {
            BackupTargetKind::LocalFs { path } => {
                if path.is_empty() || path.len() > u16::MAX as usize {
                    return Err(ZenonError::InvalidArg(
                        "local_fs backup target path must be non-empty".into(),
                    ));
                }
            }
            BackupTargetKind::S3 {
                endpoint,
                bucket,
                prefix,
                region,
                access_key,
                secret_key,
                ..
            } => {
                if endpoint.is_empty()
                    || bucket.is_empty()
                    || region.is_empty()
                    || access_key.is_empty()
                    || secret_key.is_empty()
                {
                    return Err(ZenonError::InvalidArg(
                        "s3 target requires endpoint, bucket, region, access_key, secret_key"
                            .into(),
                    ));
                }
                for field in [endpoint, bucket, prefix, region, access_key, secret_key] {
                    if field.len() > u16::MAX as usize {
                        return Err(ZenonError::InvalidArg(
                            "s3 profile field exceeds u16::MAX bytes".into(),
                        ));
                    }
                }
            }
        }
        if let Some(expr) = self.cron_schedule.as_deref() {
            let _ = CronSpec::parse(expr)?;
        }
        Ok(())
    }

    pub fn redacted(&self) -> RedactedBackupProfile {
        let (target_kind, target_summary) = match &self.target {
            BackupTargetKind::LocalFs { path } => ("local_fs".to_string(), path.clone()),
            BackupTargetKind::S3 {
                endpoint,
                bucket,
                prefix,
                region,
                use_tls,
                ..
            } => {
                let scheme = if *use_tls { "https" } else { "http" };
                let clean_prefix = prefix.trim_matches('/');
                let summary = if clean_prefix.is_empty() {
                    format!("{scheme}://{endpoint}/{bucket} (region={region})")
                } else {
                    format!("{scheme}://{endpoint}/{bucket}/{clean_prefix} (region={region})")
                };
                ("s3".to_string(), summary)
            }
        };
        RedactedBackupProfile {
            name: self.name.clone(),
            target_kind,
            target_summary,
            encryption_enabled: self.aead_key.is_some(),
            zstd_level: self.zstd_level,
            chunk_size_bytes: self.chunk_size_bytes,
            pitr_enabled: self.pitr_enabled,
            archive_timeout_ms: self.archive_timeout_ms,
            archive_max_ram_bytes: self.archive_max_ram_bytes,
            cron_schedule: self.cron_schedule.clone(),
            created_at_ms: self.created_at_ms,
        }
    }
}

impl BackupProfileRegistry {
    pub fn open(data_dir: &Path) -> Result<Self> {
        let path = profile_registry_path(data_dir);
        let profiles = match std::fs::read(&path) {
            Ok(bytes) => decode_profiles_bin(&bytes)?,
            Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(ZenonError::Io(e)),
        };
        Ok(Self { profiles, path })
    }

    pub fn upsert(&mut self, profile: BackupProfile) -> Result<()> {
        profile.validate()?;
        if let Some(slot) = self.profiles.iter_mut().find(|p| p.name == profile.name) {
            *slot = profile;
        } else {
            self.profiles.push(profile);
            self.profiles.sort_by(|a, b| a.name.cmp(&b.name));
        }
        self.save()
    }

    pub fn remove(&mut self, name: &str) -> Result<bool> {
        let Some(idx) = self.profiles.iter().position(|p| p.name == name) else {
            return Ok(false);
        };
        self.profiles.remove(idx);
        self.save()?;
        Ok(true)
    }

    pub fn get(&self, name: &str) -> Option<&BackupProfile> {
        self.profiles.iter().find(|p| p.name == name)
    }

    pub fn list_redacted(&self) -> Vec<RedactedBackupProfile> {
        self.profiles.iter().map(BackupProfile::redacted).collect()
    }

    pub fn save(&self) -> Result<()> {
        let Some(parent) = self.path.parent() else {
            return Err(ZenonError::InvalidArg("profile path has no parent".into()));
        };
        std::fs::create_dir_all(parent)?;
        let encoded = encode_profiles_bin(&self.profiles)?;
        let tmp_path = parent.join(PROFILE_TMP_NAME);
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, &self.path)?;
        let dir = File::open(parent)?;
        dir.sync_all()?;
        Ok(())
    }
}

pub fn encode_profiles_bin(profiles: &[BackupProfile]) -> Result<Vec<u8>> {
    let count = u32::try_from(profiles.len())
        .map_err(|_| ZenonError::InvalidArg("too many backup profiles".into()))?;
    let mut out = Vec::with_capacity(HEADER_LEN + profiles.len() * 128 + CRC_LEN);
    out.extend_from_slice(&ZBP_MAGIC);
    out.push(ZBP_VERSION);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&count.to_le_bytes());

    for profile in profiles {
        profile.validate()?;
        put_str(&mut out, &profile.name)?;
        match &profile.target {
            BackupTargetKind::LocalFs { path } => {
                out.push(TARGET_TAG_LOCAL_FS);
                put_str(&mut out, path)?;
            }
            BackupTargetKind::S3 {
                endpoint,
                bucket,
                prefix,
                region,
                access_key,
                secret_key,
                use_tls,
            } => {
                out.push(TARGET_TAG_S3);
                put_str(&mut out, endpoint)?;
                put_str(&mut out, bucket)?;
                put_str(&mut out, prefix)?;
                put_str(&mut out, region)?;
                put_str(&mut out, access_key)?;
                put_str(&mut out, secret_key)?;
                out.push(u8::from(*use_tls));
            }
        }
        match profile.aead_key {
            Some(key) => {
                out.push(1);
                out.extend_from_slice(&key);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&profile.zstd_level.to_le_bytes());
        out.extend_from_slice(&(profile.chunk_size_bytes as u64).to_le_bytes());
        out.push(u8::from(profile.pitr_enabled));
        out.extend_from_slice(&profile.archive_timeout_ms.to_le_bytes());
        out.extend_from_slice(&(profile.archive_max_ram_bytes as u64).to_le_bytes());
        out.extend_from_slice(&profile.created_at_ms.to_le_bytes());
        match profile.cron_schedule.as_deref() {
            Some(expr) => {
                out.push(1);
                put_str(&mut out, expr)?;
            }
            None => out.push(0),
        }
    }

    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Ok(out)
}

pub fn decode_profiles_bin(bytes: &[u8]) -> Result<Vec<BackupProfile>> {
    if bytes.len() < HEADER_LEN + CRC_LEN {
        return Err(ZenonError::Corruption(
            "truncated ZBP1 profile registry".into(),
        ));
    }
    if bytes[0..4] != ZBP_MAGIC {
        return Err(ZenonError::Corruption("invalid ZBP1 magic".into()));
    }
    let version = bytes[4];
    if version != 1 && version != ZBP_VERSION {
        return Err(ZenonError::Corruption("unsupported ZBP1 version".into()));
    }
    if bytes[5..8] != [0u8; 3] {
        return Err(ZenonError::Corruption(
            "non-zero ZBP1 reserved header bytes".into(),
        ));
    }

    let body_end = bytes.len() - CRC_LEN;
    let stored_crc = u32::from_le_bytes(bytes[body_end..].try_into().unwrap());
    let calc_crc = crc32c(&bytes[..body_end]);
    if stored_crc != calc_crc {
        return Err(ZenonError::Corruption("ZBP1 crc32c mismatch".into()));
    }

    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
    let body = &bytes[..body_end];
    let mut pos = HEADER_LEN;
    let mut profiles = Vec::with_capacity(count.min(1024));

    for _ in 0..count {
        let name = read_str(body, &mut pos)?;
        let tag = read_u8(body, &mut pos)?;
        let target = match tag {
            TARGET_TAG_LOCAL_FS => BackupTargetKind::LocalFs {
                path: read_str(body, &mut pos)?,
            },
            TARGET_TAG_S3 => BackupTargetKind::S3 {
                endpoint: read_str(body, &mut pos)?,
                bucket: read_str(body, &mut pos)?,
                prefix: read_str(body, &mut pos)?,
                region: read_str(body, &mut pos)?,
                access_key: read_str(body, &mut pos)?,
                secret_key: read_str(body, &mut pos)?,
                use_tls: read_bool(body, &mut pos)?,
            },
            _ => {
                return Err(ZenonError::Corruption(
                    "invalid ZBP1 target kind tag".into(),
                ));
            }
        };
        let has_key = read_bool(body, &mut pos)?;
        let aead_key = if has_key {
            let raw = read_exact(body, &mut pos, 32)?;
            let mut key = [0u8; 32];
            key.copy_from_slice(raw);
            Some(key)
        } else {
            None
        };
        let zstd_level = i32::from_le_bytes(read_exact(body, &mut pos, 4)?.try_into().unwrap());
        let chunk_size_bytes =
            u64::from_le_bytes(read_exact(body, &mut pos, 8)?.try_into().unwrap()) as usize;
        let pitr_enabled = read_bool(body, &mut pos)?;
        let archive_timeout_ms =
            u64::from_le_bytes(read_exact(body, &mut pos, 8)?.try_into().unwrap());
        let archive_max_ram_bytes =
            u64::from_le_bytes(read_exact(body, &mut pos, 8)?.try_into().unwrap()) as usize;
        let created_at_ms = u64::from_le_bytes(read_exact(body, &mut pos, 8)?.try_into().unwrap());
        let cron_schedule = if version >= 2 {
            if read_bool(body, &mut pos)? {
                Some(read_str(body, &mut pos)?)
            } else {
                None
            }
        } else {
            None
        };

        let profile = BackupProfile {
            name,
            target,
            aead_key,
            zstd_level,
            chunk_size_bytes,
            pitr_enabled,
            archive_timeout_ms,
            archive_max_ram_bytes,
            cron_schedule,
            created_at_ms,
        };
        profile.validate()?;
        profiles.push(profile);
    }

    if pos != body.len() {
        return Err(ZenonError::Corruption(
            "trailing bytes in ZBP1 profile registry".into(),
        ));
    }
    Ok(profiles)
}

fn put_str(out: &mut Vec<u8>, s: &str) -> Result<()> {
    let len = u16::try_from(s.len())
        .map_err(|_| ZenonError::InvalidArg("string field exceeds u16::MAX".into()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn read_exact<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
    let Some(end) = pos.checked_add(n) else {
        return Err(ZenonError::Corruption("ZBP1 offset overflow".into()));
    };
    if end > buf.len() {
        return Err(ZenonError::Corruption("truncated ZBP1 entry".into()));
    }
    let out = &buf[*pos..end];
    *pos = end;
    Ok(out)
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8> {
    Ok(read_exact(buf, pos, 1)?[0])
}

fn read_bool(buf: &[u8], pos: &mut usize) -> Result<bool> {
    match read_u8(buf, pos)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ZenonError::Corruption("invalid ZBP1 boolean byte".into())),
    }
}

fn read_str(buf: &[u8], pos: &mut usize) -> Result<String> {
    let len = u16::from_le_bytes(read_exact(buf, pos, 2)?.try_into().unwrap()) as usize;
    let raw = read_exact(buf, pos, len)?;
    String::from_utf8(raw.to_vec())
        .map_err(|_| ZenonError::Corruption("invalid UTF-8 in ZBP1 string".into()))
}
