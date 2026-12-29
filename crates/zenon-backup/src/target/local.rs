use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use zenon_core::{Result, ZenonError};

use super::BackupTarget;

const WAL_ARCHIVE_DIR: &str = "wal_archive";
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct LocalFsTarget {
    pub root: PathBuf,
}

impl LocalFsTarget {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn object_path(&self, rel_path: &str) -> Result<PathBuf> {
        validate_object_path(rel_path)?;
        Ok(self.root.join(rel_path))
    }

    fn wal_dir(&self) -> PathBuf {
        self.root.join(WAL_ARCHIVE_DIR)
    }

    fn wal_path(&self, name: &str) -> Result<PathBuf> {
        validate_object_path(name)?;
        Ok(self.wal_dir().join(name))
    }
}

impl BackupTarget for LocalFsTarget {
    fn put_object(&self, rel_path: &str, data: &[u8]) -> Result<String> {
        let dst = self.object_path(rel_path)?;
        atomic_write_slice(&dst, data)?;
        Ok(dst.to_string_lossy().into_owned())
    }

    fn get_object(&self, rel_path: &str) -> Result<Vec<u8>> {
        let path = self.object_path(rel_path)?;
        std::fs::read(&path).map_err(|e| map_not_found(e, rel_path))
    }

    fn object_len(&self, rel_path: &str) -> Result<u64> {
        let path = self.object_path(rel_path)?;
        let meta = std::fs::metadata(&path).map_err(|e| map_not_found(e, rel_path))?;
        Ok(meta.len())
    }

    fn put_wal_archive(&self, name: &str, data: &[u8]) -> Result<()> {
        let dst = self.wal_path(name)?;
        atomic_write_slice(&dst, data)
    }

    fn list_wal_archives(&self) -> Result<Vec<String>> {
        let dir = self.wal_dir();
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(ZenonError::Io(e)),
        };
        let mut names = Vec::new();
        for entry in rd {
            let entry = entry?;
            let fname = entry.file_name();
            let s = fname.to_string_lossy();
            if s.ends_with(".zwal") && !s.starts_with('.') {
                names.push(s.into_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    fn get_wal_archive(&self, name: &str) -> Result<Vec<u8>> {
        let path = self.wal_path(name)?;
        std::fs::read(&path).map_err(|e| map_not_found(e, name))
    }
}

fn validate_object_path(name: &str) -> Result<()> {
    if name.is_empty() || name.starts_with('/') || name.contains("..") || name.contains('\\') {
        return Err(ZenonError::InvalidArg(format!(
            "invalid backup object path: {name}"
        )));
    }
    Ok(())
}

fn map_not_found(err: std::io::Error, name: &str) -> ZenonError {
    if err.kind() == ErrorKind::NotFound {
        ZenonError::NotFound(format!("backup object not found: {name}"))
    } else {
        ZenonError::Io(err)
    }
}

fn atomic_write_slice(dst: &Path, data: &[u8]) -> Result<()> {
    let Some(parent) = dst.parent() else {
        return Err(ZenonError::InvalidArg("target path has no parent".into()));
    };
    std::fs::create_dir_all(parent)?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".zenon_bk_{}_{seq}.tmp", std::process::id()));
    let write_res = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, dst)?;
    let dir = File::open(parent)?;
    dir.sync_all()?;
    Ok(())
}
