pub mod local;
pub mod s3;

use std::path::PathBuf;

use zenon_core::Result;

use crate::profile::BackupTargetKind;

pub use local::LocalFsTarget;
pub use s3::S3Target;

pub trait BackupTarget: Send + Sync {
    fn put_object(&self, rel_path: &str, data: &[u8]) -> Result<String>;
    fn get_object(&self, rel_path: &str) -> Result<Vec<u8>>;
    fn object_len(&self, rel_path: &str) -> Result<u64>;
    fn put_wal_archive(&self, name: &str, data: &[u8]) -> Result<()>;
    fn list_wal_archives(&self) -> Result<Vec<String>>;
    fn get_wal_archive(&self, name: &str) -> Result<Vec<u8>>;
}

pub enum TargetBackend {
    LocalFs(LocalFsTarget),
    S3(S3Target),
}

impl TargetBackend {
    pub fn from_kind(kind: &BackupTargetKind, upload_threads: usize) -> Self {
        match kind {
            BackupTargetKind::LocalFs { path } => {
                Self::LocalFs(LocalFsTarget::new(PathBuf::from(path)))
            }
            BackupTargetKind::S3 {
                endpoint,
                bucket,
                prefix,
                region,
                access_key,
                secret_key,
                use_tls,
            } => Self::S3(S3Target {
                endpoint: endpoint.clone(),
                bucket: bucket.clone(),
                prefix: prefix.clone(),
                region: region.clone(),
                access_key: access_key.clone(),
                secret_key: secret_key.clone(),
                use_tls: *use_tls,
                upload_threads: upload_threads.max(1),
                min_multipart_bytes: crate::profile::DEFAULT_CHUNK_SIZE_BYTES,
                tls_ca_pem: None,
            }),
        }
    }
}

impl BackupTarget for TargetBackend {
    fn put_object(&self, rel_path: &str, data: &[u8]) -> Result<String> {
        match self {
            Self::LocalFs(t) => t.put_object(rel_path, data),
            Self::S3(t) => t.put_object(rel_path, data),
        }
    }

    fn get_object(&self, rel_path: &str) -> Result<Vec<u8>> {
        match self {
            Self::LocalFs(t) => t.get_object(rel_path),
            Self::S3(t) => t.get_object(rel_path),
        }
    }

    fn object_len(&self, rel_path: &str) -> Result<u64> {
        match self {
            Self::LocalFs(t) => t.object_len(rel_path),
            Self::S3(t) => t.object_len(rel_path),
        }
    }

    fn put_wal_archive(&self, name: &str, data: &[u8]) -> Result<()> {
        match self {
            Self::LocalFs(t) => t.put_wal_archive(name, data),
            Self::S3(t) => t.put_wal_archive(name, data),
        }
    }

    fn list_wal_archives(&self) -> Result<Vec<String>> {
        match self {
            Self::LocalFs(t) => t.list_wal_archives(),
            Self::S3(t) => t.list_wal_archives(),
        }
    }

    fn get_wal_archive(&self, name: &str) -> Result<Vec<u8>> {
        match self {
            Self::LocalFs(t) => t.get_wal_archive(name),
            Self::S3(t) => t.get_wal_archive(name),
        }
    }
}
