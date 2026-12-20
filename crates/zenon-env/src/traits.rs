use std::path::Path;

use zenon_core::{AlignedBuf, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockFileId(pub u32);

pub trait BlockIo {
    fn open_direct(&mut self, path: &Path, prealloc_bytes: u64) -> Result<BlockFileId>;
    fn close(&mut self, file: BlockFileId) -> Result<()>;
    fn preallocate(&mut self, file: BlockFileId, offset: u64, len: u64) -> Result<()>;
    fn read_at(&mut self, file: BlockFileId, offset: u64, buf: &mut AlignedBuf) -> Result<usize>;
    fn write_at(
        &mut self,
        file: BlockFileId,
        offset: u64,
        buf: &AlignedBuf,
        len: usize,
    ) -> Result<usize>;
    fn write_batch_and_sync(&mut self, file: BlockFileId, writes: &[(u64, &[u8])]) -> Result<()>;
    fn fdatasync(&mut self, file: BlockFileId) -> Result<()>;
    fn file_len(&mut self, file: BlockFileId) -> Result<u64>;
    fn unlink(&mut self, path: &Path) -> Result<()>;
    fn list_dir(&self, dir: &Path) -> Result<Vec<String>>;
    fn create_dir_all(&mut self, dir: &Path) -> Result<()>;
}

pub trait Clock {
    fn now_ns(&self) -> u64;
    fn wall_unix_us(&self) -> u64;
}

pub trait Rng {
    fn next_u64(&mut self) -> u64;
}

pub trait StorageEnv: BlockIo + Clock + Rng {}

impl<T: BlockIo + Clock + Rng> StorageEnv for T {}
