use std::collections::{BTreeMap, BTreeSet};
use std::io::{Error as IoError, ErrorKind};
use std::path::{Path, PathBuf};

use zenon_core::{
    AlignedBuf, BlockFileId, BlockIo, Clock, Result, Rng, SECTOR_SIZE, ZenonError, align_up,
};

const DEFAULT_SEED_FALLBACK: u64 = 0x9E37_79B9_7F4A_7C15;
const XORSHIFT64_STAR_MULT: u64 = 0x2545_F491_4F6C_DD1D;
const BASE_WALL_UNIX_US: u64 = 1_700_000_000_000_000;

struct OpenSimFile {
    path: PathBuf,
    prealloc_bytes: u64,
}

pub struct SimulatedEnv {
    dirs: BTreeSet<PathBuf>,
    durable_files: BTreeMap<PathBuf, Vec<u8>>,
    pending_files: BTreeMap<PathBuf, Vec<u8>>,
    open_files: Vec<Option<OpenSimFile>>,
    now_ns: u64,
    wall_unix_us: u64,
    rng_state: u64,
    sync_error_budget: u32,
}

impl SimulatedEnv {
    pub fn new(seed: u64) -> Self {
        let state = if seed == 0 {
            DEFAULT_SEED_FALLBACK
        } else {
            seed
        };
        Self {
            dirs: BTreeSet::new(),
            durable_files: BTreeMap::new(),
            pending_files: BTreeMap::new(),
            open_files: Vec::new(),
            now_ns: 0,
            wall_unix_us: BASE_WALL_UNIX_US,
            rng_state: state,
            sync_error_budget: 0,
        }
    }

    pub fn inject_sync_errors(&mut self, count: u32) {
        self.sync_error_budget = count;
    }

    #[inline]
    pub fn advance_ns(&mut self, delta: u64) {
        self.now_ns = self.now_ns.saturating_add(delta);
        self.wall_unix_us = self.wall_unix_us.saturating_add(delta / 1_000);
    }

    pub fn crash_power_loss(&mut self) {
        self.pending_files = self.durable_files.clone();
        self.open_files.clear();
    }

    pub fn crash_with_torn_sector(&mut self, path: &Path, offset: u64) {
        let tear_start = offset as usize;
        let tear_len = if (self.next_u64() & 1) == 0 {
            512usize
        } else {
            SECTOR_SIZE
        };

        let pending_snapshot = self.pending_files.get(path).cloned();
        let mut next_durable = self.durable_files.clone();

        if let Some(pending) = pending_snapshot {
            let entry = next_durable.entry(path.to_path_buf()).or_default();
            let target_end = align_up(tear_start.saturating_add(tear_len), SECTOR_SIZE);
            let copy_end = pending.len().min(target_end);
            if entry.len() < copy_end {
                let old_len = entry.len();
                entry.resize(copy_end, 0);
                entry[old_len..copy_end].copy_from_slice(&pending[old_len..copy_end]);
            }
            let corrupt_end = tear_start.saturating_add(tear_len);
            if entry.len() < corrupt_end {
                entry.resize(corrupt_end, 0);
            }
            for b in &mut entry[tear_start..corrupt_end] {
                *b ^= (self.next_u64() as u8) | 1;
            }
        } else if let Some(entry) = next_durable.get_mut(path) {
            let corrupt_end = tear_start.saturating_add(tear_len);
            if entry.len() < corrupt_end {
                entry.resize(corrupt_end, 0);
            }
            for b in &mut entry[tear_start..corrupt_end] {
                *b ^= (self.next_u64() as u8) | 1;
            }
        }

        self.durable_files = next_durable;
        self.pending_files = self.durable_files.clone();
        self.open_files.clear();
    }

    pub fn durable_file_len(&self, path: &Path) -> Option<u64> {
        self.durable_files.get(path).map(|v| v.len() as u64)
    }

    pub fn pending_file_len(&self, path: &Path) -> Option<u64> {
        self.pending_files.get(path).map(|v| v.len() as u64)
    }

    pub fn durable_file_count(&self) -> usize {
        self.durable_files.len()
    }

    fn file_path(&self, file: BlockFileId) -> Result<&Path> {
        self.open_files
            .get(file.0 as usize)
            .and_then(|slot| slot.as_ref())
            .map(|f| f.path.as_path())
            .ok_or_else(|| ZenonError::InvalidArg(format!("invalid simulated file {file:?}")))
    }
}

impl BlockIo for SimulatedEnv {
    fn open_direct(&mut self, path: &Path, prealloc_bytes: u64) -> Result<BlockFileId> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !self.dirs.contains(parent)
        {
            return Err(ZenonError::Io(IoError::from(ErrorKind::NotFound)));
        }
        self.pending_files.entry(path.to_path_buf()).or_default();

        let entry = OpenSimFile {
            path: path.to_path_buf(),
            prealloc_bytes,
        };
        if let Some(slot) = self.open_files.iter().position(Option::is_none) {
            self.open_files[slot] = Some(entry);
            return Ok(BlockFileId(slot as u32));
        }
        let id = self.open_files.len() as u32;
        self.open_files.push(Some(entry));
        Ok(BlockFileId(id))
    }

    fn close(&mut self, file: BlockFileId) -> Result<()> {
        let Some(slot) = self.open_files.get_mut(file.0 as usize) else {
            return Err(ZenonError::InvalidArg(format!(
                "invalid simulated file {file:?}"
            )));
        };
        if slot.is_none() {
            return Err(ZenonError::InvalidArg(format!(
                "simulated file already closed {file:?}"
            )));
        }
        *slot = None;
        Ok(())
    }

    fn preallocate(&mut self, file: BlockFileId, offset: u64, len: u64) -> Result<()> {
        let Some(Some(open)) = self.open_files.get_mut(file.0 as usize) else {
            return Err(ZenonError::InvalidArg(format!(
                "invalid simulated file {file:?}"
            )));
        };
        let end = offset.saturating_add(len);
        if end > open.prealloc_bytes {
            open.prealloc_bytes = end;
        }
        Ok(())
    }

    fn read_at(&mut self, file: BlockFileId, offset: u64, buf: &mut AlignedBuf) -> Result<usize> {
        if !(offset as usize).is_multiple_of(SECTOR_SIZE) {
            return Err(ZenonError::InvalidArg("O_DIRECT offset unaligned".into()));
        }
        let path = self.file_path(file)?.to_path_buf();
        let Some(data) = self.pending_files.get(&path) else {
            return Err(ZenonError::Io(IoError::from(ErrorKind::NotFound)));
        };
        let off = offset as usize;
        if off >= data.len() {
            return Ok(0);
        }
        let n = buf.len().min(data.len() - off);
        buf[..n].copy_from_slice(&data[off..off + n]);
        Ok(n)
    }

    fn write_at(
        &mut self,
        file: BlockFileId,
        offset: u64,
        buf: &AlignedBuf,
        len: usize,
    ) -> Result<usize> {
        let aligned_len = align_up(len, SECTOR_SIZE);
        if !(offset as usize).is_multiple_of(SECTOR_SIZE) || aligned_len > buf.len() {
            return Err(ZenonError::InvalidArg(
                "O_DIRECT write alignment invalid".into(),
            ));
        }
        let path = self.file_path(file)?.to_path_buf();
        let data = self.pending_files.entry(path).or_default();
        let start = offset as usize;
        let end = start + aligned_len;
        if data.len() < end {
            data.resize(end, 0);
        }
        data[start..end].copy_from_slice(&buf[..aligned_len]);
        Ok(aligned_len)
    }

    fn write_batch_and_sync(&mut self, file: BlockFileId, writes: &[(u64, &[u8])]) -> Result<()> {
        let path = self.file_path(file)?.to_path_buf();
        for &(offset, slice) in writes {
            if !(offset as usize).is_multiple_of(SECTOR_SIZE) {
                return Err(ZenonError::InvalidArg("O_DIRECT offset unaligned".into()));
            }
            let aligned_len = align_up(slice.len(), SECTOR_SIZE);
            let data = self.pending_files.entry(path.clone()).or_default();
            let start = offset as usize;
            let end = start + aligned_len;
            if data.len() < end {
                data.resize(end, 0);
            }
            data[start..start + slice.len()].copy_from_slice(slice);
            if aligned_len > slice.len() {
                data[start + slice.len()..end].fill(0);
            }
        }
        self.fdatasync(file)
    }

    fn fdatasync(&mut self, file: BlockFileId) -> Result<()> {
        if self.sync_error_budget > 0 {
            self.sync_error_budget -= 1;
            return Err(ZenonError::Io(IoError::other("injected fsync EIO")));
        }
        let path = self.file_path(file)?.to_path_buf();
        if let Some(data) = self.pending_files.get(&path) {
            self.durable_files.insert(path, data.clone());
        }
        Ok(())
    }

    fn file_len(&mut self, file: BlockFileId) -> Result<u64> {
        let path = self.file_path(file)?.to_path_buf();
        let Some(data) = self.pending_files.get(&path) else {
            return Err(ZenonError::Io(IoError::from(ErrorKind::NotFound)));
        };
        Ok(data.len() as u64)
    }

    fn unlink(&mut self, path: &Path) -> Result<()> {
        let removed_pending = self.pending_files.remove(path).is_some();
        let removed_durable = self.durable_files.remove(path).is_some();
        if !removed_pending && !removed_durable {
            return Err(ZenonError::Io(IoError::from(ErrorKind::NotFound)));
        }
        Ok(())
    }

    fn list_dir(&self, dir: &Path) -> Result<Vec<String>> {
        if !self.dirs.contains(dir) {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for path in self.pending_files.keys() {
            if path.parent() == Some(dir)
                && let Some(name) = path.file_name().and_then(|s| s.to_str())
            {
                names.push(name.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    fn create_dir_all(&mut self, dir: &Path) -> Result<()> {
        let mut cur = Some(dir);
        while let Some(p) = cur {
            if p.as_os_str().is_empty() {
                break;
            }
            self.dirs.insert(p.to_path_buf());
            cur = p.parent();
        }
        Ok(())
    }
}

impl Clock for SimulatedEnv {
    #[inline(always)]
    fn now_ns(&self) -> u64 {
        self.now_ns
    }

    #[inline(always)]
    fn wall_unix_us(&self) -> u64 {
        self.wall_unix_us
    }
}

impl Rng for SimulatedEnv {
    #[inline(always)]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        x.wrapping_mul(XORSHIFT64_STAR_MULT)
    }
}
