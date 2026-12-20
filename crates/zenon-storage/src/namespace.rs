use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use hashbrown::{HashMap, HashSet, HashTable};
use zenon_core::{Lsn, Result, TableId, ZenonError, crc32c};

use crate::pax::{ColdPaxTablet, hash_bytes_u64};
use crate::pax_store::{
    PaxDiskStore, decode_manifest, encode_manifest, fsync_dir, manifest_slot_path,
    parse_pax_file_id, pax_file_path,
};

pub const SYSTEM_NS_ID: u32 = 0;
pub const DEFAULT_NS_ID: u32 = 1;
pub const NS_REGISTRY_MAGIC: u32 = 0x5A4E_5331;
pub const NS_REGISTRY_VERSION: u8 = 1;

const REGISTRY_DIR_NAME: &str = "namespaces";
const REGISTRY_FILE_NAME: &str = "registry.bin";
const REGISTRY_TMP_NAME: &str = "registry.bin.tmp";
const REGISTRY_HEADER_BYTES: usize = 16;
const REGISTRY_ENTRY_FIXED_BYTES: usize = 62;
const CRC_BYTES: usize = 4;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceState {
    Active = 1,
    Dormant = 2,
    Draining = 3,
    Dropped = 4,
}

impl NamespaceState {
    #[inline]
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Active),
            2 => Ok(Self::Dormant),
            3 => Ok(Self::Draining),
            4 => Ok(Self::Dropped),
            _ => Err(ZenonError::Corruption(
                "invalid namespace state byte".into(),
            )),
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamespaceQuota {
    pub max_ram_bytes: u64,
    pub max_disk_bytes: u64,
    pub max_conns: u32,
    pub _pad: u32,
    pub max_wal_bytes_per_sec: u64,
}

impl Default for NamespaceQuota {
    fn default() -> Self {
        Self {
            max_ram_bytes: 256 * 1024 * 1024,
            max_disk_bytes: 10 * 1024 * 1024 * 1024,
            max_conns: 1024,
            _pad: 0,
            max_wal_bytes_per_sec: 256 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespaceMeta {
    pub ns_id: u32,
    pub name: String,
    pub state: NamespaceState,
    pub quota: NamespaceQuota,
    pub created_at_ms: u64,
    pub pax_disk_bytes: u64,
    pub last_active_ms: u64,
}

#[inline(never)]
pub fn namespace_fanout_bucket_asm(ns_id: u32) -> (u8, u8) {
    (((ns_id >> 8) & 0xff) as u8, (ns_id & 0xff) as u8)
}

#[inline(never)]
pub fn check_quota_ram_asm(used: u64, add: u64, limit: u64) -> bool {
    used.saturating_add(add) <= limit
}

#[inline]
pub fn namespace_dir(base_dir: &Path, ns_id: u32) -> PathBuf {
    let hi = (ns_id >> 8) & 0xff;
    let lo = ns_id & 0xff;
    base_dir.join(format!(
        "{REGISTRY_DIR_NAME}/{hi:02x}/{lo:02x}/ns_{ns_id:08x}"
    ))
}

pub fn encode_registry_bin(entries: &[NamespaceMeta]) -> Vec<u8> {
    let count = u32::try_from(entries.len()).expect("namespace registry entry count exceeds u32");
    let payload_bytes: usize = entries
        .iter()
        .map(|e| REGISTRY_ENTRY_FIXED_BYTES + e.name.len())
        .sum();
    let mut out = Vec::with_capacity(REGISTRY_HEADER_BYTES + payload_bytes + CRC_BYTES);

    out.extend_from_slice(&NS_REGISTRY_MAGIC.to_le_bytes());
    out.push(NS_REGISTRY_VERSION);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);

    for entry in entries {
        let name_len =
            u16::try_from(entry.name.len()).expect("namespace name length exceeds u16::MAX");
        out.extend_from_slice(&entry.ns_id.to_le_bytes());
        out.push(entry.state as u8);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&entry.quota.max_ram_bytes.to_le_bytes());
        out.extend_from_slice(&entry.quota.max_disk_bytes.to_le_bytes());
        out.extend_from_slice(&entry.quota.max_conns.to_le_bytes());
        out.extend_from_slice(&entry.quota.max_wal_bytes_per_sec.to_le_bytes());
        out.extend_from_slice(&entry.created_at_ms.to_le_bytes());
        out.extend_from_slice(&entry.pax_disk_bytes.to_le_bytes());
        out.extend_from_slice(&entry.last_active_ms.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(entry.name.as_bytes());
    }

    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

pub fn decode_registry_bin(bytes: &[u8]) -> Result<Vec<NamespaceMeta>> {
    if bytes.len() < REGISTRY_HEADER_BYTES + CRC_BYTES {
        return Err(ZenonError::Corruption(
            "truncated namespace registry".into(),
        ));
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    if magic != NS_REGISTRY_MAGIC {
        return Err(ZenonError::Corruption(
            "invalid namespace registry magic".into(),
        ));
    }
    if bytes[4] != NS_REGISTRY_VERSION {
        return Err(ZenonError::Corruption(
            "unsupported namespace registry version".into(),
        ));
    }

    let payload_end = bytes.len() - CRC_BYTES;
    let payload = &bytes[..payload_end];
    let stored_crc = u32::from_le_bytes(bytes[payload_end..].try_into().unwrap());
    if crc32c(payload) != stored_crc {
        return Err(ZenonError::Corruption(
            "namespace registry crc32c mismatch".into(),
        ));
    }

    if payload[5..8].iter().any(|&b| b != 0) || payload[12..16].iter().any(|&b| b != 0) {
        return Err(ZenonError::Corruption(
            "non-zero reserved namespace registry header bytes".into(),
        ));
    }

    let count = u32::from_le_bytes(payload[8..12].try_into().unwrap()) as usize;
    let min_bytes = count
        .checked_mul(REGISTRY_ENTRY_FIXED_BYTES)
        .and_then(|n| n.checked_add(REGISTRY_HEADER_BYTES))
        .ok_or_else(|| ZenonError::Corruption("namespace registry count overflow".into()))?;
    if min_bytes > payload.len() {
        return Err(ZenonError::Corruption(
            "truncated namespace registry entries".into(),
        ));
    }

    let mut entries = Vec::with_capacity(count);
    let mut pos = REGISTRY_HEADER_BYTES;
    for _ in 0..count {
        let fixed_end = pos
            .checked_add(REGISTRY_ENTRY_FIXED_BYTES)
            .ok_or_else(|| ZenonError::Corruption("namespace entry offset overflow".into()))?;
        if fixed_end > payload.len() {
            return Err(ZenonError::Corruption("truncated namespace entry".into()));
        }
        let rec = &payload[pos..fixed_end];
        if rec[5] != 0 || rec[6] != 0 || rec[7] != 0 {
            return Err(ZenonError::Corruption(
                "non-zero reserved namespace entry bytes".into(),
            ));
        }

        let ns_id = u32::from_le_bytes(rec[0..4].try_into().unwrap());
        let state = NamespaceState::from_u8(rec[4])?;
        let max_ram_bytes = u64::from_le_bytes(rec[8..16].try_into().unwrap());
        let max_disk_bytes = u64::from_le_bytes(rec[16..24].try_into().unwrap());
        let max_conns = u32::from_le_bytes(rec[24..28].try_into().unwrap());
        let max_wal_bytes_per_sec = u64::from_le_bytes(rec[28..36].try_into().unwrap());
        let created_at_ms = u64::from_le_bytes(rec[36..44].try_into().unwrap());
        let pax_disk_bytes = u64::from_le_bytes(rec[44..52].try_into().unwrap());
        let last_active_ms = u64::from_le_bytes(rec[52..60].try_into().unwrap());
        let name_len = u16::from_le_bytes(rec[60..62].try_into().unwrap()) as usize;

        pos = fixed_end;
        let name_end = pos
            .checked_add(name_len)
            .ok_or_else(|| ZenonError::Corruption("namespace name length overflow".into()))?;
        if name_end > payload.len() {
            return Err(ZenonError::Corruption("truncated namespace name".into()));
        }
        let name = std::str::from_utf8(&payload[pos..name_end])
            .map_err(|_| ZenonError::Corruption("invalid utf-8 namespace name".into()))?
            .to_owned();
        pos = name_end;

        entries.push(NamespaceMeta {
            ns_id,
            name,
            state,
            quota: NamespaceQuota {
                max_ram_bytes,
                max_disk_bytes,
                max_conns,
                _pad: 0,
                max_wal_bytes_per_sec,
            },
            created_at_ms,
            pax_disk_bytes,
            last_active_ms,
        });
    }

    if pos != payload.len() {
        return Err(ZenonError::Corruption(
            "trailing bytes in namespace registry".into(),
        ));
    }

    Ok(entries)
}

fn persist_registry_atomic(ns_root: &Path, entries: &[NamespaceMeta]) -> Result<()> {
    let encoded = encode_registry_bin(entries);
    let tmp_path = ns_root.join(REGISTRY_TMP_NAME);
    let final_path = ns_root.join(REGISTRY_FILE_NAME);

    let write_res: Result<()> = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    std::fs::rename(&tmp_path, &final_path)?;
    fsync_dir(ns_root)
}

pub struct NamespaceRegistry {
    base_dir: PathBuf,
    max_namespaces: usize,
    entries: Vec<NamespaceMeta>,
    by_id: HashMap<u32, usize>,
    by_name: HashTable<usize>,
    next_id: u32,
}

impl NamespaceRegistry {
    pub fn open(base_dir: impl AsRef<Path>, max_namespaces: usize) -> Result<Self> {
        let base_dir = base_dir.as_ref().to_path_buf();
        let ns_root = base_dir.join(REGISTRY_DIR_NAME);
        std::fs::create_dir_all(&ns_root)?;

        let reg_path = ns_root.join(REGISTRY_FILE_NAME);
        let mut entries = match std::fs::read(&reg_path) {
            Ok(bytes) => decode_registry_bin(&bytes)?,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let seeded = vec![
                    NamespaceMeta {
                        ns_id: SYSTEM_NS_ID,
                        name: "system".into(),
                        state: NamespaceState::Active,
                        quota: NamespaceQuota::default(),
                        created_at_ms: 0,
                        pax_disk_bytes: 0,
                        last_active_ms: 0,
                    },
                    NamespaceMeta {
                        ns_id: DEFAULT_NS_ID,
                        name: "default".into(),
                        state: NamespaceState::Dormant,
                        quota: NamespaceQuota::default(),
                        created_at_ms: 0,
                        pax_disk_bytes: 0,
                        last_active_ms: 0,
                    },
                ];
                persist_registry_atomic(&ns_root, &seeded)?;
                seeded
            }
            Err(err) => return Err(ZenonError::Io(err)),
        };

        let mut by_id: HashMap<u32, usize> = HashMap::with_capacity(entries.len());
        let mut by_name: HashTable<usize> = HashTable::with_capacity(entries.len());
        let mut max_id = DEFAULT_NS_ID;

        for idx in 0..entries.len() {
            if entries[idx].ns_id == SYSTEM_NS_ID {
                entries[idx].state = NamespaceState::Active;
            } else {
                entries[idx].state = NamespaceState::Dormant;
            }
            let ns_id = entries[idx].ns_id;
            if by_id.insert(ns_id, idx).is_some() {
                return Err(ZenonError::Corruption(
                    "duplicate namespace id in registry".into(),
                ));
            }
            let name_hash = hash_bytes_u64(entries[idx].name.as_bytes());
            if by_name
                .find(name_hash, |&existing| {
                    entries[existing].name == entries[idx].name
                })
                .is_some()
            {
                return Err(ZenonError::Corruption(
                    "duplicate namespace name in registry".into(),
                ));
            }
            by_name.insert_unique(name_hash, idx, |&i| {
                hash_bytes_u64(entries[i].name.as_bytes())
            });
            if ns_id > max_id {
                max_id = ns_id;
            }
        }

        let next_id = max_id.saturating_add(1).max(DEFAULT_NS_ID + 1);
        Ok(Self {
            base_dir,
            max_namespaces,
            entries,
            by_id,
            by_name,
            next_id,
        })
    }

    pub fn create_namespace(
        &mut self,
        name: &str,
        requested_id: Option<u32>,
        quota: NamespaceQuota,
        now_ms: u64,
    ) -> Result<NamespaceMeta> {
        if name.is_empty() || name.len() > u16::MAX as usize {
            return Err(ZenonError::InvalidArg("invalid namespace name".into()));
        }
        if name == "system" {
            return Err(ZenonError::InvalidArg(
                "cannot create reserved system namespace".into(),
            ));
        }
        if self.entries.len() >= self.max_namespaces {
            return Err(ZenonError::QuotaExceeded(format!(
                "max_namespaces limit ({}) reached",
                self.max_namespaces
            )));
        }
        if self.find_idx_by_name(name).is_some() {
            return Err(ZenonError::DuplicateKey(format!(
                "namespace '{name}' already exists"
            )));
        }

        let (ns_id, next_id_after) = match requested_id {
            Some(id) => {
                if id == SYSTEM_NS_ID {
                    return Err(ZenonError::InvalidArg(
                        "cannot allocate system namespace id 0".into(),
                    ));
                }
                if self.by_id.contains_key(&id) {
                    return Err(ZenonError::DuplicateKey(format!(
                        "namespace id {id} already exists"
                    )));
                }
                (id, self.next_id.max(id.saturating_add(1)))
            }
            None => {
                let mut candidate = self.next_id.max(DEFAULT_NS_ID + 1);
                while candidate == SYSTEM_NS_ID || self.by_id.contains_key(&candidate) {
                    candidate = candidate
                        .checked_add(1)
                        .ok_or_else(|| ZenonError::Full("namespace id space exhausted".into()))?;
                }
                (candidate, candidate.saturating_add(1))
            }
        };

        let meta = NamespaceMeta {
            ns_id,
            name: name.to_owned(),
            state: NamespaceState::Dormant,
            quota: NamespaceQuota { _pad: 0, ..quota },
            created_at_ms: now_ms,
            pax_disk_bytes: 0,
            last_active_ms: 0,
        };

        let idx = self.entries.len();
        let name_hash = hash_bytes_u64(meta.name.as_bytes());
        self.entries.push(meta.clone());
        self.by_id.insert(ns_id, idx);
        let entries_ref = &self.entries;
        self.by_name.insert_unique(name_hash, idx, |&i| {
            hash_bytes_u64(entries_ref[i].name.as_bytes())
        });

        let ns_root = self.base_dir.join(REGISTRY_DIR_NAME);
        if let Err(err) = persist_registry_atomic(&ns_root, &self.entries) {
            self.by_id.remove(&ns_id);
            if let Ok(occ) = self.by_name.find_entry(name_hash, |&i| i == idx) {
                occ.remove();
            }
            self.entries.pop();
            return Err(err);
        }

        self.next_id = next_id_after;
        Ok(meta)
    }

    pub fn drop_namespace(&mut self, name: &str) -> Result<u32> {
        let Some(idx) = self.find_idx_by_name(name) else {
            return Err(ZenonError::NotFound(format!(
                "namespace '{name}' not found"
            )));
        };
        let ns_id = self.entries[idx].ns_id;
        if ns_id == SYSTEM_NS_ID || name == "system" {
            return Err(ZenonError::InvalidArg(
                "cannot drop system namespace".into(),
            ));
        }

        let name_hash = hash_bytes_u64(self.entries[idx].name.as_bytes());
        self.by_id.remove(&ns_id);
        if let Ok(occ) = self.by_name.find_entry(name_hash, |&i| i == idx) {
            occ.remove();
        }
        let removed = self.entries.swap_remove(idx);
        let old_last = self.entries.len();
        if idx < old_last {
            let moved = &self.entries[idx];
            self.by_id.insert(moved.ns_id, idx);
            let moved_hash = hash_bytes_u64(moved.name.as_bytes());
            if let Some(slot) = self.by_name.find_mut(moved_hash, |&i| i == old_last) {
                *slot = idx;
            }
        }

        let ns_root = self.base_dir.join(REGISTRY_DIR_NAME);
        if let Err(err) = persist_registry_atomic(&ns_root, &self.entries) {
            let restored_idx = self.entries.len();
            let restored_id = removed.ns_id;
            let restored_hash = hash_bytes_u64(removed.name.as_bytes());
            self.entries.push(removed);
            self.by_id.insert(restored_id, restored_idx);
            let entries_ref = &self.entries;
            self.by_name
                .insert_unique(restored_hash, restored_idx, |&i| {
                    hash_bytes_u64(entries_ref[i].name.as_bytes())
                });
            return Err(err);
        }

        let dir = namespace_dir(&self.base_dir, ns_id);
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(ZenonError::Io(err)),
        }

        Ok(ns_id)
    }

    #[inline]
    pub fn get_by_id(&self, ns_id: u32) -> Option<&NamespaceMeta> {
        self.by_id.get(&ns_id).map(|&idx| &self.entries[idx])
    }

    #[inline]
    pub fn get_by_name(&self, name: &str) -> Option<&NamespaceMeta> {
        self.find_idx_by_name(name).map(|idx| &self.entries[idx])
    }

    pub fn list_all(&self) -> Vec<NamespaceMeta> {
        self.entries.clone()
    }

    #[inline]
    pub fn count(&self) -> usize {
        self.entries.len()
    }

    pub fn update_disk_bytes(&mut self, ns_id: u32, pax_disk_bytes: u64) -> Result<()> {
        let Some(&idx) = self.by_id.get(&ns_id) else {
            return Err(ZenonError::NotFound(format!("namespace {ns_id} not found")));
        };
        let prev = self.entries[idx].pax_disk_bytes;
        self.entries[idx].pax_disk_bytes = pax_disk_bytes;
        let ns_root = self.base_dir.join(REGISTRY_DIR_NAME);
        if let Err(err) = persist_registry_atomic(&ns_root, &self.entries) {
            self.entries[idx].pax_disk_bytes = prev;
            return Err(err);
        }
        Ok(())
    }

    pub fn set_state(&mut self, ns_id: u32, state: NamespaceState, now_ms: u64) {
        if let Some(&idx) = self.by_id.get(&ns_id) {
            self.entries[idx].state = state;
            self.entries[idx].last_active_ms = now_ms;
        }
    }

    #[inline]
    fn find_idx_by_name(&self, name: &str) -> Option<usize> {
        let h = hash_bytes_u64(name.as_bytes());
        self.by_name
            .find(h, |&idx| self.entries[idx].name == name)
            .copied()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSnapshotInfo {
    pub name: String,
    pub manifest_gen: u64,
    pub pax_file_count: usize,
    pub total_bytes: u64,
}

fn validate_snap_name(snap_name: &str) -> Result<()> {
    if snap_name.is_empty()
        || snap_name == "."
        || snap_name == ".."
        || snap_name.bytes().any(|b| b == b'/' || b == b'\\' || b == 0)
    {
        return Err(ZenonError::InvalidArg("invalid snapshot name".into()));
    }
    Ok(())
}

pub struct ActiveNamespaceSlot {
    pub ns_id: u32,
    pub pax_store: PaxDiskStore,
    pub ram_bytes: u64,
    pub disk_bytes: u64,
    pub active_conns: u32,
    pub last_active_ms: u64,
}

pub struct NamespaceLifecycleManager {
    pub registry: NamespaceRegistry,
    base_dir: PathBuf,
    max_active_namespaces: usize,
    active: HashMap<u32, ActiveNamespaceSlot>,
}

impl NamespaceLifecycleManager {
    pub fn open(
        base_dir: impl AsRef<Path>,
        max_namespaces: usize,
        max_active_namespaces: usize,
    ) -> Result<Self> {
        let base_dir = base_dir.as_ref().to_path_buf();
        let registry = NamespaceRegistry::open(&base_dir, max_namespaces)?;
        Ok(Self {
            registry,
            base_dir,
            max_active_namespaces,
            active: HashMap::new(),
        })
    }

    pub fn from_registry(registry: NamespaceRegistry, max_active_namespaces: usize) -> Self {
        let base_dir = registry.base_dir.clone();
        Self {
            registry,
            base_dir,
            max_active_namespaces,
            active: HashMap::new(),
        }
    }

    #[inline]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    #[inline]
    pub fn is_active(&self, ns_id: u32) -> bool {
        self.active.contains_key(&ns_id)
    }

    #[inline]
    pub fn active_slot(&self, ns_id: u32) -> Option<&ActiveNamespaceSlot> {
        self.active.get(&ns_id)
    }

    pub fn drop_namespace(&mut self, name: &str) -> Result<u32> {
        if let Some(meta) = self.registry.get_by_name(name)
            && meta.ns_id != SYSTEM_NS_ID
        {
            self.active.remove(&meta.ns_id);
        }
        self.registry.drop_namespace(name)
    }

    pub fn activate_lazy(&mut self, ns_id: u32, now_ms: u64) -> Result<&mut ActiveNamespaceSlot> {
        if self.registry.get_by_id(ns_id).is_none() {
            return Err(ZenonError::NotFound(format!("namespace {ns_id} not found")));
        }

        if self.active.contains_key(&ns_id) {
            self.registry
                .set_state(ns_id, NamespaceState::Active, now_ms);
            let slot = self.active.get_mut(&ns_id).unwrap();
            slot.last_active_ms = now_ms;
            return Ok(slot);
        }

        let pax_dir = namespace_dir(&self.base_dir, ns_id).join("pax");
        let pax_store = PaxDiskStore::open(&pax_dir)?;
        let disk_bytes: u64 = pax_store
            .active_manifest()
            .entries
            .iter()
            .map(|e| e.file_bytes)
            .sum();

        self.active.insert(
            ns_id,
            ActiveNamespaceSlot {
                ns_id,
                pax_store,
                ram_bytes: 0,
                disk_bytes,
                active_conns: 0,
                last_active_ms: now_ms,
            },
        );
        self.registry
            .set_state(ns_id, NamespaceState::Active, now_ms);
        Ok(self.active.get_mut(&ns_id).unwrap())
    }

    pub fn check_ram_quota(&self, ns_id: u32, add_bytes: u64) -> Result<()> {
        let meta = self
            .registry
            .get_by_id(ns_id)
            .ok_or_else(|| ZenonError::NotFound(format!("namespace {ns_id} not found")))?;
        let used = self.active.get(&ns_id).map_or(0, |s| s.ram_bytes);
        if !check_quota_ram_asm(used, add_bytes, meta.quota.max_ram_bytes) {
            return Err(ZenonError::QuotaExceeded(format!(
                "namespace {ns_id} ram quota exceeded ({used} + {add_bytes} > {})",
                meta.quota.max_ram_bytes
            )));
        }
        Ok(())
    }

    pub fn check_disk_quota(&self, ns_id: u32, add_bytes: u64) -> Result<()> {
        let meta = self
            .registry
            .get_by_id(ns_id)
            .ok_or_else(|| ZenonError::NotFound(format!("namespace {ns_id} not found")))?;
        let used = self.active.get(&ns_id).map_or(meta.pax_disk_bytes, |s| {
            s.disk_bytes.max(meta.pax_disk_bytes)
        });
        if !check_quota_ram_asm(used, add_bytes, meta.quota.max_disk_bytes) {
            return Err(ZenonError::QuotaExceeded(format!(
                "namespace {ns_id} disk quota exceeded ({used} + {add_bytes} > {})",
                meta.quota.max_disk_bytes
            )));
        }
        Ok(())
    }

    pub fn record_ram_usage(&mut self, ns_id: u32, ram_bytes: u64) {
        if let Some(slot) = self.active.get_mut(&ns_id) {
            slot.ram_bytes = ram_bytes;
        }
    }

    pub fn collect_hibernation_candidates(&self, now_ms: u64, idle_evict_ms: u64) -> Vec<u32> {
        let mut idle: Vec<(u64, u32)> = Vec::new();
        let mut retained: Vec<(u64, u32)> = Vec::new();

        for (&ns_id, slot) in &self.active {
            if ns_id == SYSTEM_NS_ID {
                continue;
            }
            if now_ms.saturating_sub(slot.last_active_ms) >= idle_evict_ms {
                idle.push((slot.last_active_ms, ns_id));
            } else {
                retained.push((slot.last_active_ms, ns_id));
            }
        }

        idle.sort_unstable();
        let remaining = self.active.len().saturating_sub(idle.len());
        let mut out: Vec<u32> =
            Vec::with_capacity(idle.len() + remaining.saturating_sub(self.max_active_namespaces));
        for (_, ns_id) in idle {
            out.push(ns_id);
        }

        if remaining > self.max_active_namespaces {
            let extra = remaining - self.max_active_namespaces;
            retained.sort_unstable();
            for &(_, ns_id) in retained.iter().take(extra) {
                out.push(ns_id);
            }
        }

        out
    }

    pub fn hibernate_namespace(
        &mut self,
        ns_id: u32,
        tablets: &[(TableId, &ColdPaxTablet)],
        checkpoint_lsn: Lsn,
        now_ms: u64,
    ) -> Result<u64> {
        if ns_id == SYSTEM_NS_ID {
            return Err(ZenonError::InvalidArg(
                "cannot hibernate system namespace".into(),
            ));
        }
        let Some(meta) = self.registry.get_by_id(ns_id) else {
            return Err(ZenonError::NotFound(format!("namespace {ns_id} not found")));
        };
        let fallback_disk_bytes = meta.pax_disk_bytes;

        if !self.active.contains_key(&ns_id) {
            if tablets.is_empty() {
                self.registry
                    .set_state(ns_id, NamespaceState::Dormant, now_ms);
                return Ok(fallback_disk_bytes);
            }
            self.activate_lazy(ns_id, now_ms)?;
        }

        let total_disk_bytes = {
            let slot = self.active.get_mut(&ns_id).unwrap();
            if !tablets.is_empty() {
                let manifest = slot.pax_store.commit_checkpoint(tablets, checkpoint_lsn)?;
                slot.disk_bytes = manifest.entries.iter().map(|e| e.file_bytes).sum();
            }
            slot.disk_bytes
        };

        self.registry.update_disk_bytes(ns_id, total_disk_bytes)?;
        self.active.remove(&ns_id);
        self.registry
            .set_state(ns_id, NamespaceState::Dormant, now_ms);
        Ok(total_disk_bytes)
    }

    pub fn create_hardlink_snapshot(
        &mut self,
        ns_id: u32,
        snap_name: &str,
        now_ms: u64,
    ) -> Result<PathBuf> {
        validate_snap_name(snap_name)?;

        let manifest = self
            .activate_lazy(ns_id, now_ms)?
            .pax_store
            .active_manifest()
            .clone();
        let ns_dir = namespace_dir(&self.base_dir, ns_id);
        let pax_dir = ns_dir.join("pax");
        let snapshots_root = ns_dir.join("snapshots");
        let snap_dir = snapshots_root.join(snap_name);

        if snap_dir.exists() {
            return Err(ZenonError::DuplicateKey(format!(
                "snapshot '{snap_name}' already exists"
            )));
        }
        std::fs::create_dir_all(&snap_dir)?;

        let dst_manifest = snap_dir.join("manifest.bin");
        let res: Result<()> = (|| {
            if manifest.manifest_gen > 0 {
                let src_manifest = manifest_slot_path(&pax_dir, manifest.manifest_gen);
                std::fs::copy(&src_manifest, &dst_manifest)?;
                std::fs::File::open(&dst_manifest)?.sync_all()?;
            } else {
                let encoded = encode_manifest(&manifest);
                let mut f = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&dst_manifest)?;
                f.write_all(&encoded)?;
                f.sync_all()?;
            }
            for entry in &manifest.entries {
                let src = pax_file_path(&pax_dir, entry.pax_file_id);
                let dst = pax_file_path(&snap_dir, entry.pax_file_id);
                std::fs::hard_link(&src, &dst)?;
            }
            fsync_dir(&snap_dir)?;
            fsync_dir(&snapshots_root)?;
            Ok(())
        })();

        if let Err(err) = res {
            let _ = std::fs::remove_dir_all(&snap_dir);
            return Err(err);
        }

        Ok(snap_dir)
    }

    pub fn list_snapshots(&self, ns_id: u32) -> Result<Vec<LocalSnapshotInfo>> {
        if self.registry.get_by_id(ns_id).is_none() {
            return Err(ZenonError::NotFound(format!("namespace {ns_id} not found")));
        }

        let snapshots_root = namespace_dir(&self.base_dir, ns_id).join("snapshots");
        let read_dir = match std::fs::read_dir(&snapshots_root) {
            Ok(rd) => rd,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(ZenonError::Io(err)),
        };

        let mut out = Vec::new();
        for dir_entry in read_dir {
            let dir_entry = dir_entry?;
            if !dir_entry.file_type()?.is_dir() {
                continue;
            }
            let file_name = dir_entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let snap_dir = dir_entry.path();
            let Ok(manifest_bytes) = std::fs::read(snap_dir.join("manifest.bin")) else {
                continue;
            };
            let Ok(manifest) = decode_manifest(&manifest_bytes) else {
                continue;
            };
            let mut valid = true;
            let mut total_bytes = 0u64;
            for entry in &manifest.entries {
                let pax_path = pax_file_path(&snap_dir, entry.pax_file_id);
                match std::fs::metadata(&pax_path) {
                    Ok(meta) if meta.len() >= entry.file_bytes => {
                        total_bytes = total_bytes.saturating_add(entry.file_bytes);
                    }
                    _ => {
                        valid = false;
                        break;
                    }
                }
            }
            if !valid {
                continue;
            }
            out.push(LocalSnapshotInfo {
                name: name.to_owned(),
                manifest_gen: manifest.manifest_gen,
                pax_file_count: manifest.entries.len(),
                total_bytes,
            });
        }

        out.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub fn rollback_to_snapshot(
        &mut self,
        ns_id: u32,
        snap_name: &str,
        now_ms: u64,
    ) -> Result<u64> {
        validate_snap_name(snap_name)?;
        if self.registry.get_by_id(ns_id).is_none() {
            return Err(ZenonError::NotFound(format!("namespace {ns_id} not found")));
        }

        let ns_dir = namespace_dir(&self.base_dir, ns_id);
        let snap_dir = ns_dir.join("snapshots").join(snap_name);
        let manifest_bytes = match std::fs::read(snap_dir.join("manifest.bin")) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(ZenonError::NotFound(format!(
                    "snapshot '{snap_name}' not found"
                )));
            }
            Err(err) => return Err(ZenonError::Io(err)),
        };
        let manifest = decode_manifest(&manifest_bytes)?;

        let mut required_ids: HashSet<u64> = HashSet::with_capacity(manifest.entries.len());
        for entry in &manifest.entries {
            let src = pax_file_path(&snap_dir, entry.pax_file_id);
            let meta = std::fs::metadata(&src).map_err(|err| {
                ZenonError::Corruption(format!(
                    "snapshot '{snap_name}' missing pax file {}: {err}",
                    entry.pax_file_id
                ))
            })?;
            if meta.len() < entry.file_bytes {
                return Err(ZenonError::Corruption(format!(
                    "snapshot '{snap_name}' truncated pax file {}",
                    entry.pax_file_id
                )));
            }
            required_ids.insert(entry.pax_file_id);
        }

        self.active.remove(&ns_id);
        self.registry
            .set_state(ns_id, NamespaceState::Dormant, now_ms);

        let pax_dir = ns_dir.join("pax");
        std::fs::create_dir_all(&pax_dir)?;

        for entry in &manifest.entries {
            let src = pax_file_path(&snap_dir, entry.pax_file_id);
            let dst = pax_file_path(&pax_dir, entry.pax_file_id);
            if let Ok(dst_meta) = std::fs::metadata(&dst) {
                let src_meta = std::fs::metadata(&src)?;
                if dst_meta.ino() == src_meta.ino() && dst_meta.dev() == src_meta.dev() {
                    continue;
                }
                std::fs::remove_file(&dst)?;
            }
            std::fs::hard_link(&src, &dst)?;
        }
        fsync_dir(&pax_dir)?;

        let target_slot = manifest_slot_path(&pax_dir, manifest.manifest_gen);
        let other_slot = manifest_slot_path(&pax_dir, manifest.manifest_gen.wrapping_add(1));
        let tmp_slot = pax_dir.join("manifest.rollback.tmp");

        let write_res: Result<()> = (|| {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_slot)?;
            f.write_all(&manifest_bytes)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = std::fs::remove_file(&tmp_slot);
            return Err(err);
        }
        match std::fs::remove_file(&other_slot) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                let _ = std::fs::remove_file(&tmp_slot);
                return Err(ZenonError::Io(err));
            }
        }
        std::fs::rename(&tmp_slot, &target_slot)?;
        fsync_dir(&pax_dir)?;

        for dir_entry in std::fs::read_dir(&pax_dir)? {
            let dir_entry = dir_entry?;
            let file_name = dir_entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            let Some(file_id) = parse_pax_file_id(name_str) else {
                continue;
            };
            if !required_ids.contains(&file_id) {
                let _ = std::fs::remove_file(dir_entry.path());
            }
        }
        fsync_dir(&pax_dir)?;

        let pax_store = PaxDiskStore::open(&pax_dir)?;
        let restored_gen = pax_store.active_manifest().manifest_gen;
        let disk_bytes: u64 = pax_store
            .active_manifest()
            .entries
            .iter()
            .map(|e| e.file_bytes)
            .sum();

        self.registry.update_disk_bytes(ns_id, disk_bytes)?;
        self.active.insert(
            ns_id,
            ActiveNamespaceSlot {
                ns_id,
                pax_store,
                ram_bytes: 0,
                disk_bytes,
                active_conns: 0,
                last_active_ms: now_ms,
            },
        );
        self.registry
            .set_state(ns_id, NamespaceState::Active, now_ms);
        Ok(restored_gen)
    }

    pub fn clone_from_snapshot(
        &mut self,
        src_ns_id: u32,
        snap_name: &str,
        new_ns_name: &str,
        now_ms: u64,
    ) -> Result<u32> {
        validate_snap_name(snap_name)?;
        let src_quota = self
            .registry
            .get_by_id(src_ns_id)
            .ok_or_else(|| ZenonError::NotFound(format!("namespace {src_ns_id} not found")))?
            .quota;

        let src_snap_dir = namespace_dir(&self.base_dir, src_ns_id)
            .join("snapshots")
            .join(snap_name);
        let manifest_bytes = match std::fs::read(src_snap_dir.join("manifest.bin")) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Err(ZenonError::NotFound(format!(
                    "snapshot '{snap_name}' not found"
                )));
            }
            Err(err) => return Err(ZenonError::Io(err)),
        };
        let manifest = decode_manifest(&manifest_bytes)?;
        for entry in &manifest.entries {
            let src = pax_file_path(&src_snap_dir, entry.pax_file_id);
            let meta = std::fs::metadata(&src).map_err(|err| {
                ZenonError::Corruption(format!(
                    "snapshot '{snap_name}' missing pax file {}: {err}",
                    entry.pax_file_id
                ))
            })?;
            if meta.len() < entry.file_bytes {
                return Err(ZenonError::Corruption(format!(
                    "snapshot '{snap_name}' truncated pax file {}",
                    entry.pax_file_id
                )));
            }
        }

        let dst_meta = self
            .registry
            .create_namespace(new_ns_name, None, src_quota, now_ms)?;
        let dst_ns_id = dst_meta.ns_id;

        let setup_res: Result<u64> = (|| {
            let dst_pax_dir = namespace_dir(&self.base_dir, dst_ns_id).join("pax");
            std::fs::create_dir_all(&dst_pax_dir)?;
            let mut total_bytes = 0u64;
            for entry in &manifest.entries {
                let src = pax_file_path(&src_snap_dir, entry.pax_file_id);
                let dst = pax_file_path(&dst_pax_dir, entry.pax_file_id);
                std::fs::hard_link(&src, &dst)?;
                total_bytes = total_bytes.saturating_add(entry.file_bytes);
            }
            let dst_manifest = manifest_slot_path(&dst_pax_dir, manifest.manifest_gen);
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&dst_manifest)?;
            f.write_all(&manifest_bytes)?;
            f.sync_all()?;
            fsync_dir(&dst_pax_dir)?;
            Ok(total_bytes)
        })();

        let disk_bytes = match setup_res {
            Ok(b) => b,
            Err(err) => {
                let _ = self.registry.drop_namespace(new_ns_name);
                return Err(err);
            }
        };
        if let Err(err) = self.registry.update_disk_bytes(dst_ns_id, disk_bytes) {
            let _ = self.registry.drop_namespace(new_ns_name);
            return Err(err);
        }

        Ok(dst_ns_id)
    }

    pub fn drop_snapshot(&self, ns_id: u32, snap_name: &str) -> Result<()> {
        validate_snap_name(snap_name)?;
        if self.registry.get_by_id(ns_id).is_none() {
            return Err(ZenonError::NotFound(format!("namespace {ns_id} not found")));
        }

        let snapshots_root = namespace_dir(&self.base_dir, ns_id).join("snapshots");
        let snap_dir = snapshots_root.join(snap_name);
        if !snap_dir.exists() {
            return Err(ZenonError::NotFound(format!(
                "snapshot '{snap_name}' not found"
            )));
        }
        std::fs::remove_dir_all(&snap_dir)?;
        fsync_dir(&snapshots_root)?;
        Ok(())
    }
}
