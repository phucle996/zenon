use std::path::{Path, PathBuf};

use hashbrown::HashMap;
use hashbrown::hash_map::Entry;
use zenon_core::{Lsn, Result, TableId, ZenonError};

use super::namespace_dir;
use super::registry::{NamespaceRegistry, NamespaceState, SYSTEM_NS_ID, check_quota_ram_asm};
use crate::pax::ColdPaxTablet;
use crate::pax_store::PaxDiskStore;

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
    pub(super) base_dir: PathBuf,
    max_active_namespaces: usize,
    pub(super) active: HashMap<u32, ActiveNamespaceSlot>,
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

        match self.active.entry(ns_id) {
            Entry::Occupied(entry) => {
                self.registry
                    .set_state(ns_id, NamespaceState::Active, now_ms);
                let slot = entry.into_mut();
                slot.last_active_ms = now_ms;
                Ok(slot)
            }
            Entry::Vacant(entry) => {
                let pax_dir = namespace_dir(&self.base_dir, ns_id).join("pax");
                let pax_store = PaxDiskStore::open(&pax_dir)?;
                let disk_bytes: u64 = pax_store
                    .active_manifest()
                    .entries
                    .iter()
                    .map(|e| e.file_bytes)
                    .sum();
                self.registry
                    .set_state(ns_id, NamespaceState::Active, now_ms);
                Ok(entry.insert(ActiveNamespaceSlot {
                    ns_id,
                    pax_store,
                    ram_bytes: 0,
                    disk_bytes,
                    active_conns: 0,
                    last_active_ms: now_ms,
                }))
            }
        }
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

        let slot = match self.active.get_mut(&ns_id) {
            Some(slot) => slot,
            None => {
                if tablets.is_empty() {
                    self.registry
                        .set_state(ns_id, NamespaceState::Dormant, now_ms);
                    return Ok(fallback_disk_bytes);
                }
                self.activate_lazy(ns_id, now_ms)?
            }
        };

        let total_disk_bytes = {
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
}
