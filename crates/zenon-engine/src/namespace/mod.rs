mod backup;

use std::fs;

use hashbrown::{HashMap, HashSet};
use zenon_core::{
    CoreClock, IndexId, NamespaceId, Result, StorageEnv, TableId, TableSchema, ZenonError,
};
use zenon_storage::{
    ColdPaxTablet, DEFAULT_NS_ID, NamespaceMeta, NamespaceQuota, NamespaceState, SYSTEM_NS_ID,
    Tablet, check_quota_ram_asm, namespace_dir,
};
use zenon_worker::RollupDef;

use crate::{
    NS_CATALOG_FILE_NAME, NamespaceSnapshotEntry, PersistedNamespaceCatalog, ZenonEngine,
    atomic_write_file, estimate_table_store_ram,
};

#[derive(Default)]
pub(crate) struct NsRuntimeMeta {
    pub(crate) ram_bytes: u64,
    pub(crate) quota_override: Option<NamespaceQuota>,
    pub(crate) pax_table_id_map: Vec<(u32, u32)>,
    pub(crate) hibernated: bool,
}

impl NsRuntimeMeta {
    #[inline]
    pub(crate) fn map_pax_table_id(&self, tid: TableId) -> TableId {
        for &(src, dst) in &self.pax_table_id_map {
            if src == tid.0 {
                return TableId(dst);
            }
        }
        tid
    }
}


impl<E: StorageEnv> ZenonEngine<E> {
    pub fn create_namespace(
        &mut self,
        name: &str,
        ns_id: Option<u32>,
        quota: NamespaceQuota,
    ) -> Result<NamespaceMeta> {
        let lower = name.to_ascii_lowercase();
        let now_ms = CoreClock::wall_ms();
        let meta = self
            .ns_mgr
            .registry
            .create_namespace(&lower, ns_id, quota, now_ms)?;
        self.catalog.epoch += 1;
        Ok(meta)
    }

    pub fn drop_namespace(&mut self, name: &str, if_exists: bool) -> Result<Option<NamespaceId>> {
        let lower = name.to_ascii_lowercase();
        let Some(meta) = self.ns_mgr.registry.get_by_name(&lower).cloned() else {
            if if_exists {
                return Ok(None);
            }
            return Err(ZenonError::NotFound(format!(
                "namespace '{name}' not found"
            )));
        };
        if meta.ns_id == SYSTEM_NS_ID || meta.ns_id == DEFAULT_NS_ID {
            return Err(ZenonError::InvalidArg(format!(
                "cannot drop protected namespace '{}'",
                meta.name
            )));
        }
        let target_ns = NamespaceId(meta.ns_id);
        let _ = self.teardown_namespace_tables(target_ns);
        self.lock_mgr.drop_namespace(target_ns);
        self.ns_meta.remove(&meta.ns_id);
        self.ns_mgr.drop_namespace(&lower)?;
        self.catalog.epoch += 1;
        self.persist_catalog()?;
        Ok(Some(target_ns))
    }

    pub(crate) fn teardown_namespace_tables(
        &mut self,
        ns_id: NamespaceId,
    ) -> (Vec<TableSchema>, Vec<RollupDef>) {
        let schemas: Vec<TableSchema> = self
            .catalog
            .by_id
            .values()
            .filter(|s| s.tenant_id == ns_id)
            .map(|s| s.as_ref().clone())
            .collect();
        let tids: HashSet<TableId> = schemas.iter().map(|s| s.id).collect();
        let rollups: Vec<RollupDef> = self
            .catalog
            .rollups
            .iter()
            .filter(|r| tids.contains(&r.table_id))
            .cloned()
            .collect();

        for &tid in &tids {
            if self.tx_mgr.table(tid).is_some() {
                let _ = self.tx_mgr.drop_table(tid);
            }
            self.remove_table_bigserial_counters(tid);
            if let Some(removed) = self.catalog.by_id.remove(&tid) {
                self.catalog
                    .by_name
                    .remove(&(ns_id, removed.name.to_ascii_lowercase()));
                for idx in &removed.indexes {
                    self.catalog
                        .index_by_name
                        .remove(&(ns_id, idx.name.to_ascii_lowercase()));
                }
            }
            self.catalog.remove_rules_for_table(tid);
        }
        self.catalog
            .rollups
            .retain(|r| !tids.contains(&r.table_id));
        (schemas, rollups)
    }

    pub(crate) fn hydrate_namespace_tables_from_pax(
        &mut self,
        ns_id: NamespaceId,
        schemas: &[TableSchema],
        pax_tablets: Vec<(TableId, ColdPaxTablet)>,
    ) -> Result<u64> {
        let mut pax_by_table: HashMap<TableId, Vec<ColdPaxTablet>> = HashMap::new();
        for (tid, cold) in pax_tablets {
            let mapped = self
                .ns_meta
                .get(&ns_id.0)
                .map_or(tid, |m| m.map_pax_table_id(tid));
            pax_by_table.entry(mapped).or_default().push(cold);
        }

        let mut restored_ram = 0u64;
        for schema in schemas {
            let tid = schema.id;
            if self.tx_mgr.table(tid).is_none() {
                let mut base_schema = schema.clone();
                let indexes = std::mem::take(&mut base_schema.indexes);
                self.tx_mgr.create_table(base_schema)?;
                for idx in indexes {
                    self.tx_mgr.create_index(idx)?;
                }
                if let Some(tablets) = pax_by_table.remove(&tid) {
                    let tx_id = self.tx_mgr.begin_tx();
                    let mut inserted_any = false;
                    for cold in &tablets {
                        for page in &cold.pages {
                            for r in 0..page.row_count {
                                let row = page.decode_row(schema, r);
                                self.tx_mgr.tx_put(tx_id, tid, row)?;
                                inserted_any = true;
                            }
                        }
                    }
                    if inserted_any {
                        self.tx_mgr.commit_tx_deferred(tx_id)?;
                        let _ = self.tx_mgr.seal_cold_tablets(tid)?;
                    } else {
                        let _ = self.tx_mgr.abort_tx(tx_id);
                    }
                }
                for rollup in &self.catalog.rollups {
                    if rollup.table_id == tid {
                        let _ = self.tx_mgr.create_rollup(rollup.clone());
                    }
                }
            }
            self.seed_table_bigserial_counters(tid);
            if let Some(store) = self.tx_mgr.table(tid) {
                restored_ram = restored_ram.saturating_add(estimate_table_store_ram(store));
            }
        }
        Ok(restored_ram)
    }

    pub(crate) fn remap_and_register_ns_catalog(
        &mut self,
        dst_ns: NamespaceId,
        tables: Vec<TableSchema>,
        rollups: Vec<RollupDef>,
        src_pax_map: Vec<(u32, u32)>,
    ) -> Vec<(u32, u32)> {
        let mut old_to_new_tid: HashMap<u32, u32> = HashMap::with_capacity(tables.len());
        let mut pax_id_map: HashMap<u32, u32> = HashMap::with_capacity(tables.len());
        for mut schema in tables {
            let src_tid = schema.id.0;
            let new_tid = TableId(self.catalog.next_table_id);
            self.catalog.next_table_id = self.catalog.next_table_id.saturating_add(1);
            schema.id = new_tid;
            schema.tenant_id = dst_ns;
            for idx in &mut schema.indexes {
                idx.id = IndexId(self.catalog.next_index_id);
                self.catalog.next_index_id = self.catalog.next_index_id.saturating_add(1);
                idx.table_id = new_tid;
            }
            old_to_new_tid.insert(src_tid, new_tid.0);
            pax_id_map.insert(src_tid, new_tid.0);
            self.catalog.insert_table(schema);
        }
        for (orig_pax_tid, intermediate_tid) in src_pax_map {
            if let Some(&new_tid) = old_to_new_tid.get(&intermediate_tid) {
                pax_id_map.insert(orig_pax_tid, new_tid);
            }
        }
        for mut rollup in rollups {
            if let Some(&new_tid) = old_to_new_tid.get(&rollup.table_id.0) {
                rollup.table_id = TableId(new_tid);
                self.catalog.rollups.push(rollup);
            }
        }
        let mut flat: Vec<(u32, u32)> = pax_id_map.into_iter().collect();
        flat.sort_unstable();
        flat
    }

    pub fn list_namespaces(&self) -> Vec<NamespaceSnapshotEntry> {
        let mut list: Vec<NamespaceSnapshotEntry> = self
            .ns_mgr
            .registry
            .list_all()
            .into_iter()
            .map(|m| {
                let (state_str, ram_bytes, disk_bytes) = if m.ns_id == SYSTEM_NS_ID {
                    ("Active", 0, 0)
                } else if let Some(slot) = self.ns_mgr.active_slot(m.ns_id) {
                    (
                        "Active",
                        slot.ram_bytes,
                        slot.disk_bytes.max(m.pax_disk_bytes),
                    )
                } else {
                    let s = match m.state {
                        NamespaceState::Active => "Active",
                        NamespaceState::Dormant => "Dormant",
                        NamespaceState::Draining => "Draining",
                        NamespaceState::Dropped => "Dropped",
                    };
                    (s, 0, m.pax_disk_bytes)
                };
                NamespaceSnapshotEntry {
                    ns_id: m.ns_id,
                    name: m.name,
                    state: state_str.into(),
                    ram_bytes,
                    pax_disk_bytes: disk_bytes,
                }
            })
            .collect();
        list.sort_unstable_by_key(|e| e.ns_id);
        list
    }

    #[inline]
    pub fn namespace_id_by_name(&self, name: &str) -> Option<u32> {
        self.ns_mgr
            .registry
            .get_by_name(&name.to_ascii_lowercase())
            .map(|m| m.ns_id)
    }

    pub fn set_namespace_quota(&mut self, ns_id: NamespaceId, quota: NamespaceQuota) -> Result<()> {
        if self.ns_mgr.registry.get_by_id(ns_id.0).is_none() {
            return Err(ZenonError::NotFound(format!(
                "namespace {} not found",
                ns_id.0
            )));
        }
        self.ns_meta.entry(ns_id.0).or_default().quota_override = Some(quota);
        Ok(())
    }

    pub fn collect_hibernation_candidates(&self, now_ms: u64, idle_evict_ms: u64) -> Vec<u32> {
        self.ns_mgr
            .collect_hibernation_candidates(now_ms, idle_evict_ms)
    }

    pub fn effective_ns_quota(&self, ns_id: NamespaceId) -> Result<NamespaceQuota> {
        if let Some(q) = self.ns_meta.get(&ns_id.0).and_then(|m| m.quota_override) {
            return Ok(q);
        }
        self.ns_mgr
            .registry
            .get_by_id(ns_id.0)
            .map(|m| m.quota)
            .ok_or_else(|| ZenonError::NotFound(format!("namespace {} not found", ns_id.0)))
    }

    pub(crate) fn check_ns_write_quota(
        &self,
        ns_id: NamespaceId,
        add_ram_bytes: u64,
    ) -> Result<()> {
        if ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "system namespace is read-only".into(),
            ));
        }
        let quota = self.effective_ns_quota(ns_id)?;
        let used_ram = self.ns_meta.get(&ns_id.0).map_or(0, |m| m.ram_bytes);
        if !check_quota_ram_asm(used_ram, add_ram_bytes, quota.max_ram_bytes) {
            return Err(ZenonError::QuotaExceeded(format!(
                "namespace {} ram quota exceeded ({used_ram} + {add_ram_bytes} > {})",
                ns_id.0, quota.max_ram_bytes
            )));
        }
        let meta = self.ns_mgr.registry.get_by_id(ns_id.0);
        let used_disk = self
            .ns_mgr
            .active_slot(ns_id.0)
            .map(|s| s.disk_bytes)
            .unwrap_or_else(|| meta.map_or(0, |m| m.pax_disk_bytes));
        if !check_quota_ram_asm(used_disk, 0, quota.max_disk_bytes) {
            return Err(ZenonError::QuotaExceeded(format!(
                "namespace {} disk quota exceeded ({used_disk} > {})",
                ns_id.0, quota.max_disk_bytes
            )));
        }
        Ok(())
    }

    pub(crate) fn add_ns_ram_usage(&mut self, ns_id: NamespaceId, delta: u64) {
        let entry = self.ns_meta.entry(ns_id.0).or_default();
        entry.ram_bytes = entry.ram_bytes.saturating_add(delta);
        self.ns_mgr.record_ram_usage(ns_id.0, entry.ram_bytes);
    }

    pub(crate) fn sub_ns_ram_usage(&mut self, ns_id: NamespaceId, delta: u64) {
        let entry = self.ns_meta.entry(ns_id.0).or_default();
        entry.ram_bytes = entry.ram_bytes.saturating_sub(delta);
        self.ns_mgr.record_ram_usage(ns_id.0, entry.ram_bytes);
    }

    pub fn ensure_namespace_active(&mut self, ns_id: NamespaceId) -> Result<bool> {
        if ns_id.is_system() {
            return Ok(false);
        }
        let now_ms = CoreClock::wall_ms();
        let was_active = self.ns_mgr.is_active(ns_id.0);
        let was_hibernated = self.ns_meta.get(&ns_id.0).is_some_and(|m| m.hibernated);
        if was_active && !was_hibernated {
            let _ = self.ns_mgr.activate_lazy(ns_id.0, now_ms)?;
            self.lock_mgr.activate_namespace(ns_id);
            return Ok(false);
        }

        let pax_tablets = {
            let slot = self.ns_mgr.activate_lazy(ns_id.0, now_ms)?;
            let (_, tablets) = slot.pax_store.load_all_tablets()?;
            tablets
        };

        let mut ns_schemas: Vec<TableSchema> = self
            .catalog
            .by_id
            .values()
            .filter(|s| s.tenant_id == ns_id)
            .map(|s| s.as_ref().clone())
            .collect();
        ns_schemas.sort_by_key(|s| s.id);

        let restored_ram =
            self.hydrate_namespace_tables_from_pax(ns_id, &ns_schemas, pax_tablets)?;

        let meta = self.ns_meta.entry(ns_id.0).or_default();
        meta.hibernated = false;
        meta.ram_bytes = restored_ram;
        self.lock_mgr.activate_namespace(ns_id);
        self.ns_mgr.record_ram_usage(ns_id.0, restored_ram);
        if was_hibernated {
            self.persist_catalog()?;
        }
        Ok(true)
    }

    pub fn seal_namespace_pax(&mut self, ns_id: NamespaceId) -> Result<u64> {
        if ns_id.is_system() {
            return Ok(0);
        }
        let now_ms = CoreClock::wall_ms();
        let _ = self.ns_mgr.activate_lazy(ns_id.0, now_ms)?;

        let mut tids: Vec<TableId> = self
            .catalog
            .by_id
            .values()
            .filter(|s| s.tenant_id == ns_id)
            .map(|s| s.id)
            .collect();
        tids.sort_unstable();

        for &tid in &tids {
            if self.tx_mgr.table(tid).is_some() {
                let _ = self.tx_mgr.seal_cold_tablets(tid)?;
            }
        }
        self.flush_wal_group_commit()?;
        let checkpoint_lsn = self.wal_checkpoint_lsn();

        let mut sealed_refs: Vec<(TableId, &ColdPaxTablet)> = Vec::new();
        for &tid in &tids {
            let Some(store) = self.tx_mgr.table(tid) else {
                continue;
            };
            let mut table_tablets: Vec<&Tablet> = store.tablets_iter().collect();
            table_tablets.sort_unstable_by_key(|t| t.id);
            for tablet in table_tablets {
                if let Some(cold) = tablet.cold.as_deref() {
                    sealed_refs.push((tid, cold));
                }
            }
        }

        let disk_bytes = {
            let slot = self.ns_mgr.activate_lazy(ns_id.0, now_ms)?;
            let needs_commit = !sealed_refs.is_empty()
                || slot.pax_store.active_manifest().manifest_gen == 0
                || !slot.pax_store.active_manifest().entries.is_empty();
            if needs_commit {
                let manifest = slot
                    .pax_store
                    .commit_checkpoint(&sealed_refs, checkpoint_lsn)?;
                let total: u64 = manifest.entries.iter().map(|e| e.file_bytes).sum();
                slot.disk_bytes = total;
                self.ns_mgr.registry.update_disk_bytes(ns_id.0, total)?;
                total
            } else {
                slot.disk_bytes
            }
        };
        if let Some(meta) = self.ns_meta.get_mut(&ns_id.0) {
            meta.pax_table_id_map.clear();
        }
        self.persist_namespace_catalog(ns_id.0)?;
        Ok(disk_bytes)
    }

    pub(crate) fn persist_namespace_catalog(&self, ns_id: u32) -> Result<()> {
        if ns_id == SYSTEM_NS_ID {
            return Ok(());
        }
        let Some(meta) = self.ns_mgr.registry.get_by_id(ns_id) else {
            return Ok(());
        };
        let ns_dir = namespace_dir(&self.data_dir, ns_id);
        fs::create_dir_all(&ns_dir)?;

        let target_ns = NamespaceId(ns_id);
        let mut tables: Vec<TableSchema> = self
            .catalog
            .by_id
            .values()
            .filter(|s| s.tenant_id == target_ns)
            .map(|s| s.as_ref().clone())
            .collect();
        tables.sort_by_key(|s| s.id);
        let tids: HashSet<TableId> = tables.iter().map(|s| s.id).collect();
        let rollups: Vec<RollupDef> = self
            .catalog
            .rollups
            .iter()
            .filter(|r| tids.contains(&r.table_id))
            .cloned()
            .collect();
        let pax_table_id_map: Vec<(u32, u32)> = self
            .ns_meta
            .get(&ns_id)
            .map(|m| m.pax_table_id_map.clone())
            .unwrap_or_default();

        let doc = PersistedNamespaceCatalog {
            ns_id,
            ns_name: meta.name.clone(),
            tables,
            rollups,
            pax_table_id_map,
        };
        let bytes =
            serde_json::to_vec(&doc).map_err(|e| ZenonError::Io(std::io::Error::other(e)))?;
        atomic_write_file(&ns_dir.join(NS_CATALOG_FILE_NAME), &bytes)
    }

    pub fn hibernate_namespace(&mut self, ns_id: NamespaceId) -> Result<u64> {
        if ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "cannot hibernate system namespace".into(),
            ));
        }
        if self.lock_mgr.namespace_has_locks(ns_id) {
            return Err(ZenonError::LockNotAvailable(
                "cannot hibernate namespace with active locks".into(),
            ));
        }
        let now_ms = CoreClock::wall_ms();
        let mut tids: Vec<TableId> = self
            .catalog
            .by_id
            .values()
            .filter(|s| s.tenant_id == ns_id)
            .map(|s| s.id)
            .collect();
        tids.sort_unstable();

        for &tid in &tids {
            if self.tx_mgr.table(tid).is_some() {
                let _ = self.tx_mgr.seal_cold_tablets(tid)?;
            }
        }
        self.flush_wal_group_commit()?;
        let checkpoint_lsn = self.wal_checkpoint_lsn();

        let mut sealed_refs: Vec<(TableId, &ColdPaxTablet)> = Vec::new();
        for &tid in &tids {
            let Some(store) = self.tx_mgr.table(tid) else {
                continue;
            };
            let mut table_tablets: Vec<&Tablet> = store.tablets_iter().collect();
            table_tablets.sort_unstable_by_key(|t| t.id);
            for tablet in table_tablets {
                if let Some(cold) = tablet.cold.as_deref() {
                    sealed_refs.push((tid, cold));
                }
            }
        }

        let disk_bytes =
            self.ns_mgr
                .hibernate_namespace(ns_id.0, &sealed_refs, checkpoint_lsn, now_ms)?;

        for tid in tids {
            if self.tx_mgr.table(tid).is_some() {
                let _ = self.tx_mgr.drop_table(tid);
            }
            self.remove_table_bigserial_counters(tid);
        }
        self.lock_mgr.hibernate_namespace(ns_id);
        let meta = self.ns_meta.entry(ns_id.0).or_default();
        meta.hibernated = true;
        meta.ram_bytes = 0;
        meta.pax_table_id_map.clear();
        self.persist_namespace_catalog(ns_id.0)?;
        self.persist_catalog()?;
        Ok(disk_bytes)
    }
}
