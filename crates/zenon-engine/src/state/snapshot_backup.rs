use std::fs::{self, File};
use std::path::{Path, PathBuf};

use hashbrown::{HashMap, HashSet};
use zenon_core::{
    CoreClock, IndexId, Lsn, NamespaceId, Result, StorageEnv, TableId, TableSchema, ZenonError,
};
use zenon_storage::{
    ColdPaxTablet, LocalSnapshotInfo, NamespaceQuota, SYSTEM_NS_ID, decode_manifest, namespace_dir,
};
use zenon_worker::RollupDef;

use crate::{
    NS_CATALOG_FILE_NAME, PersistedNamespaceCatalog, PreparedBackupView, ZenonEngine,
    estimate_table_store_ram, link_or_copy,
};

impl<E: StorageEnv> ZenonEngine<E> {
    pub fn snapshot_namespace(&mut self, ns_id: NamespaceId, snap_name: &str) -> Result<PathBuf> {
        if ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "cannot snapshot system namespace".into(),
            ));
        }
        self.ensure_namespace_active(ns_id)?;
        let _ = self.seal_namespace_pax(ns_id)?;
        let now_ms = CoreClock::wall_ms();
        let snap_dir = self
            .ns_mgr
            .create_hardlink_snapshot(ns_id.0, snap_name, now_ms)?;
        let src_cat = namespace_dir(&self.data_dir, ns_id.0).join(NS_CATALOG_FILE_NAME);
        if src_cat.is_file() {
            let dst_cat = snap_dir.join(NS_CATALOG_FILE_NAME);
            fs::copy(&src_cat, &dst_cat)?;
            File::open(&dst_cat)?.sync_all()?;
        }
        Ok(snap_dir)
    }

    pub fn snapshot_namespace_hardlink(
        &mut self,
        ns_id: NamespaceId,
        snap_name: &str,
    ) -> Result<PathBuf> {
        self.snapshot_namespace(ns_id, snap_name)
    }

    pub fn list_namespace_snapshots(&self, ns_id: NamespaceId) -> Result<Vec<LocalSnapshotInfo>> {
        self.ns_mgr.list_snapshots(ns_id.0)
    }

    pub fn rollback_namespace_snapshot(
        &mut self,
        ns_id: NamespaceId,
        snap_name: &str,
    ) -> Result<u64> {
        if ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "cannot rollback system namespace".into(),
            ));
        }
        let now_ms = CoreClock::wall_ms();
        let ns_dir = namespace_dir(&self.data_dir, ns_id.0);
        let snap_cat_path = ns_dir
            .join("snapshots")
            .join(snap_name)
            .join(NS_CATALOG_FILE_NAME);
        let snap_catalog = if snap_cat_path.is_file() {
            let raw = fs::read(&snap_cat_path)?;
            Some(
                serde_json::from_slice::<PersistedNamespaceCatalog>(&raw).map_err(|e| {
                    ZenonError::Corruption(format!("corrupt snapshot {NS_CATALOG_FILE_NAME}: {e}"))
                })?,
            )
        } else {
            None
        };

        let restored_gen = self
            .ns_mgr
            .rollback_to_snapshot(ns_id.0, snap_name, now_ms)?;

        let existing_schemas: Vec<TableSchema> = self
            .catalog
            .by_id
            .values()
            .filter(|s| s.tenant_id == ns_id)
            .map(|s| s.as_ref().clone())
            .collect();
        let existing_tids: HashSet<TableId> = existing_schemas.iter().map(|s| s.id).collect();
        let existing_rollups: Vec<RollupDef> = self
            .catalog
            .rollups
            .iter()
            .filter(|r| existing_tids.contains(&r.table_id))
            .cloned()
            .collect();

        for tid in &existing_tids {
            if self.tx_mgr.table(*tid).is_some() {
                let _ = self.tx_mgr.drop_table(*tid);
            }
            self.remove_table_bigserial_counters(*tid);
            if let Some(removed) = self.catalog.by_id.remove(tid) {
                self.catalog
                    .by_name
                    .remove(&(ns_id, removed.name.to_ascii_lowercase()));
                for idx in &removed.indexes {
                    self.catalog
                        .index_by_name
                        .remove(&(ns_id, idx.name.to_ascii_lowercase()));
                }
            }
        }
        self.catalog
            .rollups
            .retain(|r| !existing_tids.contains(&r.table_id));

        let (mut target_schemas, target_rollups, id_map) = match snap_catalog {
            Some(sc) => {
                let mut map = HashMap::with_capacity(sc.pax_table_id_map.len());
                for (src_id, dst_id) in sc.pax_table_id_map {
                    map.insert(src_id, dst_id);
                }
                (sc.tables, sc.rollups, map)
            }
            None => (existing_schemas, existing_rollups, HashMap::new()),
        };
        target_schemas.sort_by_key(|s| s.id);

        if id_map.is_empty() {
            self.pax_table_id_maps.remove(&ns_id.0);
        } else {
            self.pax_table_id_maps.insert(ns_id.0, id_map);
        }

        for schema in &target_schemas {
            self.catalog.next_table_id = self
                .catalog
                .next_table_id
                .max(schema.id.0.saturating_add(1));
            for idx in &schema.indexes {
                self.catalog.next_index_id =
                    self.catalog.next_index_id.max(idx.id.0.saturating_add(1));
            }
            self.catalog.insert_table(schema.clone());
        }
        for rollup in target_rollups {
            self.catalog.rollups.push(rollup);
        }

        let pax_tablets = {
            let slot = self.ns_mgr.activate_lazy(ns_id.0, now_ms)?;
            let (_, tablets) = slot.pax_store.load_all_tablets()?;
            tablets
        };
        let map_ref = self.pax_table_id_maps.get(&ns_id.0);
        let mut pax_by_table: HashMap<TableId, Vec<ColdPaxTablet>> = HashMap::new();
        for (tid, cold) in pax_tablets {
            let mapped = map_ref
                .and_then(|m| m.get(&tid.0).copied())
                .map_or(tid, TableId);
            pax_by_table.entry(mapped).or_default().push(cold);
        }

        let mut restored_ram = 0u64;
        for schema in &target_schemas {
            let tid = schema.id;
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
            self.seed_table_bigserial_counters(tid);
            if let Some(store) = self.tx_mgr.table(tid) {
                restored_ram = restored_ram.saturating_add(estimate_table_store_ram(store));
            }
        }

        self.hibernated_ns.remove(&ns_id.0);
        self.ns_ram_bytes.insert(ns_id.0, restored_ram);
        self.ns_mgr.record_ram_usage(ns_id.0, restored_ram);
        self.catalog.epoch += 1;
        self.persist_namespace_catalog(ns_id.0)?;
        self.persist_catalog()?;
        Ok(restored_gen)
    }

    pub fn clone_namespace_snapshot(
        &mut self,
        src_ns_id: NamespaceId,
        snap_name: &str,
        dst_ns_name: &str,
    ) -> Result<NamespaceId> {
        if src_ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "cannot clone system namespace".into(),
            ));
        }
        let lower_dst = dst_ns_name.to_ascii_lowercase();
        let now_ms = CoreClock::wall_ms();

        let src_snap_cat_path = namespace_dir(&self.data_dir, src_ns_id.0)
            .join("snapshots")
            .join(snap_name)
            .join(NS_CATALOG_FILE_NAME);
        let (src_tables, src_rollups, src_pax_map) = if src_snap_cat_path.is_file() {
            let raw = fs::read(&src_snap_cat_path)?;
            let sc: PersistedNamespaceCatalog = serde_json::from_slice(&raw).map_err(|e| {
                ZenonError::Corruption(format!("corrupt snapshot {NS_CATALOG_FILE_NAME}: {e}"))
            })?;
            (sc.tables, sc.rollups, sc.pax_table_id_map)
        } else {
            let mut tables: Vec<TableSchema> = self
                .catalog
                .by_id
                .values()
                .filter(|s| s.tenant_id == src_ns_id)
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
            (tables, rollups, Vec::new())
        };

        let dst_ns_id =
            self.ns_mgr
                .clone_from_snapshot(src_ns_id.0, snap_name, &lower_dst, now_ms)?;
        let dst_ns = NamespaceId(dst_ns_id);

        let mut old_to_new_tid: HashMap<u32, u32> = HashMap::with_capacity(src_tables.len());
        let mut pax_id_map: HashMap<u32, u32> = HashMap::with_capacity(src_tables.len());
        for mut schema in src_tables {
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
        for mut rollup in src_rollups {
            if let Some(&new_tid) = old_to_new_tid.get(&rollup.table_id.0) {
                rollup.table_id = TableId(new_tid);
                self.catalog.rollups.push(rollup);
            }
        }

        if !pax_id_map.is_empty() {
            self.pax_table_id_maps.insert(dst_ns_id, pax_id_map);
        }
        self.hibernated_ns.insert(dst_ns_id);
        self.ns_ram_bytes.insert(dst_ns_id, 0);
        self.catalog.epoch += 1;
        self.persist_namespace_catalog(dst_ns_id)?;
        self.persist_catalog()?;
        Ok(dst_ns)
    }

    pub fn drop_namespace_snapshot(&self, ns_id: NamespaceId, snap_name: &str) -> Result<()> {
        if ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "cannot drop snapshot on system namespace".into(),
            ));
        }
        self.ns_mgr.drop_snapshot(ns_id.0, snap_name)
    }

    pub fn prepare_backup_snapshot_view(
        &mut self,
        backup_id: u64,
        namespace_filter: Option<NamespaceId>,
    ) -> Result<PreparedBackupView> {
        let now_ms = CoreClock::wall_ms();
        let snap_name = format!("__backup_{backup_id:016x}");
        let view_dir = self.data_dir.join(format!(".backup_view_{backup_id:016x}"));
        let _ = fs::remove_dir_all(&view_dir);
        fs::create_dir_all(&view_dir)?;

        let target_ns_ids: Vec<u32> = match namespace_filter {
            Some(ns) => {
                if self.ns_mgr.registry.get_by_id(ns.0).is_none() {
                    let _ = fs::remove_dir_all(&view_dir);
                    return Err(ZenonError::NotFound(format!(
                        "namespace {} not found",
                        ns.0
                    )));
                }
                if ns.is_system() {
                    Vec::new()
                } else {
                    vec![ns.0]
                }
            }
            None => self
                .ns_mgr
                .registry
                .list_all()
                .into_iter()
                .filter(|m| m.ns_id != SYSTEM_NS_ID)
                .map(|m| m.ns_id)
                .collect(),
        };

        let mut snapshotted_ns_ids = Vec::with_capacity(target_ns_ids.len());
        let prep_res: Result<()> = (|| {
            for &ns_id in &target_ns_ids {
                let ns = NamespaceId(ns_id);
                let is_hib = self.hibernated_ns.contains(&ns_id);
                let ns_cat = namespace_dir(&self.data_dir, ns_id).join(NS_CATALOG_FILE_NAME);
                if !(is_hib && ns_cat.is_file()) {
                    let _ = self.seal_namespace_pax(ns)?;
                }
                let snap_dir = self
                    .ns_mgr
                    .create_hardlink_snapshot(ns_id, &snap_name, now_ms)?;
                snapshotted_ns_ids.push(ns_id);

                let view_ns_dir = namespace_dir(&view_dir, ns_id);
                let view_pax_dir = view_ns_dir.join("pax");
                fs::create_dir_all(&view_pax_dir)?;

                if ns_cat.is_file() {
                    link_or_copy(&ns_cat, &view_ns_dir.join(NS_CATALOG_FILE_NAME))?;
                }

                let snap_manifest = snap_dir.join("manifest.bin");
                if snap_manifest.is_file() {
                    let mbytes = fs::read(&snap_manifest)?;
                    let manifest = decode_manifest(&mbytes)?;
                    let slot_name = if manifest.manifest_gen % 2 == 0 {
                        "manifest_a.bin"
                    } else {
                        "manifest_b.bin"
                    };
                    link_or_copy(&snap_manifest, &view_pax_dir.join(slot_name))?;
                    for entry in &manifest.entries {
                        let fname = format!("pax_{:016x}.pax", entry.pax_file_id);
                        link_or_copy(&snap_dir.join(&fname), &view_pax_dir.join(&fname))?;
                    }
                }
            }

            if namespace_filter.is_none() {
                for rel in ["namespaces/registry.bin", "identity.bin", "config.lkg.bin"] {
                    let src = self.data_dir.join(rel);
                    if src.is_file() {
                        let dst = view_dir.join(rel);
                        if let Some(p) = dst.parent() {
                            fs::create_dir_all(p)?;
                        }
                        link_or_copy(&src, &dst)?;
                    }
                }
            }
            if namespace_filter.is_none() || namespace_filter == Some(NamespaceId::SYSTEM) {
                let rel = "namespaces/00/00/ns_00000000/backup_profiles.bin";
                let src = self.data_dir.join(rel);
                if src.is_file() {
                    let dst = view_dir.join(rel);
                    if let Some(p) = dst.parent() {
                        fs::create_dir_all(p)?;
                    }
                    link_or_copy(&src, &dst)?;
                }
            }
            Ok(())
        })();

        if let Err(err) = prep_res {
            let _ = fs::remove_dir_all(&view_dir);
            self.cleanup_backup_snapshots(&snap_name, &snapshotted_ns_ids);
            return Err(err);
        }

        Ok(PreparedBackupView {
            view_dir,
            snap_name,
            snapshotted_ns_ids,
            checkpoint_lsn: self.wal_checkpoint_lsn().0,
            namespace_filter,
        })
    }

    pub fn cleanup_backup_snapshots(&self, snap_name: &str, ns_ids: &[u32]) {
        for &ns_id in ns_ids {
            let _ = self.ns_mgr.drop_snapshot(ns_id, snap_name);
        }
    }

    pub fn mount_restored_namespace(
        &mut self,
        ns_name: &str,
        archived_ns_id: u32,
        quota: NamespaceQuota,
        staged_ns_dir: &Path,
    ) -> Result<NamespaceId> {
        let lower = ns_name.to_ascii_lowercase();
        if lower == "system" || archived_ns_id == SYSTEM_NS_ID {
            return Err(ZenonError::InvalidArg(
                "cannot online-restore system namespace".into(),
            ));
        }

        let staged_cat_path = staged_ns_dir.join(NS_CATALOG_FILE_NAME);
        let staged_cat: PersistedNamespaceCatalog = if staged_cat_path.is_file() {
            let raw = fs::read(&staged_cat_path)?;
            serde_json::from_slice(&raw).map_err(|e| {
                ZenonError::Corruption(format!("corrupt restored {NS_CATALOG_FILE_NAME}: {e}"))
            })?
        } else {
            PersistedNamespaceCatalog {
                ns_id: archived_ns_id,
                ns_name: lower.clone(),
                tables: Vec::new(),
                rollups: Vec::new(),
                pax_table_id_map: Vec::new(),
            }
        };

        let now_ms = CoreClock::wall_ms();
        let mounted_ns_id = if let Some(existing) = self.ns_mgr.registry.get_by_name(&lower) {
            let existing_id = existing.ns_id;
            let existing_ns = NamespaceId(existing_id);
            let old_tids: Vec<TableId> = self
                .catalog
                .by_id
                .values()
                .filter(|s| s.tenant_id == existing_ns)
                .map(|s| s.id)
                .collect();
            for tid in old_tids {
                if self.tx_mgr.table(tid).is_some() {
                    let _ = self.tx_mgr.drop_table(tid);
                }
                self.remove_table_bigserial_counters(tid);
                if let Some(removed) = self.catalog.by_id.remove(&tid) {
                    self.catalog
                        .by_name
                        .remove(&(existing_ns, removed.name.to_ascii_lowercase()));
                    for idx in &removed.indexes {
                        self.catalog
                            .index_by_name
                            .remove(&(existing_ns, idx.name.to_ascii_lowercase()));
                    }
                }
                self.catalog.rollups.retain(|r| r.table_id != tid);
            }
            let _ = self
                .ns_mgr
                .hibernate_namespace(existing_id, &[], Lsn(0), now_ms);
            existing_id
        } else {
            let req_id = if self.ns_mgr.registry.get_by_id(archived_ns_id).is_none() {
                Some(archived_ns_id)
            } else {
                None
            };
            self.ns_mgr
                .registry
                .create_namespace(&lower, req_id, quota, now_ms)?
                .ns_id
        };

        let dst_ns_dir = namespace_dir(&self.data_dir, mounted_ns_id);
        let dst_pax_dir = dst_ns_dir.join("pax");
        let _ = fs::remove_dir_all(&dst_pax_dir);
        fs::create_dir_all(&dst_pax_dir)?;

        let staged_pax_dir = staged_ns_dir.join("pax");
        if staged_pax_dir.is_dir() {
            for entry in fs::read_dir(&staged_pax_dir)? {
                let entry = entry?;
                let src = entry.path();
                if src.is_file() {
                    let dst = dst_pax_dir.join(entry.file_name());
                    if fs::rename(&src, &dst).is_err() {
                        fs::copy(&src, &dst)?;
                    }
                }
            }
        }

        let mounted_ns = NamespaceId(mounted_ns_id);
        let mut old_to_new_tid: HashMap<u32, u32> = HashMap::with_capacity(staged_cat.tables.len());
        let mut pax_id_map: HashMap<u32, u32> = HashMap::with_capacity(staged_cat.tables.len());
        for mut schema in staged_cat.tables {
            let src_tid = schema.id.0;
            let new_tid = TableId(self.catalog.next_table_id);
            self.catalog.next_table_id = self.catalog.next_table_id.saturating_add(1);
            schema.id = new_tid;
            schema.tenant_id = mounted_ns;
            for idx in &mut schema.indexes {
                idx.id = IndexId(self.catalog.next_index_id);
                self.catalog.next_index_id = self.catalog.next_index_id.saturating_add(1);
                idx.table_id = new_tid;
            }
            old_to_new_tid.insert(src_tid, new_tid.0);
            pax_id_map.insert(src_tid, new_tid.0);
            self.catalog.insert_table(schema);
        }
        for (orig_pax_tid, intermediate_tid) in staged_cat.pax_table_id_map {
            if let Some(&new_tid) = old_to_new_tid.get(&intermediate_tid) {
                pax_id_map.insert(orig_pax_tid, new_tid);
            }
        }
        for mut rollup in staged_cat.rollups {
            if let Some(&new_tid) = old_to_new_tid.get(&rollup.table_id.0) {
                rollup.table_id = TableId(new_tid);
                self.catalog.rollups.push(rollup);
            }
        }

        if !pax_id_map.is_empty() {
            self.pax_table_id_maps.insert(mounted_ns_id, pax_id_map);
        }
        self.hibernated_ns.insert(mounted_ns_id);
        self.ensure_namespace_active(mounted_ns)?;
        let _ = self.seal_namespace_pax(mounted_ns)?;
        self.catalog.epoch += 1;
        self.persist_catalog()?;
        Ok(mounted_ns)
    }
}
