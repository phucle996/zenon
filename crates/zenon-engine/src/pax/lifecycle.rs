use std::fs;

use hashbrown::HashMap;

use zenon_box::wal_box_tablet_id;
use zenon_core::{Lsn, NamespaceId, Result, StorageEnv, TableId, TabletId, ZenonError, crc32c};
use zenon_storage::{ColdPaxTablet, CowSnapshotManifest, SYSTEM_NS_ID, Tablet};
use zenon_worker::MaintenanceReport;

use crate::state::bootstrap::PAX_CKPT_HLC_FILE;
use crate::{SealCheckpointOutcome, ZenonEngine, atomic_write_file};

impl<E: StorageEnv> ZenonEngine<E> {
    pub fn seal_table(&mut self, table_name: &str) -> Result<usize> {
        let tid = self
            .catalog
            .table_by_name_in_ns(self.active_ns, table_name)
            .ok_or_else(|| ZenonError::NotFound(format!("table '{table_name}' not found")))?
            .id;
        self.tx_mgr.seal_cold_tablets(tid)
    }

    pub fn seal_all_tables(&mut self) -> Result<usize> {
        let tids: Vec<TableId> = self.catalog.by_id.keys().copied().collect();
        let mut total = 0usize;
        for tid in tids {
            if self.tx_mgr.table(tid).is_some() {
                total += self.tx_mgr.seal_cold_tablets(tid)?;
            }
        }
        Ok(total)
    }

    pub fn seal_tables_above_threshold(&mut self, hot_row_threshold: usize) -> Result<usize> {
        let tids: Vec<TableId> = self.catalog.by_id.keys().copied().collect();
        let mut total = 0usize;
        for tid in tids {
            let (hot_rows, dead_rows, cold_rows) = self
                .tx_mgr
                .table(tid)
                .map(|s| {
                    s.tablets_iter().fold((0usize, 0usize, 0usize), |(h, d, c), t| {
                        let cold_r = t.cold.as_ref().map_or(0, |p| p.total_rows);
                        (h + t.hot.len(), d + t.delta.dead_count(), c + cold_r)
                    })
                })
                .unwrap_or((0, 0, 0));
            let needs_hot_seal = hot_row_threshold > 0 && hot_rows >= hot_row_threshold;
            let needs_dead_compaction =
                dead_rows > 0 && cold_rows > 0 && dead_rows.saturating_mul(4) >= cold_rows;
            if needs_hot_seal || needs_dead_compaction {
                total += self.tx_mgr.seal_cold_tablets(tid)?;
            }
        }
        Ok(total)
    }

    pub fn run_shadow_maintenance(&mut self) -> Result<MaintenanceReport> {
        self.tx_mgr.run_shadow_maintenance()
    }

    pub fn run_maintenance_without_wal_gc(&mut self) -> Result<MaintenanceReport> {
        self.tx_mgr.run_maintenance_without_wal_gc()
    }

    pub fn seal_and_checkpoint_pax(
        &mut self,
        hot_row_threshold: Option<usize>,
    ) -> Result<SealCheckpointOutcome> {
        let sealed_count = match hot_row_threshold {
            None => self.seal_all_tables()?,
            Some(threshold) => {
                let mut sealed = self.seal_tables_above_threshold(threshold)?;
                if sealed > 0 {
                    sealed += self.seal_dirty_cold_tables()?;
                }
                sealed
            }
        };

        let should_commit = self.pax_store.is_some()
            && (sealed_count > 0
                || hot_row_threshold.is_none()
                    && (self.pax_manifest_gen() == 0
                        || self.wal_checkpoint_lsn() > self.pax_checkpoint_lsn()));
        let checkpoint_lsn = if should_commit {
            let ckpt = self.commit_pax_checkpoint()?;
            let active_user_ns: Vec<u32> = self
                .ns_mgr
                .registry
                .list_all()
                .into_iter()
                .filter(|m| m.ns_id != SYSTEM_NS_ID && self.ns_mgr.is_active(m.ns_id))
                .map(|m| m.ns_id)
                .collect();
            for ns_id in active_user_ns {
                let _ = self.seal_namespace_pax(NamespaceId(ns_id));
            }
            ckpt
        } else {
            None
        };

        Ok(SealCheckpointOutcome {
            sealed_count,
            checkpoint_lsn,
        })
    }

    pub fn seal_single_tablet_and_checkpoint(
        &mut self,
        table_id: TableId,
        tablet_id: TabletId,
    ) -> Result<(bool, Option<Lsn>)> {
        let sealed = self.tx_mgr.seal_single_tablet(table_id, tablet_id)?;
        if !sealed {
            return Ok((false, None));
        }
        let _ = self.seal_dirty_cold_tables()?;
        let ckpt = self.commit_pax_checkpoint()?;
        Ok((true, ckpt))
    }

    pub fn repack_single_tablet_and_checkpoint(
        &mut self,
        table_id: TableId,
        tablet_id: TabletId,
    ) -> Result<(bool, Option<Lsn>)> {
        let repacked = self.tx_mgr.repack_single_tablet(table_id, tablet_id)?;
        if !repacked {
            return Ok((false, None));
        }
        let _ = self.seal_dirty_cold_tables()?;
        let ckpt = self.commit_pax_checkpoint()?;
        Ok((true, ckpt))
    }

    pub fn commit_pax_checkpoint(&mut self) -> Result<Option<Lsn>> {
        if self.pax_store.is_none() {
            return Ok(None);
        }
        self.flush_wal_group_commit()?;
        let checkpoint_lsn = self.wal_checkpoint_lsn();

        let mut tids: Vec<TableId> = self.catalog.by_id.keys().copied().collect();
        tids.sort_unstable();

        let mut sealed_refs: Vec<(TableId, &ColdPaxTablet)> = Vec::new();
        for tid in &tids {
            let Some(store) = self.tx_mgr.table(*tid) else {
                continue;
            };
            let mut table_tablets: Vec<&Tablet> = store.tablets_iter().collect();
            table_tablets.sort_unstable_by_key(|t| t.id);
            for tablet in table_tablets {
                let is_dirty = !tablet.hot.is_empty()
                    || !tablet.delta.overlay.is_empty()
                    || tablet.delta.dead_count() > 0;
                if let Some(cold) = tablet.cold.as_deref() {
                    if is_dirty {
                        return Ok(None);
                    }
                    sealed_refs.push((*tid, cold));
                }
            }
        }
        if sealed_refs.is_empty() {
            return Ok(None);
        }

        let Some(store) = self.pax_store.as_mut() else {
            return Ok(None);
        };
        let manifest = store.commit_checkpoint(&sealed_refs, checkpoint_lsn)?;
        let _ = self.checkpoint_boxes(manifest.checkpoint_lsn);
        if self.wal_cluster.is_some() {
            let wal_shards_dir = self.data_dir.join("wal_shards");
            fs::create_dir_all(&wal_shards_dir)?;
            let hlc_val = self.tx_mgr.hlc().current().0;
            let mut buf = [0u8; 12];
            buf[..8].copy_from_slice(&hlc_val.to_le_bytes());
            let crc = crc32c(&buf[..8]);
            buf[8..12].copy_from_slice(&crc.to_le_bytes());
            atomic_write_file(&wal_shards_dir.join(PAX_CKPT_HLC_FILE), &buf)?;
        }
        Ok(Some(manifest.checkpoint_lsn))
    }

    pub fn reclaim_wal_for_active_manifest(&mut self, requested_lsn: Lsn) -> Result<usize> {
        let Some(store) = self.pax_store.as_ref() else {
            return Ok(0);
        };
        let manifest = store.active_manifest();
        if manifest.manifest_gen == 0 || manifest.entries.is_empty() {
            return Ok(0);
        }
        let mut effective_lsn = requested_lsn.min(manifest.checkpoint_lsn);
        if let Some(broker) = self.wal_broker.as_ref() {
            effective_lsn = Lsn(broker.reclaimable_critical_lsn(effective_lsn.0));
        }
        if effective_lsn.0 == 0 {
            return Ok(0);
        }

        let mut persisted_by_table: HashMap<TableId, usize> = HashMap::new();
        let mut persisted_tablets: Vec<(TableId, TabletId)> =
            Vec::with_capacity(manifest.entries.len());
        for entry in &manifest.entries {
            *persisted_by_table.entry(entry.table_id).or_insert(0) += 1;
            persisted_tablets.push((entry.table_id, entry.tablet_id));
        }

        let mut persisted_tables: Vec<TableId> = Vec::new();
        for (table_id, count) in persisted_by_table {
            if let Some(tstore) = self.tx_mgr.table(table_id)
                && tstore.tablet_count() == count
            {
                persisted_tables.push(table_id);
            }
        }

        let box_ckpts: Vec<(TabletId, Lsn)> = self
            .checkpoint_boxes(effective_lsn)
            .unwrap_or_default()
            .into_iter()
            .map(|(bid, lsn)| (wal_box_tablet_id(bid), lsn.min(effective_lsn)))
            .collect();
        let mut reclaimed =
            self.tx_mgr
                .reclaim_wal_before(effective_lsn, &persisted_tables, &persisted_tablets)?;
        if !box_ckpts.is_empty() {
            reclaimed += self.tx_mgr.reclaim_box_wal_before(&box_ckpts)?;
        }
        Ok(reclaimed)
    }

    fn seal_dirty_cold_tables(&mut self) -> Result<usize> {
        let tids: Vec<TableId> = self.catalog.by_id.keys().copied().collect();
        let mut total = 0usize;
        for tid in tids {
            let has_dirty_cold = self.tx_mgr.table(tid).is_some_and(|s| {
                s.tablets_iter().any(|t| {
                    t.cold.is_some()
                        && (!t.hot.is_empty()
                            || !t.delta.overlay.is_empty()
                            || t.delta.dead_count() > 0)
                })
            });
            if has_dirty_cold {
                total += self.tx_mgr.seal_cold_tablets(tid)?;
            }
        }
        Ok(total)
    }

    pub fn capture_snapshot(&mut self, name: &str) -> Result<CowSnapshotManifest> {
        let manifest = self.tx_mgr.capture_snapshot();
        self.persist_snapshot(name, &manifest)?;
        Ok(manifest)
    }

    fn persist_snapshot(&self, name: &str, manifest: &CowSnapshotManifest) -> Result<()> {
        let snap_dir = self.data_dir.join("snapshots");
        fs::create_dir_all(&snap_dir)?;
        let safe_name: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let filename = if safe_name.is_empty() {
            format!("snapshot_{}.json", manifest.snapshot_id)
        } else {
            format!("{safe_name}.json")
        };
        let json = manifest.to_json()?;
        atomic_write_file(&snap_dir.join(filename), json.as_bytes())
    }
}
