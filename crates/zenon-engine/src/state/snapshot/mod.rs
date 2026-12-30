pub(crate) mod backend;
mod table;

use std::sync::Arc;

use hashbrown::{HashMap, HashSet};
use zenon_box::BoxSchema;
use zenon_core::{
    NamespaceId, StorageEnv, TableId, TableSchema, TxId, Value, decode_tuple,
    extract_index_key_bytes,
};
use zenon_planner::CatalogProvider;
use zenon_storage::{DEFAULT_NS_ID, PreAggregates, SYSTEM_NS_ID};
use zenon_worker::RollupDef;

use crate::pax::scan::find_tablet_for_pk;
use crate::{NamespaceSnapshotEntry, ZenonEngine, lookup_catalog_table_id};

pub use table::TableSnapshot;
pub(crate) use table::TabletSnapshot;

const SMALL_DIRTY_KEY_CAP: usize = 8;

#[derive(Clone)]
pub(crate) struct RollupSnapshot {
    pub(crate) def: RollupDef,
    pub(crate) groups: Vec<(Vec<Value>, PreAggregates)>,
}

#[derive(Clone)]
pub struct ReadSnapshot {
    pub by_name: Arc<HashMap<(NamespaceId, String), TableId>>,
    pub schemas: Arc<HashMap<TableId, Arc<TableSchema>>>,
    pub tables: HashMap<TableId, Arc<TableSnapshot>>,
    pub boxes: Arc<Vec<BoxSchema>>,
    pub(crate) rollups: Arc<HashMap<(NamespaceId, String), Arc<RollupSnapshot>>>,
    pub ns_by_name: Arc<HashMap<String, u32>>,
    pub namespaces: Arc<Vec<NamespaceSnapshotEntry>>,
    pub active_namespaces: Arc<HashSet<u32>>,
    pub wal_checkpoint_lsn: u64,
    pub pax_checkpoint_lsn: u64,
    pub pax_manifest_gen: u64,
    pub epoch: u64,
    pub last_tx_id: TxId,
}

impl ReadSnapshot {
    pub fn empty() -> Self {
        let mut ns_by_name = HashMap::new();
        ns_by_name.insert("system".into(), SYSTEM_NS_ID);
        ns_by_name.insert("default".into(), DEFAULT_NS_ID);
        let mut active_namespaces = HashSet::new();
        active_namespaces.insert(SYSTEM_NS_ID);
        Self {
            by_name: Arc::new(HashMap::new()),
            schemas: Arc::new(HashMap::new()),
            tables: HashMap::new(),
            boxes: Arc::new(Vec::new()),
            rollups: Arc::new(HashMap::new()),
            ns_by_name: Arc::new(ns_by_name),
            namespaces: Arc::new(vec![
                NamespaceSnapshotEntry {
                    ns_id: SYSTEM_NS_ID,
                    name: "system".into(),
                    state: "Active".into(),
                    ram_bytes: 0,
                    pax_disk_bytes: 0,
                },
                NamespaceSnapshotEntry {
                    ns_id: DEFAULT_NS_ID,
                    name: "default".into(),
                    state: "Dormant".into(),
                    ram_bytes: 0,
                    pax_disk_bytes: 0,
                },
            ]),
            active_namespaces: Arc::new(active_namespaces),
            wal_checkpoint_lsn: 0,
            pax_checkpoint_lsn: 0,
            pax_manifest_gen: 0,
            epoch: 1,
            last_tx_id: TxId(1),
        }
    }

    #[inline]
    pub fn table_by_name_in_ns(&self, ns_id: NamespaceId, name: &str) -> Option<&TableSchema> {
        let id = lookup_catalog_table_id(&self.by_name, ns_id, name)?;
        self.tables
            .get(&id)
            .map(|t| t.schema.as_ref())
            .or_else(|| self.schemas.get(&id).map(Arc::as_ref))
    }

    #[inline]
    pub fn schema_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.tables
            .get(&id)
            .map(|t| t.schema.as_ref())
            .or_else(|| self.schemas.get(&id).map(Arc::as_ref))
    }

    #[inline]
    pub(crate) fn schema_arc_by_id(&self, id: TableId) -> Option<Arc<TableSchema>> {
        self.tables
            .get(&id)
            .map(|t| Arc::clone(&t.schema))
            .or_else(|| self.schemas.get(&id).map(Arc::clone))
    }

    #[inline]
    pub fn table_id_by_name_in_ns(&self, ns_id: NamespaceId, name: &str) -> Option<TableId> {
        lookup_catalog_table_id(&self.by_name, ns_id, name)
    }

    #[inline]
    pub fn ns_id_by_name(&self, name: &str) -> Option<u32> {
        if let Some(&id) = self.ns_by_name.get(name) {
            return Some(id);
        }
        if name.bytes().any(|b| b.is_ascii_uppercase()) {
            self.ns_by_name.get(&name.to_ascii_lowercase()).copied()
        } else {
            None
        }
    }

    #[inline]
    pub fn ns_name_by_id(&self, ns_id: u32) -> Option<&str> {
        self.namespaces
            .binary_search_by_key(&ns_id, |n| n.ns_id)
            .ok()
            .map(|idx| self.namespaces[idx].name.as_str())
    }
}

impl CatalogProvider for ReadSnapshot {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.table_by_name_in_ns(NamespaceId::DEFAULT, name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.schema_by_id(id)
    }

    fn schema_epoch(&self) -> u64 {
        self.epoch
    }

    fn estimated_rows(&self, id: TableId) -> Option<u64> {
        self.tables.get(&id).map(|t| t.row_count)
    }
}

pub(crate) struct NsSnapshotView<'a> {
    pub(crate) ns_id: NamespaceId,
    pub(crate) snap: &'a ReadSnapshot,
}

impl CatalogProvider for NsSnapshotView<'_> {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.snap.table_by_name_in_ns(self.ns_id, name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.snap.table_by_id(id)
    }

    fn schema_epoch(&self) -> u64 {
        self.snap.epoch
    }

    fn namespace_id(&self) -> u32 {
        self.ns_id.0
    }

    fn estimated_rows(&self, id: TableId) -> Option<u64> {
        self.snap.tables.get(&id).map(|t| t.row_count)
    }
}

impl<E: StorageEnv> ZenonEngine<E> {
    pub fn build_read_snapshot(&self) -> ReadSnapshot {
        let mut tables = HashMap::with_capacity(self.catalog.by_id.len());
        for (&tid, schema_arc) in &self.catalog.by_id {
            if let Some(store) = self.tx_mgr.table(tid) {
                tables.insert(
                    tid,
                    Arc::new(TableSnapshot::from_store(store, Arc::clone(schema_arc))),
                );
            }
        }
        let mut rollups = HashMap::with_capacity(self.catalog.rollups.len());
        for def in &self.catalog.rollups {
            if let Some(rstore) = self.tx_mgr.rollup(&def.name)
                && let Some(schema) = self.catalog.by_id.get(&def.table_id)
            {
                rollups.insert(
                    (schema.tenant_id, def.name.clone()),
                    Arc::new(RollupSnapshot {
                        def: def.clone(),
                        groups: rstore.query_all(),
                    }),
                );
            }
        }
        let namespaces = self.list_namespaces();
        let mut ns_by_name = HashMap::with_capacity(namespaces.len());
        let mut active_namespaces = HashSet::with_capacity(namespaces.len());
        for entry in &namespaces {
            ns_by_name.insert(entry.name.clone(), entry.ns_id);
            if entry.state == "Active" {
                active_namespaces.insert(entry.ns_id);
            }
        }
        let mut boxes: Vec<BoxSchema> = self.box_store.schemas().cloned().collect();
        boxes.sort_unstable_by_key(|b| b.id);
        ReadSnapshot {
            by_name: Arc::new(self.catalog.by_name.clone()),
            schemas: Arc::new(self.catalog.by_id.clone()),
            tables,
            boxes: Arc::new(boxes),
            rollups: Arc::new(rollups),
            ns_by_name: Arc::new(ns_by_name),
            namespaces: Arc::new(namespaces),
            active_namespaces: Arc::new(active_namespaces),
            wal_checkpoint_lsn: self.wal_checkpoint_lsn().0,
            pax_checkpoint_lsn: self.pax_checkpoint_lsn().0,
            pax_manifest_gen: self.pax_manifest_gen(),
            epoch: self.catalog.epoch,
            last_tx_id: self.tx_mgr.hlc().current(),
        }
    }

    fn refresh_snapshot_ns_stats(&self, next: &mut ReadSnapshot, ns_id: u32) {
        if ns_id == SYSTEM_NS_ID {
            return;
        }
        let Some(slot) = self.ns_mgr.active_slot(ns_id) else {
            return;
        };
        let meta_disk = self
            .ns_mgr
            .registry
            .get_by_id(ns_id)
            .map_or(0, |m| m.pax_disk_bytes);
        let disk_bytes = slot.disk_bytes.max(meta_disk);
        let Ok(idx) = next.namespaces.binary_search_by_key(&ns_id, |e| e.ns_id) else {
            next.namespaces = Arc::new(self.list_namespaces());
            return;
        };
        let cur = &next.namespaces[idx];
        if cur.ram_bytes != slot.ram_bytes
            || cur.pax_disk_bytes != disk_bytes
            || cur.state != "Active"
        {
            let entries = Arc::make_mut(&mut next.namespaces);
            let entry = &mut entries[idx];
            entry.ram_bytes = slot.ram_bytes;
            entry.pax_disk_bytes = disk_bytes;
            if entry.state != "Active" {
                entry.state = "Active".into();
            }
        }
    }

    fn apply_table_dirty_keys(
        &self,
        next: &mut ReadSnapshot,
        table_id: TableId,
        pks: &[&[u8]],
    ) {
        let Some(store) = self.tx_mgr.table(table_id) else {
            return;
        };
        let ns_id = store.schema.tenant_id.0;
        let needs_full = match next.tables.get(&table_id) {
            None => true,
            Some(ts) => ts.buckets != store.buckets || ts.tablets.len() != store.tablet_count(),
        };
        if needs_full {
            let schema_arc = self
                .catalog
                .table_arc(table_id)
                .unwrap_or_else(|| Arc::new(store.schema.clone()));
            next.tables
                .insert(table_id, Arc::new(TableSnapshot::from_store(store, schema_arc)));
            self.refresh_snapshot_ns_stats(next, ns_id);
            return;
        }

        let Some(table_arc) = next.tables.get_mut(&table_id) else {
            return;
        };
        let table_snap = Arc::make_mut(table_arc);
        let has_indexes = !table_snap.schema.indexes.is_empty();
        let mut seen_pks: Option<HashSet<&[u8]>> = if pks.len() > SMALL_DIRTY_KEY_CAP {
            Some(HashSet::with_capacity(pks.len()))
        } else {
            None
        };

        for (pk_idx, &pk_bytes) in pks.iter().enumerate() {
            if let Some(seen) = seen_pks.as_mut() {
                if !seen.insert(pk_bytes) {
                    continue;
                }
            } else if pk_idx > 0 && pks[..pk_idx].contains(&pk_bytes) {
                continue;
            }
            let old_row = if has_indexes {
                table_snap.lookup_pk_bytes(pk_bytes).ok().flatten()
            } else {
                None
            };

            let target_tid = find_tablet_for_pk(store, pk_bytes);
            let Some(tablet_id) = target_tid else {
                continue;
            };
            let Some(src_tablet) = store.tablet(tablet_id) else {
                continue;
            };

            let latest_val = if let Some((meta, payload)) = src_tablet.hot.get_raw(pk_bytes) {
                if meta.is_deleted() {
                    Some(None)
                } else {
                    Some(Some(payload))
                }
            } else if let Some((meta, payload)) = src_tablet.delta.overlay.get_raw(pk_bytes) {
                if meta.is_deleted() {
                    Some(None)
                } else {
                    Some(Some(payload))
                }
            } else {
                None
            };

            let new_row = if has_indexes {
                match latest_val {
                    Some(Some(payload)) => decode_tuple(&table_snap.schema, payload).ok(),
                    Some(None) | None => None,
                }
            } else {
                None
            };

            if let Some(tab_idx) = table_snap.tablet_index_of(tablet_id)
                && let Some(tab_arc) = table_snap.tablets.get_mut(tab_idx)
            {
                let cold_changed = match (&tab_arc.cold, &src_tablet.cold) {
                    (Some(a), Some(b)) => !Arc::ptr_eq(a, b),
                    (None, None) => false,
                    _ => true,
                };
                if cold_changed {
                    *tab_arc = Arc::new(TabletSnapshot::from_tablet(src_tablet));
                } else if let Some(val) = latest_val {
                    let tab = Arc::make_mut(tab_arc);
                    if let Some((_, _, global_idx)) =
                        tab.cold.as_ref().and_then(|c| c.find_row_by_key(pk_bytes))
                        && src_tablet.delta.is_deleted(global_idx)
                    {
                        tab.mark_cold_deleted(global_idx);
                    }
                    tab.hot_overlay.upsert(pk_bytes, val);
                }
            }

            if has_indexes {
                for idx in &table_snap.schema.indexes {
                    let old_prefix = old_row
                        .as_ref()
                        .filter(|r| idx.matches_row(r))
                        .map(|r| extract_index_key_bytes(&idx.cols, &idx.col_desc, r).0);
                    let new_prefix = new_row
                        .as_ref()
                        .filter(|r| idx.matches_row(r))
                        .map(|r| extract_index_key_bytes(&idx.cols, &idx.col_desc, r).0);
                    if old_prefix == new_prefix {
                        continue;
                    }
                    if let Some(idx_arc) = table_snap.indexes.get_mut(&idx.id) {
                        let idx_map = Arc::make_mut(idx_arc);
                        if let Some(op) = old_prefix {
                            idx_map.remove(&op, pk_bytes);
                        }
                        if let Some(np) = new_prefix {
                            idx_map.insert(&np, pk_bytes);
                        }
                    }
                }
            }
        }

        table_snap.row_count = table_snap.compute_row_count();
        table_snap.pre_aggregates = None;
        self.refresh_snapshot_ns_stats(next, ns_id);
    }

    #[cold]
    #[inline(never)]
    fn apply_many_dirty_keys_cold(
        &self,
        next: &mut ReadSnapshot,
        dirty_keys: &[(TableId, Vec<u8>)],
    ) {
        let mut grouped: HashMap<TableId, Vec<&[u8]>> = HashMap::new();
        for (tid, pk) in dirty_keys {
            grouped.entry(*tid).or_default().push(pk.as_slice());
        }
        for (table_id, pks) in grouped {
            self.apply_table_dirty_keys(next, table_id, &pks);
        }
    }

    pub fn apply_dirty_keys_to_snapshot(
        &self,
        base: &ReadSnapshot,
        dirty_keys: &[(TableId, Vec<u8>)],
    ) -> ReadSnapshot {
        if dirty_keys.is_empty() {
            let mut next = base.clone();
            next.last_tx_id = self.tx_mgr.hlc().current();
            return next;
        }

        let mut next = base.clone();
        next.last_tx_id = self.tx_mgr.hlc().current();

        if let [(tid, pk)] = dirty_keys {
            self.apply_table_dirty_keys(&mut next, *tid, &[pk.as_slice()]);
        } else if dirty_keys.len() <= SMALL_DIRTY_KEY_CAP {
            let mut table_ids = [TableId(0); SMALL_DIRTY_KEY_CAP];
            let mut num_tables = 0usize;
            for (tid, _) in dirty_keys {
                if !table_ids[..num_tables].contains(tid) {
                    table_ids[num_tables] = *tid;
                    num_tables += 1;
                }
            }
            let mut pks_buf: [&[u8]; SMALL_DIRTY_KEY_CAP] = [&[]; SMALL_DIRTY_KEY_CAP];
            for &table_id in &table_ids[..num_tables] {
                let mut pk_count = 0usize;
                for (tid, pk) in dirty_keys {
                    if *tid == table_id {
                        pks_buf[pk_count] = pk.as_slice();
                        pk_count += 1;
                    }
                }
                self.apply_table_dirty_keys(&mut next, table_id, &pks_buf[..pk_count]);
            }
        } else {
            self.apply_many_dirty_keys_cold(&mut next, dirty_keys);
        }

        if !self.catalog.rollups.is_empty() {
            let rollups = Arc::make_mut(&mut next.rollups);
            for def in &self.catalog.rollups {
                if let Some(rstore) = self.tx_mgr.rollup(&def.name)
                    && let Some(schema) = self.catalog.by_id.get(&def.table_id)
                {
                    rollups.insert(
                        (schema.tenant_id, def.name.clone()),
                        Arc::new(RollupSnapshot {
                            def: def.clone(),
                            groups: rstore.query_all(),
                        }),
                    );
                }
            }
        }
        next.wal_checkpoint_lsn = self.wal_checkpoint_lsn().0;
        next.pax_checkpoint_lsn = self.pax_checkpoint_lsn().0;
        next.pax_manifest_gen = self.pax_manifest_gen();

        next
    }
}
