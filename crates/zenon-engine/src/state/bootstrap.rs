use std::cell::Cell;
use std::fs;
use std::path::PathBuf;

use hashbrown::{HashMap, HashSet};
use zenon_box::BoxStore;
use zenon_core::{
    AutoIdKind, CoreClock, IndexDef, MAX_BATCH_WORKERS, NamespaceId, Result, StorageEnv, TableId,
    TableSchema, Value, ZenonError, crc32c, decode_tuple,
};
use zenon_lock::{LockManager, LockReleaseReport};
use zenon_planner::PlanCache;
use zenon_storage::{NamespaceLifecycleManager, PaxDiskStore, SYSTEM_NS_ID, namespace_dir};
use zenon_wal::{PartitionedWalCluster, WalConfig};
use zenon_worker::{RollupDef, TxManager};

pub(crate) const PAX_CKPT_HLC_FILE: &str = "pax_checkpoint_hlc.bin";

fn read_pax_checkpoint_hlc(wal_shards_dir: &std::path::Path) -> u64 {
    let path = wal_shards_dir.join(PAX_CKPT_HLC_FILE);
    let Ok(bytes) = fs::read(&path) else {
        return 0;
    };
    let Ok(raw): std::result::Result<[u8; 12], _> = bytes.try_into() else {
        return 0;
    };
    let stored_crc = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    if crc32c(&raw[..8]) != stored_crc {
        return 0;
    }
    u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ])
}

use super::catalog::{Catalog, NS_CATALOG_FILE_NAME, PersistedCatalog, PersistedNamespaceCatalog};
use crate::{
    DEFAULT_MAX_ACTIVE_NAMESPACES, DEFAULT_MAX_NAMESPACES, DEFAULT_PLAN_CACHE_CAP, NsRuntimeMeta,
    SessionVars, ZenonEngine, estimate_table_store_ram,
};

#[derive(Debug, Clone, Copy)]
pub struct EngineOpenOptions {
    pub wal_cfg: WalConfig,
    pub enable_pax: bool,
    pub max_namespaces: usize,
    pub max_active_namespaces: usize,
    pub wal_cores: usize,
}

impl<E: StorageEnv> ZenonEngine<E> {
    pub fn open(env: E, data_dir: impl Into<PathBuf>, wal_cfg: WalConfig) -> Result<Self> {
        Self::open_inner(
            env,
            data_dir.into(),
            wal_cfg,
            false,
            DEFAULT_MAX_NAMESPACES,
            DEFAULT_MAX_ACTIVE_NAMESPACES,
        )
    }

    pub fn open_with_pax(env: E, data_dir: impl Into<PathBuf>, wal_cfg: WalConfig) -> Result<Self> {
        Self::open_inner(
            env,
            data_dir.into(),
            wal_cfg,
            true,
            DEFAULT_MAX_NAMESPACES,
            DEFAULT_MAX_ACTIVE_NAMESPACES,
        )
    }

    pub fn open_with_namespace_limits(
        env: E,
        data_dir: impl Into<PathBuf>,
        wal_cfg: WalConfig,
        enable_pax: bool,
        max_namespaces: usize,
        max_active_namespaces: usize,
    ) -> Result<Self> {
        Self::open_inner(
            env,
            data_dir.into(),
            wal_cfg,
            enable_pax,
            max_namespaces,
            max_active_namespaces,
        )
    }

    pub fn open_with_wal_cluster<F>(
        env: E,
        data_dir: impl Into<PathBuf>,
        mut opts: EngineOpenOptions,
        make_shard_env: F,
    ) -> Result<Self>
    where
        F: FnMut(usize) -> Result<E>,
    {
        opts.wal_cores = opts.wal_cores.clamp(1, MAX_BATCH_WORKERS);
        let shard_factory = if opts.wal_cores > 1 {
            Some(make_shard_env)
        } else {
            None
        };
        Self::open_core(env, data_dir.into(), opts, shard_factory)
    }

    fn open_inner(
        env: E,
        data_dir: PathBuf,
        wal_cfg: WalConfig,
        enable_pax: bool,
        max_namespaces: usize,
        max_active_namespaces: usize,
    ) -> Result<Self> {
        let opts = EngineOpenOptions {
            wal_cfg,
            enable_pax,
            max_namespaces,
            max_active_namespaces,
            wal_cores: 1,
        };
        Self::open_core::<fn(usize) -> Result<E>>(env, data_dir, opts, None)
    }

    fn open_core<F>(
        env: E,
        data_dir: PathBuf,
        opts: EngineOpenOptions,
        make_shard_env: Option<F>,
    ) -> Result<Self>
    where
        F: FnMut(usize) -> Result<E>,
    {
        let EngineOpenOptions {
            wal_cfg,
            enable_pax,
            max_namespaces,
            max_active_namespaces,
            wal_cores,
        } = opts;
        let boot_start_ns = CoreClock::now_ns();
        fs::create_dir_all(&data_dir)?;
        let wal_dir = data_dir.join("wal");
        let mut ns_mgr =
            NamespaceLifecycleManager::open(&data_dir, max_namespaces, max_active_namespaces)?;

        let catalog_path = data_dir.join("catalog.json");
        let persisted = if catalog_path.exists() {
            let raw = fs::read(&catalog_path)?;
            Some(
                serde_json::from_slice::<PersistedCatalog>(&raw)
                    .map_err(|e| ZenonError::Corruption(format!("corrupt catalog.json: {e}")))?,
            )
        } else {
            None
        };

        let mut catalog = Catalog::new();
        let mut deferred_indexes: Vec<IndexDef> = Vec::new();
        let mut deferred_rollups: Vec<RollupDef> = Vec::new();
        let mut base_schemas: Vec<TableSchema> = Vec::new();
        let mut hibernated_schemas: Vec<TableSchema> = Vec::new();
        let mut ns_meta: HashMap<u32, NsRuntimeMeta> = HashMap::new();
        let mut catalog_known_ns: HashSet<u32> = HashSet::new();

        let mut persisted_boxes = Vec::new();
        if let Some(p) = persisted {
            catalog.next_table_id = p.next_table_id.max(1);
            catalog.next_index_id = p.next_index_id.max(1);
            catalog.next_box_id = p.next_box_id.max(1);
            catalog.next_box_rule_id = p.next_box_rule_id.max(1);
            catalog.box_rules = p.box_rules;
            persisted_boxes = p.boxes;
            deferred_rollups = p.rollups;
            for ns_id in p.hibernated_ns {
                ns_meta.entry(ns_id).or_default().hibernated = true;
            }
            for mut schema in p.tables {
                catalog_known_ns.insert(schema.tenant_id.0);
                if ns_meta
                    .get(&schema.tenant_id.0)
                    .is_some_and(|m| m.hibernated)
                {
                    hibernated_schemas.push(schema);
                } else {
                    deferred_indexes.extend(std::mem::take(&mut schema.indexes));
                    base_schemas.push(schema);
                }
            }
        }

        for meta in ns_mgr.registry.list_all() {
            if meta.ns_id == SYSTEM_NS_ID {
                continue;
            }
            let ns_cat_path = namespace_dir(&data_dir, meta.ns_id).join(NS_CATALOG_FILE_NAME);
            if !ns_cat_path.is_file() {
                continue;
            }
            let raw = fs::read(&ns_cat_path)?;
            let ns_cat: PersistedNamespaceCatalog = serde_json::from_slice(&raw).map_err(|e| {
                ZenonError::Corruption(format!("corrupt {NS_CATALOG_FILE_NAME}: {e}"))
            })?;
            if !ns_cat.pax_table_id_map.is_empty() {
                let mut pairs = ns_cat.pax_table_id_map;
                pairs.sort_unstable();
                ns_meta.entry(meta.ns_id).or_default().pax_table_id_map = pairs;
            }
            if catalog_known_ns.contains(&meta.ns_id) {
                continue;
            }
            for schema in ns_cat.tables {
                catalog.next_table_id = catalog.next_table_id.max(schema.id.0.saturating_add(1));
                for idx in &schema.indexes {
                    catalog.next_index_id = catalog.next_index_id.max(idx.id.0.saturating_add(1));
                }
                hibernated_schemas.push(schema);
            }
            for rollup in ns_cat.rollups {
                if !deferred_rollups
                    .iter()
                    .any(|r| r.table_id == rollup.table_id && r.name == rollup.name)
                {
                    deferred_rollups.push(rollup);
                }
            }
            ns_meta.entry(meta.ns_id).or_default().hibernated = true;
        }

        let (pax_store, mut tx_mgr) = if enable_pax {
            let store = PaxDiskStore::open(data_dir.join("pax"))?;
            let (checkpoint_lsn, pax_tablets) = store.load_all_tablets()?;
            let mgr = TxManager::recover_with_pax(
                env,
                &wal_dir,
                wal_cfg,
                base_schemas,
                checkpoint_lsn,
                pax_tablets,
            )?;
            (Some(store), mgr)
        } else {
            let mgr = TxManager::recover(env, &wal_dir, wal_cfg, base_schemas)?;
            (None, mgr)
        };

        let wal_cluster = if let Some(shard_factory) = make_shard_env {
            let wal_shards_dir = data_dir.join("wal_shards");
            let (cluster, part_records) = PartitionedWalCluster::recover_open(
                &wal_shards_dir,
                wal_cores,
                wal_cfg,
                shard_factory,
            )?;
            let pax_ckpt_hlc = read_pax_checkpoint_hlc(&wal_shards_dir);
            if !part_records.is_empty() {
                tx_mgr.replay_partitioned_records(&part_records, pax_ckpt_hlc)?;
            }
            Some(cluster)
        } else {
            None
        };

        for idx in deferred_indexes {
            tx_mgr.create_index(idx)?;
        }
        for rollup in &deferred_rollups {
            if tx_mgr.table(rollup.table_id).is_some() {
                tx_mgr.create_rollup(rollup.clone())?;
            }
        }

        let now_ms = CoreClock::wall_ms();
        let mut table_ids: Vec<TableId> = Vec::new();
        for id in 1..catalog.next_table_id {
            let tid = TableId(id);
            if tx_mgr.table(tid).is_some() {
                table_ids.push(tid);
            }
        }
        for tid in table_ids {
            if let Some(store) = tx_mgr.table(tid) {
                let ns_id = store.schema.tenant_id.0;
                let est = estimate_table_store_ram(store);
                let entry = ns_meta.entry(ns_id).or_default();
                entry.ram_bytes = entry.ram_bytes.saturating_add(est);
                catalog.insert_table(store.schema.clone());
            }
        }
        for schema in hibernated_schemas {
            catalog.insert_table(schema);
        }
        catalog.rollups = deferred_rollups;

        for (&ns_id, meta) in &ns_meta {
            if !meta.hibernated
                && meta.ram_bytes > 0
                && ns_id != SYSTEM_NS_ID
                && ns_mgr.registry.get_by_id(ns_id).is_some()
            {
                let _ = ns_mgr.activate_lazy(ns_id, now_ms);
                ns_mgr.record_ram_usage(ns_id, meta.ram_bytes);
            }
        }

        let mut box_store = BoxStore::new();
        for b in &persisted_boxes {
            catalog.insert_box(b.clone());
        }
        box_store.load_from_disk(&data_dir, &persisted_boxes)?;
        let recovered_box_wal = tx_mgr.take_recovered_box_records();

        let session = SessionVars::new();
        let boot_recovery_ms = CoreClock::now_ns().saturating_sub(boot_start_ns) / 1_000_000;

        let mut engine = Self {
            tx_mgr,
            wal_cluster,
            wal_cores,
            pax_store,
            ns_mgr,
            active_ns: NamespaceId::DEFAULT,
            ns_meta,
            boot_recovery_ms,
            data_dir,
            catalog,
            bigserial_counters: HashMap::new(),
            plan_cache: PlanCache::new(DEFAULT_PLAN_CACHE_CAP),
            active_tx: None,
            active_producer: None,
            idempotency: crate::IdempotencyCache::new(),
            lock_mgr: {
                let mut lm = LockManager::new();
                lm.activate_namespace(NamespaceId::DEFAULT);
                lm
            },
            lock_release_scratch: LockReleaseReport::default(),
            box_store,
            tx_state: HashMap::new(),
            pending_box_ready: Vec::new(),
            pending_lock_waiter: None,
            pending_lock_wakeups: Vec::new(),
            wal_broker: None,
            session,
            active_exec_limits: zenon_worker::ExecLimits::default(),
            queries_executed: 0,
            wal_sync_barriers: 0,
            partitioned_wal_commits: 0,
            parallel_batch_writes: 0,
            pre_agg_hits: Cell::new(0),
            pages_pruned: Cell::new(0),
            batches_yielded: Cell::new(0),
        };
        engine.replay_recovered_box_wal(&recovered_box_wal)?;
        let active_tids: Vec<TableId> = engine.catalog.by_id.keys().copied().collect();
        for tid in active_tids {
            engine.seed_table_bigserial_counters(tid);
        }
        Ok(engine)
    }

    #[inline]
    pub(crate) fn sync_bigserial_max(&mut self, table_id: TableId, col_idx: u16, val: i64) {
        self.bigserial_counters
            .entry((table_id, col_idx))
            .or_insert_with(|| crate::SequenceLease::from_high_water(0))
            .sync_max(val);
    }

    pub fn grant_sequence_lease_block(
        &mut self,
        table_id: TableId,
        col_idx: u16,
        start_inclusive: i64,
        block_len: i64,
    ) {
        self.bigserial_counters.insert(
            (table_id, col_idx),
            crate::SequenceLease::with_lease_block(start_inclusive, block_len),
        );
    }

    #[inline(always)]
    pub fn sequence_lease(&self, table_id: TableId, col_idx: u16) -> Option<crate::SequenceLease> {
        self.bigserial_counters.get(&(table_id, col_idx)).copied()
    }

    pub(crate) fn remove_table_bigserial_counters(&mut self, table_id: TableId) {
        self.bigserial_counters
            .retain(|&(tid, _), _| tid != table_id);
    }

    pub(crate) fn seed_table_bigserial_counters(&mut self, table_id: TableId) {
        let Some(store) = self.tx_mgr.table(table_id) else {
            return;
        };
        let bigserial_cols: Vec<u16> = store
            .schema
            .cols
            .iter()
            .enumerate()
            .filter(|(_, c)| c.auto_id == AutoIdKind::BigSerial)
            .map(|(i, _)| i as u16)
            .collect();
        if bigserial_cols.is_empty() {
            return;
        }
        let mut max_vals = vec![0i64; bigserial_cols.len()];
        for tablet in store.tablets_iter() {
            if let Some(cold) = tablet.cold.as_ref() {
                for (slot, &col_idx) in bigserial_cols.iter().enumerate() {
                    if let Some(zm) = cold.tablet_zone_maps.get(col_idx as usize)
                        && zm.has_i64
                        && zm.max_i64 > max_vals[slot]
                    {
                        max_vals[slot] = zm.max_i64;
                    }
                }
            }
            if !tablet.delta.overlay.is_empty() {
                for (_k, meta, payload) in tablet.delta.overlay.scan_raw() {
                    if meta.is_live()
                        && let Ok(row) = decode_tuple(&store.schema, payload)
                    {
                        for (slot, &col_idx) in bigserial_cols.iter().enumerate() {
                            if let Some(Value::Int64(v)) = row.get(col_idx as usize)
                                && *v > max_vals[slot]
                            {
                                max_vals[slot] = *v;
                            }
                        }
                    }
                }
            }
            if !tablet.hot.is_empty() {
                for (_k, meta, payload) in tablet.hot.scan_raw() {
                    if meta.is_live()
                        && let Ok(row) = decode_tuple(&store.schema, payload)
                    {
                        for (slot, &col_idx) in bigserial_cols.iter().enumerate() {
                            if let Some(Value::Int64(v)) = row.get(col_idx as usize)
                                && *v > max_vals[slot]
                            {
                                max_vals[slot] = *v;
                            }
                        }
                    }
                }
            }
        }
        for (slot, &col_idx) in bigserial_cols.iter().enumerate() {
            self.bigserial_counters.insert(
                (table_id, col_idx),
                crate::SequenceLease::from_high_water(max_vals[slot]),
            );
        }
    }
}
