use hashbrown::{HashMap, HashSet};
use serde::{Deserialize, Serialize};
use zenon_core::{
    BoxId, BoxRuleDef, BoxRuleTrigger, BoxSchema, ColDef, DbId, IndexDef, IndexId, IndexKind,
    NamespaceId, Result, StorageEnv, TableId, TableSchema, ZenonError,
};
use zenon_planner::{CatalogProvider, DdlPlan, PartitionSpec};
use zenon_worker::RollupDef;

use crate::{
    CREATE_TABLE_RAM_OVERHEAD, DEFAULT_HASH_BUCKETS, ZenonEngine, atomic_write_file,
    estimate_table_store_ram,
};

pub(crate) const NS_CATALOG_FILE_NAME: &str = "manifest_catalog.bin";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PersistedCatalog {
    pub(crate) next_table_id: u32,
    pub(crate) next_index_id: u32,
    pub(crate) tables: Vec<TableSchema>,
    pub(crate) rollups: Vec<RollupDef>,
    #[serde(default)]
    pub(crate) hibernated_ns: Vec<u32>,
    #[serde(default)]
    pub(crate) next_box_id: u32,
    #[serde(default)]
    pub(crate) next_box_rule_id: u32,
    #[serde(default)]
    pub(crate) boxes: Vec<BoxSchema>,
    #[serde(default)]
    pub(crate) box_rules: Vec<BoxRuleDef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PersistedNamespaceCatalog {
    pub(crate) ns_id: u32,
    pub(crate) ns_name: String,
    pub(crate) tables: Vec<TableSchema>,
    pub(crate) rollups: Vec<RollupDef>,
    #[serde(default)]
    pub(crate) pax_table_id_map: Vec<(u32, u32)>,
}

pub(crate) struct Catalog {
    pub(crate) by_name: HashMap<(NamespaceId, String), TableId>,
    pub(crate) by_id: HashMap<TableId, TableSchema>,
    pub(crate) index_by_name: HashMap<(NamespaceId, String), (TableId, IndexId)>,
    pub(crate) rollups: Vec<RollupDef>,
    pub(crate) boxes: HashMap<BoxId, BoxSchema>,
    pub(crate) box_by_name: HashMap<(NamespaceId, String), BoxId>,
    pub(crate) box_rules: Vec<BoxRuleDef>,
    pub(crate) next_table_id: u32,
    pub(crate) next_index_id: u32,
    pub(crate) next_box_id: u32,
    pub(crate) next_box_rule_id: u32,
    pub(crate) epoch: u64,
}

impl Catalog {
    pub(crate) fn new() -> Self {
        Self {
            by_name: HashMap::new(),
            by_id: HashMap::new(),
            index_by_name: HashMap::new(),
            rollups: Vec::new(),
            boxes: HashMap::new(),
            box_by_name: HashMap::new(),
            box_rules: Vec::new(),
            next_table_id: 1,
            next_index_id: 1,
            next_box_id: 1,
            next_box_rule_id: 1,
            epoch: 1,
        }
    }

    pub(crate) fn insert_box(&mut self, schema: BoxSchema) {
        let lower = schema.name.to_ascii_lowercase();
        self.box_by_name.insert((schema.ns_id, lower), schema.id);
        self.boxes.insert(schema.id, schema);
        self.epoch += 1;
    }

    pub(crate) fn box_by_name_in_ns(&self, ns_id: NamespaceId, name: &str) -> Option<&BoxSchema> {
        let lower = name.to_ascii_lowercase();
        let id = self.box_by_name.get(&(ns_id, lower)).copied()?;
        self.boxes.get(&id)
    }

    pub(crate) fn remove_box(&mut self, box_id: BoxId) -> Option<BoxSchema> {
        let removed = self.boxes.remove(&box_id)?;
        self.box_by_name
            .remove(&(removed.ns_id, removed.name.to_ascii_lowercase()));
        self.box_rules.retain(|r| {
            !matches!(r.trigger, BoxRuleTrigger::BoxPush { box_id: b } if b == box_id)
                && !matches!(r.action, zenon_core::BoxRuleAction::PushIntoBox { box_id: b, .. } if b == box_id)
        });
        self.epoch += 1;
        Some(removed)
    }

    pub(crate) fn remove_rules_for_table(&mut self, table_id: TableId) {
        self.box_rules.retain(|r| {
            !matches!(r.trigger, BoxRuleTrigger::TableWrite { table_id: t, .. } if t == table_id)
                && !matches!(r.action, zenon_core::BoxRuleAction::ApplyIntoTable { table_id: t, .. } if t == table_id)
        });
    }

    pub(crate) fn insert_table(&mut self, schema: TableSchema) {
        let tid = schema.id;
        let ns_id = schema.tenant_id;
        let lower = schema.name.to_ascii_lowercase();
        for idx in &schema.indexes {
            self.index_by_name
                .insert((ns_id, idx.name.to_ascii_lowercase()), (tid, idx.id));
        }
        self.by_name.insert((ns_id, lower), tid);
        self.by_id.insert(tid, schema);
        self.epoch += 1;
    }

    pub(crate) fn table_by_name_in_ns(
        &self,
        ns_id: NamespaceId,
        name: &str,
    ) -> Option<&TableSchema> {
        let id = lookup_catalog_table_id(&self.by_name, ns_id, name)?;
        self.by_id.get(&id)
    }

    pub(crate) fn to_persisted(&self, hibernated_ns: &HashSet<u32>) -> PersistedCatalog {
        let mut tables: Vec<TableSchema> = self.by_id.values().cloned().collect();
        tables.sort_by_key(|t| t.id);
        let mut hibernated: Vec<u32> = hibernated_ns.iter().copied().collect();
        hibernated.sort_unstable();
        let mut boxes: Vec<BoxSchema> = self.boxes.values().cloned().collect();
        boxes.sort_by_key(|b| b.id);
        PersistedCatalog {
            next_table_id: self.next_table_id,
            next_index_id: self.next_index_id,
            tables,
            rollups: self.rollups.clone(),
            hibernated_ns: hibernated,
            next_box_id: self.next_box_id,
            next_box_rule_id: self.next_box_rule_id,
            boxes,
            box_rules: self.box_rules.clone(),
        }
    }
}

impl CatalogProvider for Catalog {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.table_by_name_in_ns(NamespaceId::DEFAULT, name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.by_id.get(&id)
    }

    fn schema_epoch(&self) -> u64 {
        self.epoch
    }
}

pub(crate) struct NsCatalogView<'a> {
    pub(crate) ns_id: NamespaceId,
    pub(crate) catalog: &'a Catalog,
}

impl CatalogProvider for NsCatalogView<'_> {
    fn table_by_name(&self, name: &str) -> Option<&TableSchema> {
        self.catalog.table_by_name_in_ns(self.ns_id, name)
    }

    fn table_by_id(&self, id: TableId) -> Option<&TableSchema> {
        self.catalog.table_by_id(id)
    }

    fn schema_epoch(&self) -> u64 {
        self.catalog.epoch
    }

    fn namespace_id(&self) -> u32 {
        self.ns_id.0
    }
}

#[inline]
pub(crate) fn lookup_catalog_table_id(
    by_name: &HashMap<(NamespaceId, String), TableId>,
    ns_id: NamespaceId,
    name: &str,
) -> Option<TableId> {
    let lower = if name.bytes().any(|b| b.is_ascii_uppercase()) {
        name.to_ascii_lowercase()
    } else {
        name.to_owned()
    };
    by_name.get(&(ns_id, lower)).copied()
}

impl<E: StorageEnv> ZenonEngine<E> {
    pub(crate) fn persist_catalog(&self) -> Result<()> {
        let payload = serde_json::to_vec_pretty(&self.catalog.to_persisted(&self.hibernated_ns))
            .map_err(|e| ZenonError::Io(std::io::Error::other(e)))?;
        atomic_write_file(&self.data_dir.join("catalog.json"), &payload)
    }

    pub(crate) fn exec_ddl_inner(&mut self, ddl: &DdlPlan) -> Result<String> {
        let ns_id = self.active_ns;
        if ns_id.is_system() {
            return Err(ZenonError::InvalidArg(
                "system namespace is read-only".into(),
            ));
        }
        match ddl {
            DdlPlan::CreateTable(stmt) => {
                let lower = stmt.name.to_ascii_lowercase();
                if self.catalog.by_name.contains_key(&(ns_id, lower.clone())) {
                    if stmt.if_not_exists {
                        return Ok("CREATE TABLE".into());
                    }
                    return Err(ZenonError::DuplicateKey(format!(
                        "relation '{}' already exists",
                        stmt.name
                    )));
                }
                if stmt.columns.is_empty() {
                    return Err(ZenonError::InvalidSql(
                        "CREATE TABLE requires at least one column".into(),
                    ));
                }
                self.check_ns_write_quota(ns_id, CREATE_TABLE_RAM_OVERHEAD)?;

                let mut cols = Vec::with_capacity(stmt.columns.len());
                for c in &stmt.columns {
                    cols.push(ColDef {
                        name: c.name.clone(),
                        col_type: c.col_type,
                        nullable: !c.not_null && !c.primary_key,
                        fixed_offset: 0,
                        var_slot: 0,
                        auto_id: c.auto_id,
                    });
                }

                let mut pk_cols: Vec<u16> = Vec::new();
                if !stmt.primary_key.is_empty() {
                    for name in &stmt.primary_key {
                        let idx = cols
                            .iter()
                            .position(|c| c.name.eq_ignore_ascii_case(name))
                            .ok_or_else(|| {
                                ZenonError::InvalidSql(format!(
                                    "unknown PRIMARY KEY column '{name}'"
                                ))
                            })?;
                        cols[idx].nullable = false;
                        pk_cols.push(idx as u16);
                    }
                } else {
                    for (i, c) in stmt.columns.iter().enumerate() {
                        if c.primary_key {
                            pk_cols.push(i as u16);
                        }
                    }
                }
                if pk_cols.is_empty() {
                    pk_cols.push(0);
                    cols[0].nullable = false;
                }

                let (partition_cols, bucket_count, pure_range) = match &stmt.partition {
                    None => (pk_cols.clone(), DEFAULT_HASH_BUCKETS, false),
                    Some(PartitionSpec::Range) => (pk_cols.clone(), 1, true),
                    Some(PartitionSpec::Hash {
                        cols: pcols,
                        buckets,
                    }) => {
                        let mut resolved = Vec::with_capacity(pcols.len());
                        for name in pcols {
                            let idx = cols
                                .iter()
                                .position(|c| c.name.eq_ignore_ascii_case(name))
                                .ok_or_else(|| {
                                    ZenonError::InvalidSql(format!(
                                        "unknown PARTITION BY column '{name}'"
                                    ))
                                })?;
                            resolved.push(idx as u16);
                        }
                        (resolved, buckets.unwrap_or(DEFAULT_HASH_BUCKETS), false)
                    }
                };

                let table_id = TableId(self.catalog.next_table_id);
                self.catalog.next_table_id += 1;

                let mut schema = TableSchema::new(
                    table_id,
                    ns_id,
                    DbId(1),
                    stmt.name.clone(),
                    cols,
                    pk_cols.clone(),
                    zenon_core::PartitionSpec {
                        cols: partition_cols,
                        bucket_count,
                        pure_range,
                    },
                );

                for (i, c) in stmt.columns.iter().enumerate() {
                    if c.unique && !pk_cols.contains(&(i as u16)) {
                        let idx_id = IndexId(self.catalog.next_index_id);
                        self.catalog.next_index_id += 1;
                        schema.indexes.push(IndexDef {
                            id: idx_id,
                            name: format!("{}_{}_uniq", stmt.name, c.name),
                            table_id,
                            cols: vec![i as u16],
                            unique: true,
                            kind: IndexKind::Global,
                        });
                    }
                }

                self.tx_mgr.create_table(schema)?;
                self.add_ns_ram_usage(ns_id, CREATE_TABLE_RAM_OVERHEAD);
                let final_schema = self.tx_mgr.table(table_id).unwrap().schema.clone();
                self.catalog.insert_table(final_schema);
                self.seed_table_bigserial_counters(table_id);
                self.persist_catalog()?;
                Ok("CREATE TABLE".into())
            }
            DdlPlan::DropTable(stmt) => {
                let lower = stmt.name.to_ascii_lowercase();
                let Some(&table_id) = self.catalog.by_name.get(&(ns_id, lower.clone())) else {
                    if stmt.if_exists {
                        return Ok("DROP TABLE".into());
                    }
                    return Err(ZenonError::NotFound(format!(
                        "table '{}' does not exist",
                        stmt.name
                    )));
                };
                let freed = self
                    .tx_mgr
                    .table(table_id)
                    .map_or(CREATE_TABLE_RAM_OVERHEAD, estimate_table_store_ram);
                self.tx_mgr.drop_table(table_id)?;
                self.remove_table_bigserial_counters(table_id);
                self.sub_ns_ram_usage(ns_id, freed);
                self.catalog.by_name.remove(&(ns_id, lower));
                if let Some(removed) = self.catalog.by_id.remove(&table_id) {
                    for idx in removed.indexes {
                        self.catalog
                            .index_by_name
                            .remove(&(ns_id, idx.name.to_ascii_lowercase()));
                    }
                }
                self.catalog.rollups.retain(|r| r.table_id != table_id);
                self.catalog.remove_rules_for_table(table_id);
                self.catalog.epoch += 1;
                self.persist_catalog()?;
                Ok("DROP TABLE".into())
            }
            DdlPlan::CreateIndex(stmt) => {
                let lower_idx = stmt.name.to_ascii_lowercase();
                if self
                    .catalog
                    .index_by_name
                    .contains_key(&(ns_id, lower_idx.clone()))
                {
                    if stmt.if_not_exists {
                        return Ok("CREATE INDEX".into());
                    }
                    return Err(ZenonError::DuplicateKey(format!(
                        "index '{}' already exists",
                        stmt.name
                    )));
                }
                let schema = self
                    .catalog
                    .table_by_name_in_ns(ns_id, &stmt.table)
                    .ok_or_else(|| {
                        ZenonError::NotFound(format!("table '{}' not found", stmt.table))
                    })?
                    .clone();
                let mut col_idxs = Vec::with_capacity(stmt.columns.len());
                for col_name in &stmt.columns {
                    let ci = schema.col_index(col_name).ok_or_else(|| {
                        ZenonError::InvalidSql(format!(
                            "unknown column '{col_name}' in table '{}'",
                            stmt.table
                        ))
                    })?;
                    col_idxs.push(ci as u16);
                }
                let index_id = IndexId(self.catalog.next_index_id);
                self.catalog.next_index_id += 1;

                let def = IndexDef {
                    id: index_id,
                    name: stmt.name.clone(),
                    table_id: schema.id,
                    cols: col_idxs,
                    unique: stmt.unique,
                    kind: if stmt.local {
                        IndexKind::Local
                    } else {
                        IndexKind::Global
                    },
                };
                self.tx_mgr.create_index(def.clone())?;
                if let Some(cat_schema) = self.catalog.by_id.get_mut(&schema.id) {
                    cat_schema.indexes.push(def);
                }
                self.catalog
                    .index_by_name
                    .insert((ns_id, lower_idx), (schema.id, index_id));
                self.catalog.epoch += 1;
                self.persist_catalog()?;
                Ok("CREATE INDEX".into())
            }
            DdlPlan::DropIndex(stmt) => {
                let lower_idx = stmt.name.to_ascii_lowercase();
                let Some(&(table_id, index_id)) =
                    self.catalog.index_by_name.get(&(ns_id, lower_idx.clone()))
                else {
                    if stmt.if_exists {
                        return Ok("DROP INDEX".into());
                    }
                    return Err(ZenonError::NotFound(format!(
                        "index '{}' does not exist",
                        stmt.name
                    )));
                };
                self.tx_mgr.drop_index(index_id)?;
                self.catalog.index_by_name.remove(&(ns_id, lower_idx));
                if let Some(cat_schema) = self.catalog.by_id.get_mut(&table_id) {
                    cat_schema.indexes.retain(|i| i.id != index_id);
                }
                self.catalog.epoch += 1;
                self.persist_catalog()?;
                Ok("DROP INDEX".into())
            }
            DdlPlan::CreateRollup(stmt) => {
                if self
                    .catalog
                    .rollups
                    .iter()
                    .any(|r| r.name.eq_ignore_ascii_case(&stmt.name))
                {
                    if stmt.if_not_exists {
                        return Ok("CREATE MATERIALIZED ROLLUP".into());
                    }
                    return Err(ZenonError::DuplicateKey(format!(
                        "rollup '{}' already exists",
                        stmt.name
                    )));
                }
                let schema = self
                    .catalog
                    .table_by_name_in_ns(ns_id, &stmt.table)
                    .ok_or_else(|| {
                        ZenonError::NotFound(format!("table '{}' not found", stmt.table))
                    })?
                    .clone();
                let mut group_cols = Vec::with_capacity(stmt.group_cols.len());
                for g in &stmt.group_cols {
                    let ci = schema.col_index(g).ok_or_else(|| {
                        ZenonError::InvalidSql(format!(
                            "unknown group column '{g}' in table '{}'",
                            stmt.table
                        ))
                    })?;
                    group_cols.push(ci as u16);
                }
                let mut agg_col = None;
                for a in &stmt.aggs {
                    if let Some(col_name) = &a.col {
                        let ci = schema.col_index(col_name).ok_or_else(|| {
                            ZenonError::InvalidSql(format!(
                                "unknown aggregate column '{col_name}' in table '{}'",
                                stmt.table
                            ))
                        })?;
                        agg_col = Some(ci as u16);
                        break;
                    }
                }
                let def = RollupDef {
                    name: stmt.name.to_ascii_lowercase(),
                    table_id: schema.id,
                    group_cols,
                    agg_col,
                };
                self.tx_mgr.create_rollup(def.clone())?;
                self.catalog.rollups.push(def);
                self.persist_catalog()?;
                Ok("CREATE MATERIALIZED ROLLUP".into())
            }
            DdlPlan::CreateSnapshot(stmt) => {
                self.capture_snapshot(&stmt.name)?;
                Ok("CREATE SNAPSHOT".into())
            }
        }
    }
}
