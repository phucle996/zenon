use std::hash::BuildHasher;
use std::sync::Arc;

use hashbrown::HashMap;
use serde::{Deserialize, Serialize};
use zenon_box::{BoxRuleAction, BoxRuleDef, BoxRuleTrigger, BoxSchema};
use zenon_core::{
    BoxId, ColDef, DbId, IndexDef, IndexId, IndexKind, NamespaceId, Result, StorageEnv, TableId,
    TableSchema, ZenonError,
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
    pub(crate) by_id: HashMap<TableId, Arc<TableSchema>>,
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
        let id = lookup_ns_name_lower(&self.box_by_name, ns_id, name)?;
        self.boxes.get(&id)
    }

    pub(crate) fn remove_box(&mut self, box_id: BoxId) -> Option<BoxSchema> {
        let removed = self.boxes.remove(&box_id)?;
        self.box_by_name
            .remove(&(removed.ns_id, removed.name.to_ascii_lowercase()));
        self.box_rules.retain(|r| {
            !matches!(r.trigger, BoxRuleTrigger::BoxPush { box_id: b } if b == box_id)
                && !matches!(r.action, BoxRuleAction::PushIntoBox { box_id: b, .. } if b == box_id)
        });
        self.epoch += 1;
        Some(removed)
    }

    pub(crate) fn remove_rules_for_table(&mut self, table_id: TableId) {
        self.box_rules.retain(|r| {
            !matches!(r.trigger, BoxRuleTrigger::TableWrite { table_id: t, .. } if t == table_id)
                && !matches!(r.action, BoxRuleAction::ApplyIntoTable { table_id: t, .. } if t == table_id)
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
        self.by_id.insert(tid, Arc::new(schema));
        self.epoch += 1;
    }

    #[inline]
    pub(crate) fn table_arc(&self, id: TableId) -> Option<Arc<TableSchema>> {
        self.by_id.get(&id).cloned()
    }

    pub(crate) fn table_by_name_in_ns(
        &self,
        ns_id: NamespaceId,
        name: &str,
    ) -> Option<&TableSchema> {
        let id = lookup_catalog_table_id(&self.by_name, ns_id, name)?;
        self.by_id.get(&id).map(Arc::as_ref)
    }

    pub(crate) fn to_persisted(
        &self,
        hibernated_ns: impl IntoIterator<Item = u32>,
    ) -> PersistedCatalog {
        let mut tables: Vec<TableSchema> =
            self.by_id.values().map(|s| s.as_ref().clone()).collect();
        tables.sort_by_key(|t| t.id);
        let mut hibernated: Vec<u32> = hibernated_ns.into_iter().collect();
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
        self.by_id.get(&id).map(Arc::as_ref)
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
pub(crate) fn lookup_ns_name_lower<V: Copy>(
    map: &HashMap<(NamespaceId, String), V>,
    ns_id: NamespaceId,
    name: &str,
) -> Option<V> {
    if !name.bytes().any(|b| b.is_ascii_uppercase()) {
        let hash = map.hasher().hash_one((ns_id, name));
        return map
            .raw_entry()
            .from_hash(hash, |(k_ns, k_name)| *k_ns == ns_id && k_name.as_str() == name)
            .map(|(_, &v)| v);
    }
    if name.len() <= 128 {
        let mut stack = [0u8; 128];
        let bytes = name.as_bytes();
        for (dst, &src) in stack[..bytes.len()].iter_mut().zip(bytes.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        if let Ok(lower) = std::str::from_utf8(&stack[..bytes.len()]) {
            let hash = map.hasher().hash_one((ns_id, lower));
            return map
                .raw_entry()
                .from_hash(hash, |(k_ns, k_name)| {
                    *k_ns == ns_id && k_name.as_str() == lower
                })
                .map(|(_, &v)| v);
        }
    }
    let lower = name.to_ascii_lowercase();
    map.get(&(ns_id, lower)).copied()
}

#[inline]
pub(crate) fn lookup_catalog_table_id(
    by_name: &HashMap<(NamespaceId, String), TableId>,
    ns_id: NamespaceId,
    name: &str,
) -> Option<TableId> {
    lookup_ns_name_lower(by_name, ns_id, name)
}

impl<E: StorageEnv> ZenonEngine<E> {
    pub(crate) fn persist_catalog(&self) -> Result<()> {
        let payload = serde_json::to_vec_pretty(&self.catalog.to_persisted(self.hibernated_ns_ids()))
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
                    let default_val = match &c.default_expr {
                        Some(expr) => {
                            Some(zenon_planner::compile_default_literal(expr, c.col_type)?)
                        }
                        None => None,
                    };
                    cols.push(ColDef {
                        name: c.name.clone(),
                        col_type: c.col_type,
                        nullable: !c.not_null && !c.primary_key,
                        fixed_offset: 0,
                        var_slot: 0,
                        auto_id: c.auto_id,
                        default_val,
                        dropped: false,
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
                    if let Some(ref check_expr) = c.check_expr {
                        let chk_name = format!("{}_{}_check", stmt.name, c.name);
                        schema.checks.push(zenon_planner::compile_check_constraint(
                            &schema, chk_name, check_expr,
                        )?);
                    }
                    if c.unique && !pk_cols.contains(&(i as u16)) {
                        let idx_id = IndexId(self.catalog.next_index_id);
                        self.catalog.next_index_id += 1;
                        schema.indexes.push(IndexDef {
                            id: idx_id,
                            name: format!("{}_{}_uniq", stmt.name, c.name),
                            table_id,
                            cols: vec![i as u16],
                            col_desc: vec![false],
                            unique: true,
                            kind: IndexKind::Global,
                            predicate: Vec::new(),
                        });
                    }
                }
                for (ci, (opt_name, check_expr)) in stmt.checks.iter().enumerate() {
                    let chk_name = opt_name
                        .clone()
                        .unwrap_or_else(|| format!("{}_check_{}", stmt.name, ci + 1));
                    schema.checks.push(zenon_planner::compile_check_constraint(
                        &schema, chk_name, check_expr,
                    )?);
                }

                self.tx_mgr.create_table(schema)?;
                self.add_ns_ram_usage(ns_id, CREATE_TABLE_RAM_OVERHEAD);
                let final_schema = self
                    .tx_mgr
                    .table(table_id)
                    .ok_or_else(|| {
                        ZenonError::NotFound(format!("created table {} missing", table_id.0))
                    })?
                    .schema
                    .clone();
                self.catalog.insert_table(final_schema);
                self.seed_table_bigserial_counters(table_id);
                self.persist_catalog()?;
                Ok("CREATE TABLE".into())
            }
            DdlPlan::AlterTable(stmt) => {
                let mut schema = self
                    .catalog
                    .table_by_name_in_ns(ns_id, &stmt.table)
                    .ok_or_else(|| {
                        ZenonError::NotFound(format!("table '{}' does not exist", stmt.table))
                    })?
                    .clone();
                let table_id = schema.id;
                let mut added_default: Option<zenon_core::Value> = None;

                match &stmt.action {
                    zenon_planner::AlterTableAction::AddColumn(col_ast) => {
                        if schema.col_index(&col_ast.name).is_some() {
                            return Err(ZenonError::DuplicateKey(format!(
                                "column '{}' already exists in table '{}'",
                                col_ast.name, stmt.table
                            )));
                        }
                        let default_val = match &col_ast.default_expr {
                            Some(expr) => Some(zenon_planner::compile_default_literal(
                                expr,
                                col_ast.col_type,
                            )?),
                            None => None,
                        };
                        let nullable = !col_ast.not_null;
                        if !nullable
                            && default_val.is_none()
                            && self.tx_mgr.table_has_any_live_row(table_id)?
                        {
                            return Err(ZenonError::InvalidSql(format!(
                                "cannot ADD COLUMN '{}' NOT NULL without DEFAULT on non-empty table '{}'",
                                col_ast.name, stmt.table
                            )));
                        }
                        let fill = default_val.clone().unwrap_or(zenon_core::Value::Null);
                        schema.cols.push(ColDef {
                            name: col_ast.name.clone(),
                            col_type: col_ast.col_type,
                            nullable,
                            fixed_offset: 0,
                            var_slot: 0,
                            auto_id: col_ast.auto_id,
                            default_val,
                            dropped: false,
                        });
                        let pk_cols = schema.layout.pk_cols.clone();
                        let part_cols = schema.layout.partition_cols.clone();
                        schema.layout =
                            zenon_core::TupleLayout::compile(&mut schema.cols, pk_cols, part_cols);
                        if let Some(ref chk_expr) = col_ast.check_expr {
                            let chk_name = format!("{}_{}_check", schema.name, col_ast.name);
                            let chk = zenon_planner::compile_check_constraint(
                                &schema, chk_name, chk_expr,
                            )?;
                            if !fill.is_null() {
                                let mut probe = vec![zenon_core::Value::Null; schema.cols.len()];
                                probe[schema.cols.len() - 1] = fill.clone();
                                if !zenon_core::eval_check_constraint(&chk, &probe) {
                                    return Err(ZenonError::CheckViolation(format!(
                                        "default value violates CHECK constraint '{}'",
                                        chk.name
                                    )));
                                }
                            }
                            schema.checks.push(chk);
                        }
                        schema.schema_version = schema.schema_version.saturating_add(1);
                        added_default = Some(fill);
                    }
                    zenon_planner::AlterTableAction::DropColumn { name, if_exists } => {
                        let Some(ci) = schema.col_index(name) else {
                            if *if_exists {
                                return Ok("ALTER TABLE".into());
                            }
                            return Err(ZenonError::NotFound(format!(
                                "column '{name}' does not exist in table '{}'",
                                stmt.table
                            )));
                        };
                        let ci_u16 = ci as u16;
                        if schema.layout.pk_cols.contains(&ci_u16) {
                            return Err(ZenonError::InvalidSql(format!(
                                "cannot DROP PRIMARY KEY column '{name}'"
                            )));
                        }
                        if schema.layout.partition_cols.contains(&ci_u16) {
                            return Err(ZenonError::InvalidSql(format!(
                                "cannot DROP partition key column '{name}'"
                            )));
                        }
                        if schema.indexes.iter().any(|idx| {
                            idx.cols.contains(&ci_u16)
                                || idx.predicate.iter().any(|a| a.col == ci_u16)
                        }) {
                            return Err(ZenonError::InvalidSql(format!(
                                "cannot DROP column '{name}' referenced by an index; drop the index first"
                            )));
                        }
                        schema.checks.retain(|chk| {
                            !chk.atoms.iter().any(|a| match a {
                                zenon_core::CheckAtom::IsNull { col }
                                | zenon_core::CheckAtom::IsNotNull { col }
                                | zenon_core::CheckAtom::ColLit { col, .. } => *col == ci_u16,
                                zenon_core::CheckAtom::ColCol { lhs, rhs, .. } => {
                                    *lhs == ci_u16 || *rhs == ci_u16
                                }
                            })
                        });
                        schema.cols[ci].dropped = true;
                        schema.cols[ci].nullable = true;
                        schema.cols[ci].default_val = None;
                        schema.schema_version = schema.schema_version.saturating_add(1);
                    }
                    zenon_planner::AlterTableAction::RenameColumn { old_name, new_name } => {
                        let Some(ci) = schema.col_index(old_name) else {
                            return Err(ZenonError::NotFound(format!(
                                "column '{old_name}' does not exist in table '{}'",
                                stmt.table
                            )));
                        };
                        if schema.col_index(new_name).is_some() {
                            return Err(ZenonError::DuplicateKey(format!(
                                "column '{new_name}' already exists in table '{}'",
                                stmt.table
                            )));
                        }
                        schema.cols[ci].name = new_name.clone();
                        schema.schema_version = schema.schema_version.saturating_add(1);
                    }
                    zenon_planner::AlterTableAction::SetNotNull { col_name } => {
                        let Some(ci) = schema.col_index(col_name) else {
                            return Err(ZenonError::NotFound(format!(
                                "column '{col_name}' does not exist in table '{}'",
                                stmt.table
                            )));
                        };
                        if self.tx_mgr.table_col_has_null(table_id, ci)? {
                            return Err(ZenonError::InvalidArg(format!(
                                "column '{col_name}' contains NULL values"
                            )));
                        }
                        schema.cols[ci].nullable = false;
                        schema.schema_version = schema.schema_version.saturating_add(1);
                    }
                    zenon_planner::AlterTableAction::DropNotNull { col_name } => {
                        let Some(ci) = schema.col_index(col_name) else {
                            return Err(ZenonError::NotFound(format!(
                                "column '{col_name}' does not exist in table '{}'",
                                stmt.table
                            )));
                        };
                        if schema.layout.pk_cols.contains(&(ci as u16)) {
                            return Err(ZenonError::InvalidSql(format!(
                                "cannot DROP NOT NULL on PRIMARY KEY column '{col_name}'"
                            )));
                        }
                        schema.cols[ci].nullable = true;
                        schema.schema_version = schema.schema_version.saturating_add(1);
                    }
                }

                self.tx_mgr
                    .alter_table_schema(table_id, schema.clone(), added_default)?;
                if let Some(cat_schema) = self.catalog.by_id.get_mut(&table_id) {
                    *cat_schema = Arc::new(schema);
                }
                self.catalog.epoch += 1;
                self.persist_catalog()?;
                Ok("ALTER TABLE".into())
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
                    for idx in &removed.indexes {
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
                let mut col_desc = Vec::with_capacity(stmt.columns.len());
                for col_spec in &stmt.columns {
                    let ci = schema.col_index(&col_spec.name).ok_or_else(|| {
                        ZenonError::InvalidSql(format!(
                            "unknown column '{}' in table '{}'",
                            col_spec.name, stmt.table
                        ))
                    })?;
                    col_idxs.push(ci as u16);
                    col_desc.push(col_spec.desc);
                }
                let predicate = match &stmt.predicate {
                    Some(pred_expr) => zenon_planner::compile_index_predicate(&schema, pred_expr)?,
                    None => Vec::new(),
                };
                let index_id = IndexId(self.catalog.next_index_id);
                self.catalog.next_index_id += 1;

                let def = IndexDef {
                    id: index_id,
                    name: stmt.name.clone(),
                    table_id: schema.id,
                    cols: col_idxs,
                    col_desc,
                    unique: stmt.unique,
                    kind: if stmt.local {
                        IndexKind::Local
                    } else {
                        IndexKind::Global
                    },
                    predicate,
                };
                self.tx_mgr.create_index(def.clone())?;
                if let Some(cat_schema) = self.catalog.by_id.get_mut(&schema.id) {
                    Arc::make_mut(cat_schema).indexes.push(def);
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
                    Arc::make_mut(cat_schema)
                        .indexes
                        .retain(|i| i.id != index_id);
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
