use serde::{Deserialize, Serialize};

use crate::datum::auto_id::AutoIdKind;
use crate::datum::value::Value;
use crate::error::{Result, ZenonError};
use crate::ids::{DbId, IndexId, TableId, TenantId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ColType {
    Bool,
    Int32,
    Int64,
    Float64,
    Text,
    Bytes,
    Timestamp,
    Uuid,
    Jsonb,
    Ulid,
    Decimal64(u8),
    Decimal128(u8),
}

const _: () = assert!(std::mem::size_of::<ColType>() == 2);

impl ColType {
    #[inline(always)]
    pub const fn fixed_width(self) -> Option<u16> {
        match self {
            Self::Bool => Some(1),
            Self::Int32 => Some(4),
            Self::Int64 | Self::Float64 | Self::Timestamp | Self::Decimal64(_) => Some(8),
            Self::Uuid | Self::Ulid | Self::Decimal128(_) => Some(16),
            Self::Text | Self::Bytes | Self::Jsonb => None,
        }
    }

    #[inline(always)]
    pub const fn pg_oid(self) -> u32 {
        match self {
            Self::Bool => 16,
            Self::Int32 => 23,
            Self::Int64 => 20,
            Self::Float64 => 701,
            Self::Text | Self::Ulid => 25,
            Self::Bytes => 17,
            Self::Timestamp => 1184,
            Self::Uuid => 2950,
            Self::Jsonb => 3802,
            Self::Decimal64(_) | Self::Decimal128(_) => 1700,
        }
    }

    #[inline(always)]
    pub const fn pg_type_len(self) -> i16 {
        match self {
            Self::Bool => 1,
            Self::Int32 => 4,
            Self::Int64 | Self::Float64 | Self::Timestamp | Self::Decimal64(_) => 8,
            Self::Uuid | Self::Ulid | Self::Decimal128(_) => 16,
            Self::Text | Self::Bytes | Self::Jsonb => -1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColDef {
    pub name: String,
    pub col_type: ColType,
    pub nullable: bool,
    pub fixed_offset: u16,
    pub var_slot: u16,
    #[serde(default)]
    pub auto_id: AutoIdKind,
    #[serde(default)]
    pub default_val: Option<Value>,
    #[serde(default)]
    pub dropped: bool,
}

impl ColDef {
    pub fn new(name: impl Into<String>, col_type: ColType, nullable: bool) -> Self {
        Self {
            name: name.into(),
            col_type,
            nullable,
            fixed_offset: 0,
            var_slot: 0,
            auto_id: AutoIdKind::None,
            default_val: None,
            dropped: false,
        }
    }

    pub fn with_auto_id(mut self, kind: AutoIdKind) -> Self {
        self.auto_id = kind;
        self
    }

    pub fn with_default(mut self, val: Value) -> Self {
        self.default_val = Some(val);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TupleLayout {
    pub col_count: u16,
    pub null_bitmap_bytes: u16,
    pub fixed_region_bytes: u16,
    pub var_count: u16,
    pub pk_cols: Vec<u16>,
    pub partition_cols: Vec<u16>,
}

impl TupleLayout {
    pub fn compile(cols: &mut [ColDef], pk_cols: Vec<u16>, partition_cols: Vec<u16>) -> Self {
        let col_count = cols.len() as u16;
        let null_bitmap_bytes = col_count.div_ceil(8);
        let mut fixed_offset = null_bitmap_bytes;
        let mut var_count = 0u16;

        for col in cols.iter_mut() {
            if let Some(w) = col.col_type.fixed_width() {
                col.fixed_offset = fixed_offset;
                col.var_slot = u16::MAX;
                fixed_offset = fixed_offset.saturating_add(w);
            } else {
                col.fixed_offset = u16::MAX;
                col.var_slot = var_count;
                var_count = var_count.saturating_add(1);
            }
        }

        let partition_cols = if partition_cols.is_empty() {
            pk_cols.clone()
        } else {
            partition_cols
        };

        Self {
            col_count,
            null_bitmap_bytes,
            fixed_region_bytes: fixed_offset,
            var_count,
            pk_cols,
            partition_cols,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IndexKind {
    Global,
    Local,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IndexPredOp {
    IsNull,
    IsNotNull,
    Eq(Value),
    Neq(Value),
    Lt(Value),
    Le(Value),
    Gt(Value),
    Ge(Value),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexPredAtom {
    pub col: u16,
    pub op: IndexPredOp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexDef {
    pub id: IndexId,
    pub name: String,
    pub table_id: TableId,
    pub cols: Vec<u16>,
    #[serde(default)]
    pub col_desc: Vec<bool>,
    pub unique: bool,
    pub kind: IndexKind,
    #[serde(default)]
    pub predicate: Vec<IndexPredAtom>,
}

impl IndexDef {
    #[inline(always)]
    pub fn is_col_desc(&self, pos: usize) -> bool {
        self.col_desc.get(pos).copied().unwrap_or(false)
    }

    #[inline(always)]
    pub fn is_partial(&self) -> bool {
        !self.predicate.is_empty()
    }

    #[inline]
    pub fn matches_row(&self, row: &[Value]) -> bool {
        eval_index_predicate(&self.predicate, row)
    }
}

#[inline]
pub fn eval_index_predicate(predicate: &[IndexPredAtom], row: &[Value]) -> bool {
    for atom in predicate {
        let Some(v) = row.get(atom.col as usize) else {
            return false;
        };
        let ok = match &atom.op {
            IndexPredOp::IsNull => v.is_null(),
            IndexPredOp::IsNotNull => !v.is_null(),
            IndexPredOp::Eq(rhs) => !v.is_null() && !rhs.is_null() && v == rhs,
            IndexPredOp::Neq(rhs) => !v.is_null() && !rhs.is_null() && v != rhs,
            IndexPredOp::Lt(rhs) => !v.is_null() && !rhs.is_null() && v < rhs,
            IndexPredOp::Le(rhs) => !v.is_null() && !rhs.is_null() && v <= rhs,
            IndexPredOp::Gt(rhs) => !v.is_null() && !rhs.is_null() && v > rhs,
            IndexPredOp::Ge(rhs) => !v.is_null() && !rhs.is_null() && v >= rhs,
        };
        if !ok {
            return false;
        }
    }
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionSpec {
    pub cols: Vec<u16>,
    pub bucket_count: u16,
    pub pure_range: bool,
}

impl PartitionSpec {
    #[inline]
    pub fn hash(cols: Vec<u16>, bucket_count: u16) -> Self {
        Self {
            cols,
            bucket_count,
            pure_range: false,
        }
    }

    #[inline]
    pub fn pure_range() -> Self {
        Self {
            cols: Vec::new(),
            bucket_count: 1,
            pure_range: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckOp {
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckAtom {
    IsNull { col: u16 },
    IsNotNull { col: u16 },
    ColLit { col: u16, op: CheckOp, lit: Value },
    ColCol { lhs: u16, op: CheckOp, rhs: u16 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckConstraintDef {
    pub name: String,
    pub atoms: Vec<CheckAtom>,
}

#[inline]
pub fn eval_check_constraint(check: &CheckConstraintDef, row: &[Value]) -> bool {
    for atom in &check.atoms {
        let ok = match atom {
            CheckAtom::IsNull { col } => row.get(*col as usize).is_some_and(Value::is_null),
            CheckAtom::IsNotNull { col } => row.get(*col as usize).is_some_and(|v| !v.is_null()),
            CheckAtom::ColLit { col, op, lit } => {
                let Some(v) = row.get(*col as usize) else {
                    return false;
                };
                if v.is_null() || lit.is_null() {
                    true
                } else {
                    eval_check_ord(v.cmp_sql(lit), op)
                }
            }
            CheckAtom::ColCol { lhs, op, rhs } => {
                let (Some(a), Some(b)) = (row.get(*lhs as usize), row.get(*rhs as usize)) else {
                    return false;
                };
                if a.is_null() || b.is_null() {
                    true
                } else {
                    eval_check_ord(a.cmp_sql(b), op)
                }
            }
        };
        if !ok {
            return false;
        }
    }
    true
}

#[inline(always)]
fn eval_check_ord(ord: std::cmp::Ordering, op: &CheckOp) -> bool {
    match op {
        CheckOp::Eq => ord == std::cmp::Ordering::Equal,
        CheckOp::Neq => ord != std::cmp::Ordering::Equal,
        CheckOp::Lt => ord == std::cmp::Ordering::Less,
        CheckOp::Le => ord != std::cmp::Ordering::Greater,
        CheckOp::Gt => ord == std::cmp::Ordering::Greater,
        CheckOp::Ge => ord != std::cmp::Ordering::Less,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchema {
    pub id: TableId,
    pub tenant_id: TenantId,
    pub db_id: DbId,
    pub name: String,
    pub cols: Vec<ColDef>,
    pub layout: TupleLayout,
    pub indexes: Vec<IndexDef>,
    pub bucket_count: u16,
    pub pure_range: bool,
    #[serde(default)]
    pub checks: Vec<CheckConstraintDef>,
    #[serde(default)]
    pub schema_version: u32,
}

impl TableSchema {
    pub fn new(
        id: TableId,
        tenant_id: TenantId,
        db_id: DbId,
        name: String,
        mut cols: Vec<ColDef>,
        pk_cols: Vec<u16>,
        partition: PartitionSpec,
    ) -> Self {
        let layout = TupleLayout::compile(&mut cols, pk_cols, partition.cols);
        let bucket_count = if partition.pure_range {
            1
        } else {
            partition.bucket_count.max(1).next_power_of_two()
        };
        Self {
            id,
            tenant_id,
            db_id,
            name,
            cols,
            layout,
            indexes: Vec::new(),
            bucket_count,
            pure_range: partition.pure_range,
            checks: Vec::new(),
            schema_version: 1,
        }
    }

    #[inline]
    pub fn col_index(&self, name: &str) -> Option<usize> {
        self.cols
            .iter()
            .position(|c| !c.dropped && c.name.eq_ignore_ascii_case(name))
    }

    #[inline]
    pub fn default_row(&self) -> Vec<Value> {
        self.cols
            .iter()
            .map(|c| c.default_val.clone().unwrap_or(Value::Null))
            .collect()
    }

    #[inline]
    pub fn validate_row(&self, row: &[Value]) -> Result<()> {
        for (col, val) in self.cols.iter().zip(row.iter()) {
            if !col.dropped && val.is_null() && !col.nullable {
                return Err(ZenonError::InvalidArg(format!(
                    "null value in column '{}' violates NOT NULL constraint",
                    col.name
                )));
            }
        }
        self.validate_checks(row)
    }

    pub fn validate_checks(&self, row: &[Value]) -> Result<()> {
        for chk in &self.checks {
            if !eval_check_constraint(chk, row) {
                return Err(ZenonError::CheckViolation(format!(
                    "row violates check constraint '{}' on table '{}'",
                    chk.name, self.name
                )));
            }
        }
        Ok(())
    }

    #[inline(always)]
    pub const fn seq_owner_shard(&self, ns_shards: u16) -> u16 {
        crate::shard_for_u64(self.id.0 as u64, ns_shards)
    }

    #[inline]
    pub fn part_key_is_single_i64(&self) -> bool {
        if self.layout.partition_cols.len() != 1 {
            return false;
        }
        let col_idx = self.layout.partition_cols[0] as usize;
        matches!(
            self.cols.get(col_idx).map(|c| c.col_type),
            Some(ColType::Int64 | ColType::Timestamp)
        )
    }
}
