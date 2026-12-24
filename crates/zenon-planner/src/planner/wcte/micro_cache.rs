use zenon_core::vocab::{KeywordId, fast_hash_bytes_asm, fast_hash_u64_asm};
use zenon_core::{ColType, Result, Value, ZenonError};

use crate::ast::{
    CteBody, DeleteStmt, Expr, InsertSource, InsertStmt, LiteralAst, OnConflictAction,
    OnConflictClause, QueryStmt, SelectItem, UpdateStmt,
};
use crate::ir::{BoundExpr, BoundOnConflict, ParamIdx, WriteCteStep, WriteCteStepKind};

use super::super::CatalogProvider;
use super::super::dml::extract_exact_pk_lookup;
use super::super::expr::{CteScopeMeta, coerce_bound_for_type};
use super::guard::extract_existence_guard;

pub const DEFAULT_MICRO_CACHE_CAP: usize = 256;
const MICRO_CACHE_MAX_PROBES: usize = 8;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MicroPlanCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub entries: usize,
    pub capacity: usize,
}

#[derive(Clone)]
struct MicroCacheSlot {
    hash: u64,
    last_used: u64,
    shape_sig: Vec<u8>,
    template: Option<WriteCteStep>,
}

impl MicroCacheSlot {
    fn empty() -> Self {
        Self {
            hash: 0,
            last_used: 0,
            shape_sig: Vec::new(),
            template: None,
        }
    }
}

pub struct MicroPlanCache {
    slots: Vec<MicroCacheSlot>,
    mask: usize,
    schema_epoch: u64,
    clock: u64,
    entries: usize,
    hits: u64,
    misses: u64,
}

impl MicroPlanCache {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16).next_power_of_two();
        Self {
            slots: vec![MicroCacheSlot::empty(); cap],
            mask: cap - 1,
            schema_epoch: 0,
            clock: 0,
            entries: 0,
            hits: 0,
            misses: 0,
        }
    }

    pub fn invalidate(&mut self, new_epoch: u64) {
        if self.entries > 0 {
            for slot in &mut self.slots {
                slot.template = None;
                slot.shape_sig.clear();
            }
            self.entries = 0;
        }
        self.schema_epoch = new_epoch;
    }

    pub fn lookup(
        &mut self,
        hash: u64,
        shape_sig: &[u8],
        schema_epoch: u64,
    ) -> Option<WriteCteStep> {
        if self.schema_epoch != schema_epoch {
            self.invalidate(schema_epoch);
            self.misses += 1;
            return None;
        }
        let base = (hash as usize) & self.mask;
        for probe in 0..MICRO_CACHE_MAX_PROBES {
            let idx = (base + probe) & self.mask;
            let slot = &mut self.slots[idx];
            if slot.template.is_none() {
                break;
            }
            if slot.hash == hash && slot.shape_sig.as_slice() == shape_sig {
                self.clock += 1;
                slot.last_used = self.clock;
                self.hits += 1;
                return slot.template.clone();
            }
        }
        self.misses += 1;
        None
    }

    pub fn insert(&mut self, hash: u64, shape_sig: Vec<u8>, step: WriteCteStep, schema_epoch: u64) {
        if self.schema_epoch != schema_epoch {
            self.invalidate(schema_epoch);
        }
        let base = (hash as usize) & self.mask;
        let mut target_idx = base;
        let mut oldest_tick = u64::MAX;
        for probe in 0..MICRO_CACHE_MAX_PROBES {
            let idx = (base + probe) & self.mask;
            let slot = &self.slots[idx];
            if slot.template.is_none() {
                target_idx = idx;
                break;
            }
            if slot.hash == hash && slot.shape_sig == shape_sig {
                target_idx = idx;
                break;
            }
            if slot.last_used < oldest_tick {
                oldest_tick = slot.last_used;
                target_idx = idx;
            }
        }
        self.clock += 1;
        let slot = &mut self.slots[target_idx];
        if slot.template.is_none() {
            self.entries += 1;
        }
        slot.hash = hash;
        slot.last_used = self.clock;
        slot.shape_sig = shape_sig;
        slot.template = Some(step);
    }

    #[inline]
    pub fn stats(&self) -> MicroPlanCacheStats {
        MicroPlanCacheStats {
            hits: self.hits,
            misses: self.misses,
            entries: self.entries,
            capacity: self.slots.len(),
        }
    }

    #[inline]
    pub fn hits(&self) -> u64 {
        self.hits
    }

    #[inline]
    pub fn misses(&self) -> u64 {
        self.misses
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }
}

pub fn compute_micro_query_hash(
    ns_id: u32,
    body: &CteBody,
    col_aliases: &[String],
    visible_cte_names: &[&str],
) -> u64 {
    let mut buf = Vec::with_capacity(128);
    encode_micro_shape(ns_id, body, col_aliases, visible_cte_names, &mut buf);
    fast_hash_u64_asm(fast_hash_bytes_asm(&buf))
}

pub(super) fn encode_micro_shape(
    ns_id: u32,
    body: &CteBody,
    col_aliases: &[String],
    visible_ctes: &[&str],
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(&ns_id.to_le_bytes());
    out.push(col_aliases.len() as u8);
    for alias in col_aliases {
        encode_ident(alias, out);
    }
    match body {
        CteBody::Insert(ins) => encode_insert_shape(ins, visible_ctes, out),
        CteBody::Update(upd) => encode_update_shape(upd, visible_ctes, out),
        CteBody::Delete(del) => encode_delete_shape(del, visible_ctes, out),
        CteBody::Query(q) => encode_query_shape(q, visible_ctes, out),
        CteBody::BoxPop { box_name, limit } => {
            out.push(0xB1);
            encode_ident(box_name, out);
            out.extend_from_slice(&(*limit as u64).to_le_bytes());
        }
        CteBody::BoxClaim {
            box_name,
            limit,
            lease_ms,
        } => {
            out.push(0xB2);
            encode_ident(box_name, out);
            out.extend_from_slice(&(*limit as u64).to_le_bytes());
            out.extend_from_slice(&lease_ms.to_le_bytes());
        }
        CteBody::BoxPushFromCte {
            box_name, from_cte, ..
        } => {
            out.push(0xB3);
            encode_ident(box_name, out);
            encode_ident(from_cte, out);
        }
    }
}

#[inline]
fn encode_ident(s: &str, out: &mut Vec<u8>) {
    out.push(0xFA);
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    for &b in s.as_bytes() {
        out.push(b.to_ascii_lowercase());
    }
}

#[inline]
fn encode_table_or_cte(name: &str, visible_ctes: &[&str], out: &mut Vec<u8>) {
    if let Some(idx) = visible_ctes
        .iter()
        .rposition(|c| c.eq_ignore_ascii_case(name))
    {
        out.push(0xFC);
        out.extend_from_slice(&(idx as u16).to_le_bytes());
    } else {
        encode_ident(name, out);
    }
}

fn encode_insert_shape(ins: &InsertStmt, visible_ctes: &[&str], out: &mut Vec<u8>) {
    out.push(KeywordId::Insert as u8);
    out.push(KeywordId::Into as u8);
    encode_ident(&ins.table, out);
    out.extend_from_slice(&(ins.columns.len() as u16).to_le_bytes());
    for col in &ins.columns {
        encode_ident(col, out);
    }
    match &ins.source {
        InsertSource::Values(rows) => {
            out.push(KeywordId::Values as u8);
            out.extend_from_slice(&(rows.len() as u16).to_le_bytes());
            for row in rows {
                out.extend_from_slice(&(row.len() as u16).to_le_bytes());
                for expr in row {
                    encode_expr_shape(expr, visible_ctes, out);
                }
            }
        }
        InsertSource::Query(q) => {
            encode_query_shape(q, visible_ctes, out);
        }
    }
    if let Some(oc) = &ins.on_conflict {
        out.push(KeywordId::Conflict as u8);
        out.extend_from_slice(&(oc.target_cols.len() as u16).to_le_bytes());
        for col in &oc.target_cols {
            encode_ident(col, out);
        }
        match &oc.action {
            OnConflictAction::DoNothing => out.push(KeywordId::Nothing as u8),
            OnConflictAction::DoUpdate { assignments } => {
                out.push(KeywordId::Update as u8);
                out.extend_from_slice(&(assignments.len() as u16).to_le_bytes());
                for (col, expr) in assignments {
                    encode_ident(col, out);
                    encode_expr_shape(expr, visible_ctes, out);
                }
            }
        }
    }
    encode_returning_shape(&ins.returning, visible_ctes, out);
}

fn encode_update_shape(upd: &UpdateStmt, visible_ctes: &[&str], out: &mut Vec<u8>) {
    out.push(KeywordId::Update as u8);
    encode_ident(&upd.table, out);
    out.push(KeywordId::Set as u8);
    out.extend_from_slice(&(upd.assignments.len() as u16).to_le_bytes());
    for (col, expr) in &upd.assignments {
        encode_ident(col, out);
        encode_expr_shape(expr, visible_ctes, out);
    }
    if let Some(from) = &upd.from {
        out.push(KeywordId::From as u8);
        encode_table_or_cte(&from.name, visible_ctes, out);
    }
    if let Some(f) = &upd.filter {
        out.push(KeywordId::Where as u8);
        encode_expr_shape(f, visible_ctes, out);
    }
    encode_returning_shape(&upd.returning, visible_ctes, out);
}

fn encode_delete_shape(del: &DeleteStmt, visible_ctes: &[&str], out: &mut Vec<u8>) {
    out.push(KeywordId::Delete as u8);
    out.push(KeywordId::From as u8);
    encode_ident(&del.table, out);
    if let Some(f) = &del.filter {
        out.push(KeywordId::Where as u8);
        encode_expr_shape(f, visible_ctes, out);
    }
    encode_returning_shape(&del.returning, visible_ctes, out);
}

fn encode_query_shape(q: &QueryStmt, visible_ctes: &[&str], out: &mut Vec<u8>) {
    out.push(KeywordId::Select as u8);
    if q.distinct {
        out.push(KeywordId::Distinct as u8);
    }
    out.extend_from_slice(&(q.projection.len() as u16).to_le_bytes());
    for item in &q.projection {
        encode_select_item_shape(item, visible_ctes, out);
    }
    if let Some(from) = &q.from {
        out.push(KeywordId::From as u8);
        encode_table_or_cte(&from.name, visible_ctes, out);
    }
    for j in &q.joins {
        out.push(KeywordId::Join as u8);
        out.push(j.join_type as u8);
        encode_table_or_cte(&j.table.name, visible_ctes, out);
        encode_expr_shape(&j.on, visible_ctes, out);
    }
    if let Some(f) = &q.filter {
        out.push(KeywordId::Where as u8);
        encode_expr_shape(f, visible_ctes, out);
    }
    if !q.group_by.is_empty() {
        out.push(KeywordId::Group as u8);
        for g in &q.group_by {
            encode_expr_shape(g, visible_ctes, out);
        }
    }
    if let Some(h) = &q.having {
        out.push(KeywordId::Having as u8);
        encode_expr_shape(h, visible_ctes, out);
    }
    if !q.order_by.is_empty() {
        out.push(KeywordId::Order as u8);
        for ob in &q.order_by {
            encode_expr_shape(&ob.expr, visible_ctes, out);
            out.push(u8::from(ob.desc));
        }
    }
    if let Some(lim) = q.limit {
        out.push(KeywordId::Limit as u8);
        out.extend_from_slice(&(lim as u64).to_le_bytes());
    }
    if let Some(off) = q.offset {
        out.push(KeywordId::Offset as u8);
        out.extend_from_slice(&(off as u64).to_le_bytes());
    }
}

fn encode_returning_shape(items: &[SelectItem], visible_ctes: &[&str], out: &mut Vec<u8>) {
    if items.is_empty() {
        return;
    }
    out.push(KeywordId::Returning as u8);
    out.extend_from_slice(&(items.len() as u16).to_le_bytes());
    for item in items {
        encode_select_item_shape(item, visible_ctes, out);
    }
}

fn encode_select_item_shape(item: &SelectItem, visible_ctes: &[&str], out: &mut Vec<u8>) {
    match item {
        SelectItem::Wildcard => out.push(0xD0),
        SelectItem::QualifiedWildcard(q) => {
            out.push(0xD1);
            encode_table_or_cte(q, visible_ctes, out);
        }
        SelectItem::Expr { expr, alias } => {
            out.push(0xD2);
            encode_expr_shape(expr, visible_ctes, out);
            if let Some(a) = alias {
                out.push(KeywordId::As as u8);
                encode_ident(a, out);
            }
        }
    }
}

fn encode_expr_shape(expr: &Expr, visible_ctes: &[&str], out: &mut Vec<u8>) {
    match expr {
        Expr::Literal(lit) => match lit {
            LiteralAst::Null => out.push(0xE0),
            LiteralAst::Bool(_) => out.push(0xE1),
            LiteralAst::Int(_) => out.push(0xE2),
            LiteralAst::Float(_) => out.push(0xE3),
            LiteralAst::String(_) => out.push(0xE4),
        },
        Expr::Param(_) => out.push(0xE5),
        Expr::Column { table, name } => {
            out.push(0xE6);
            if let Some(t) = table {
                encode_table_or_cte(t, visible_ctes, out);
            }
            encode_ident(name, out);
        }
        Expr::Binary { op, left, right } => {
            out.push(0xE7);
            out.push(*op as u8);
            encode_expr_shape(left, visible_ctes, out);
            encode_expr_shape(right, visible_ctes, out);
        }
        Expr::Unary { op, expr } => {
            out.push(0xE8);
            out.push(*op as u8);
            encode_expr_shape(expr, visible_ctes, out);
        }
        Expr::IsNull { expr, negated } => {
            out.push(KeywordId::Is as u8);
            out.push(u8::from(*negated));
            encode_expr_shape(expr, visible_ctes, out);
        }
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            out.push(KeywordId::In as u8);
            out.push(u8::from(*negated));
            encode_expr_shape(expr, visible_ctes, out);
            out.extend_from_slice(&(list.len() as u16).to_le_bytes());
            for item in list {
                encode_expr_shape(item, visible_ctes, out);
            }
        }
        Expr::Between {
            expr,
            lo,
            hi,
            negated,
        } => {
            out.push(KeywordId::Between as u8);
            out.push(u8::from(*negated));
            encode_expr_shape(expr, visible_ctes, out);
            encode_expr_shape(lo, visible_ctes, out);
            encode_expr_shape(hi, visible_ctes, out);
        }
        Expr::Like {
            expr,
            pattern,
            negated,
        } => {
            out.push(KeywordId::Like as u8);
            out.push(u8::from(*negated));
            encode_expr_shape(expr, visible_ctes, out);
            encode_expr_shape(pattern, visible_ctes, out);
        }
        Expr::Case {
            operand,
            when_then,
            else_expr,
        } => {
            out.push(KeywordId::Case as u8);
            if let Some(op) = operand {
                out.push(1);
                encode_expr_shape(op, visible_ctes, out);
            } else {
                out.push(0);
            }
            out.extend_from_slice(&(when_then.len() as u16).to_le_bytes());
            for (w, t) in when_then {
                encode_expr_shape(w, visible_ctes, out);
                encode_expr_shape(t, visible_ctes, out);
            }
            if let Some(e) = else_expr {
                out.push(1);
                encode_expr_shape(e, visible_ctes, out);
            } else {
                out.push(0);
            }
        }
        Expr::Cast { expr, target } => {
            out.push(KeywordId::Cast as u8);
            out.push(*target as u8);
            encode_expr_shape(expr, visible_ctes, out);
        }
        Expr::Aggregate {
            func,
            arg,
            distinct,
        } => {
            out.push(0xEA);
            out.push(*func as u8);
            out.push(u8::from(*distinct));
            if let Some(a) = arg {
                out.push(1);
                encode_expr_shape(a, visible_ctes, out);
            } else {
                out.push(0);
            }
        }
        Expr::Function { name, args } => {
            out.push(0xEB);
            encode_ident(name, out);
            out.extend_from_slice(&(args.len() as u16).to_le_bytes());
            for a in args {
                encode_expr_shape(a, visible_ctes, out);
            }
        }
        Expr::Exists { query, negated } => {
            out.push(KeywordId::Exists as u8);
            out.push(u8::from(*negated));
            encode_query_shape(query, visible_ctes, out);
        }
        Expr::ScalarSubquery(query) => {
            out.push(0xEC);
            encode_query_shape(query, visible_ctes, out);
        }
    }
}

pub(super) fn patch_step_from_ast<C: CatalogProvider>(
    catalog: &C,
    step: &mut WriteCteStep,
    body: &CteBody,
    visible_meta: &[CteScopeMeta],
) -> Result<()> {
    match (&mut step.kind, body) {
        (
            WriteCteStepKind::InsertValues {
                rows,
                on_conflict,
                returning,
                ..
            },
            CteBody::Insert(ins),
        ) => {
            let InsertSource::Values(ast_rows) = &ins.source else {
                return Err(ZenonError::InvalidArg("shape mismatch".into()));
            };
            if rows.len() != ast_rows.len() {
                return Err(ZenonError::InvalidArg("row count mismatch".into()));
            }
            for (b_row, a_row) in rows.iter_mut().zip(ast_rows.iter()) {
                for (b, a) in b_row.iter_mut().zip(a_row.iter()) {
                    patch_bound_expr(b, a)?;
                }
            }
            patch_on_conflict(on_conflict, &ins.on_conflict)?;
            patch_returning(returning, &ins.returning)?;
            Ok(())
        }
        (
            WriteCteStepKind::InsertFromCte {
                select_exprs,
                filter,
                on_conflict,
                returning,
                ..
            },
            CteBody::Insert(ins),
        ) => {
            let InsertSource::Query(subq) = &ins.source else {
                return Err(ZenonError::InvalidArg("shape mismatch".into()));
            };
            let (_, residual_ast) = extract_existence_guard(subq.filter.as_ref(), visible_meta);
            let mut ast_exprs = Vec::with_capacity(select_exprs.len());
            for item in &subq.projection {
                if let SelectItem::Expr { expr, .. } = item {
                    ast_exprs.push(expr);
                } else {
                    return Err(ZenonError::InvalidArg("wildcard select recompile".into()));
                }
            }
            if select_exprs.len() != ast_exprs.len() {
                return Err(ZenonError::InvalidArg("projection len mismatch".into()));
            }
            for (b, a) in select_exprs.iter_mut().zip(ast_exprs) {
                patch_bound_expr(b, a)?;
            }
            patch_opt_expr(filter, residual_ast.as_ref())?;
            patch_on_conflict(on_conflict, &ins.on_conflict)?;
            patch_returning(returning, &ins.returning)?;
            Ok(())
        }
        (
            WriteCteStepKind::InsertSelectConst {
                row_exprs,
                filter,
                on_conflict,
                returning,
                ..
            },
            CteBody::Insert(ins),
        ) => {
            let InsertSource::Query(subq) = &ins.source else {
                return Err(ZenonError::InvalidArg("shape mismatch".into()));
            };
            let (_, residual_ast) = extract_existence_guard(subq.filter.as_ref(), visible_meta);
            let mut ast_exprs = Vec::with_capacity(row_exprs.len());
            for item in &subq.projection {
                if let SelectItem::Expr { expr, .. } = item {
                    ast_exprs.push(expr);
                } else {
                    return Err(ZenonError::InvalidArg("wildcard select recompile".into()));
                }
            }
            for (b, a) in row_exprs.iter_mut().zip(ast_exprs) {
                patch_bound_expr(b, a)?;
            }
            patch_opt_expr(filter, residual_ast.as_ref())?;
            patch_on_conflict(on_conflict, &ins.on_conflict)?;
            patch_returning(returning, &ins.returning)?;
            Ok(())
        }
        (
            WriteCteStepKind::Update {
                table_id,
                from_cte_idx,
                assignments,
                filter,
                pk_lookup,
                returning,
            },
            CteBody::Update(upd),
        ) => {
            if assignments.len() != upd.assignments.len() {
                return Err(ZenonError::InvalidArg("assignment len mismatch".into()));
            }
            for ((_, b), (_, a)) in assignments.iter_mut().zip(upd.assignments.iter()) {
                patch_bound_expr(b, a)?;
            }
            let (_, residual_ast) = extract_existence_guard(upd.filter.as_ref(), visible_meta);
            patch_opt_expr(filter, residual_ast.as_ref())?;
            if from_cte_idx.is_none()
                && let Some(schema) = catalog.table_by_id(*table_id)
            {
                *pk_lookup = extract_exact_pk_lookup(schema, filter.as_ref());
            }
            patch_returning(returning, &upd.returning)?;
            Ok(())
        }
        (
            WriteCteStepKind::Delete {
                table_id,
                filter,
                pk_lookup,
                returning,
            },
            CteBody::Delete(del),
        ) => {
            let (_, residual_ast) = extract_existence_guard(del.filter.as_ref(), visible_meta);
            patch_opt_expr(filter, residual_ast.as_ref())?;
            if let Some(schema) = catalog.table_by_id(*table_id) {
                *pk_lookup = extract_exact_pk_lookup(schema, filter.as_ref());
            }
            patch_returning(returning, &del.returning)?;
            Ok(())
        }
        _ => Err(ZenonError::InvalidArg("non-patchable step".into())),
    }
}

fn patch_on_conflict(
    bound: &mut Option<BoundOnConflict>,
    ast: &Option<OnConflictClause>,
) -> Result<()> {
    match (bound, ast) {
        (None, None) => Ok(()),
        (
            Some(BoundOnConflict::DoNothing),
            Some(OnConflictClause {
                action: OnConflictAction::DoNothing,
                ..
            }),
        ) => Ok(()),
        (
            Some(BoundOnConflict::DoUpdate { assignments: b_a }),
            Some(OnConflictClause {
                action: OnConflictAction::DoUpdate { assignments: a_a },
                ..
            }),
        ) if b_a.len() == a_a.len() => {
            for ((_, b), (_, a)) in b_a.iter_mut().zip(a_a.iter()) {
                patch_bound_expr(b, a)?;
            }
            Ok(())
        }
        _ => Err(ZenonError::InvalidArg("on_conflict mismatch".into())),
    }
}

fn patch_returning(bound: &mut [BoundExpr], ast: &[SelectItem]) -> Result<()> {
    if ast.is_empty() && bound.is_empty() {
        return Ok(());
    }
    if ast.iter().any(|it| !matches!(it, SelectItem::Expr { .. })) {
        return Ok(());
    }
    if bound.len() != ast.len() {
        return Err(ZenonError::InvalidArg("returning len mismatch".into()));
    }
    for (b, item) in bound.iter_mut().zip(ast.iter()) {
        if let SelectItem::Expr { expr, .. } = item {
            patch_bound_expr(b, expr)?;
        }
    }
    Ok(())
}

fn patch_opt_expr(bound: &mut Option<BoundExpr>, ast: Option<&Expr>) -> Result<()> {
    match (bound, ast) {
        (None, None) => Ok(()),
        (Some(b), Some(a)) => patch_bound_expr(b, a),
        _ => Err(ZenonError::InvalidArg("filter presence mismatch".into())),
    }
}

fn patch_bound_expr(bound: &mut BoundExpr, ast: &Expr) -> Result<()> {
    match (bound, ast) {
        (BoundExpr::Literal(val), Expr::Literal(lit)) => {
            let target_ty = match val {
                Value::Uuid(_) => Some(ColType::Uuid),
                Value::Ulid(_) => Some(ColType::Ulid),
                _ => None,
            };
            let mut next = BoundExpr::Literal(match lit {
                LiteralAst::Null => Value::Null,
                LiteralAst::Bool(b) => Value::Bool(*b),
                LiteralAst::Int(v) => Value::Int64(*v),
                LiteralAst::Float(v) => Value::Float64(*v),
                LiteralAst::String(s) => Value::Text(s.clone()),
            });
            if let Some(ty) = target_ty {
                coerce_bound_for_type(&mut next, ty)?;
            }
            if let BoundExpr::Literal(v) = next {
                *val = v;
            }
            Ok(())
        }
        (BoundExpr::Param { idx, .. }, Expr::Param(p)) => {
            *idx = ParamIdx(p.saturating_sub(1));
            Ok(())
        }
        (BoundExpr::Col { .. }, Expr::Column { .. }) => Ok(()),
        (
            BoundExpr::Binary {
                left: bl,
                right: br,
                ..
            },
            Expr::Binary {
                left: al,
                right: ar,
                ..
            },
        ) => {
            patch_bound_expr(bl, al)?;
            patch_bound_expr(br, ar)
        }
        (BoundExpr::Unary { expr: be, .. }, Expr::Unary { expr: ae, .. })
        | (BoundExpr::IsNull { expr: be, .. }, Expr::IsNull { expr: ae, .. })
        | (BoundExpr::Cast { expr: be, .. }, Expr::Cast { expr: ae, .. }) => {
            patch_bound_expr(be, ae)
        }
        (
            BoundExpr::InList {
                expr: be, list: bl, ..
            },
            Expr::InList {
                expr: ae, list: al, ..
            },
        ) if bl.len() == al.len() => {
            patch_bound_expr(be, ae)?;
            for (b, a) in bl.iter_mut().zip(al.iter()) {
                patch_bound_expr(b, a)?;
            }
            Ok(())
        }
        (
            BoundExpr::Between {
                expr: be,
                lo: blo,
                hi: bhi,
                ..
            },
            Expr::Between {
                expr: ae,
                lo: alo,
                hi: ahi,
                ..
            },
        ) => {
            patch_bound_expr(be, ae)?;
            patch_bound_expr(blo, alo)?;
            patch_bound_expr(bhi, ahi)
        }
        (
            BoundExpr::Like {
                expr: be,
                pattern: bp,
                ..
            },
            Expr::Like {
                expr: ae,
                pattern: ap,
                ..
            },
        ) => {
            patch_bound_expr(be, ae)?;
            patch_bound_expr(bp, ap)
        }
        (
            BoundExpr::Case {
                operand: bo,
                when_then: bwt,
                else_expr: bel,
            },
            Expr::Case {
                operand: ao,
                when_then: awt,
                else_expr: ael,
            },
        ) if bwt.len() == awt.len() => {
            match (bo, ao) {
                (Some(b), Some(a)) => patch_bound_expr(b, a)?,
                (None, None) => {}
                _ => return Err(ZenonError::InvalidArg("case operand mismatch".into())),
            }
            for ((bw, bt), (aw, at)) in bwt.iter_mut().zip(awt.iter()) {
                patch_bound_expr(bw, aw)?;
                patch_bound_expr(bt, at)?;
            }
            match (bel, ael) {
                (Some(b), Some(a)) => patch_bound_expr(b, a),
                (None, None) => Ok(()),
                _ => Err(ZenonError::InvalidArg("case else mismatch".into())),
            }
        }
        (BoundExpr::ScalarFunc { args: ba, .. }, Expr::Function { args: aa, .. })
            if ba.len() == aa.len() =>
        {
            for (b, a) in ba.iter_mut().zip(aa.iter()) {
                patch_bound_expr(b, a)?;
            }
            Ok(())
        }
        (BoundExpr::CteExists { filter: bf, .. }, Expr::Exists { query, .. }) => {
            match (bf, &query.filter) {
                (Some(b), Some(a)) => patch_bound_expr(b, a),
                (None, None) => Ok(()),
                _ => Err(ZenonError::InvalidArg("exists filter mismatch".into())),
            }
        }
        (BoundExpr::CteScalarCount { filter: bf, .. }, Expr::ScalarSubquery(query)) => {
            match (bf, &query.filter) {
                (Some(b), Some(a)) => patch_bound_expr(b, a),
                (None, None) => Ok(()),
                _ => Err(ZenonError::InvalidArg(
                    "scalar count filter mismatch".into(),
                )),
            }
        }
        (
            BoundExpr::CteScalarSubquery {
                filter: bf,
                proj: bp,
                ..
            },
            Expr::ScalarSubquery(query),
        ) => {
            match (bf, &query.filter) {
                (Some(b), Some(a)) => patch_bound_expr(b, a)?,
                (None, None) => {}
                _ => return Err(ZenonError::InvalidArg("scalar filter mismatch".into())),
            }
            if let Some(SelectItem::Expr { expr, .. }) = query.projection.first() {
                patch_bound_expr(bp, expr)
            } else {
                Err(ZenonError::InvalidArg("scalar proj mismatch".into()))
            }
        }
        _ => Err(ZenonError::InvalidArg("expr shape mismatch".into())),
    }
}
