use zenon_core::ColType;
use zenon_core::vocab::{KeywordId, fast_hash_bytes};

use crate::ast::{
    CteBody, DeleteStmt, Expr, InsertSource, InsertStmt, LiteralAst, OnConflictAction, QueryStmt,
    SelectItem, UpdateStmt,
};

pub fn compute_micro_query_hash(
    ns_id: u32,
    body: &CteBody,
    col_aliases: &[String],
    visible_cte_names: &[&str],
) -> u64 {
    let mut buf = Vec::with_capacity(128);
    encode_micro_shape(ns_id, body, col_aliases, visible_cte_names, &mut buf);
    fast_hash_bytes(&buf)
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
            OnConflictAction::DoUpdate {
                assignments,
                filter,
            } => {
                out.push(KeywordId::Update as u8);
                out.extend_from_slice(&(assignments.len() as u16).to_le_bytes());
                for (col, expr) in assignments {
                    encode_ident(col, out);
                    encode_expr_shape(expr, visible_ctes, out);
                }
                if let Some(f) = filter {
                    out.push(KeywordId::Where as u8);
                    encode_expr_shape(f, visible_ctes, out);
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
            LiteralAst::Decimal(_) => out.push(0xE9),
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
            out.push(zenon_core::col_type_key_tag(*target));
            if let ColType::Decimal64(s) | ColType::Decimal128(s) = *target {
                out.push(s);
            }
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
