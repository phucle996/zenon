use std::fmt::Write as _;

use super::ir::{BoxOpPlan, DmlAccessPath, PhysicalPlan, WriteCteStepKind};

#[cold]
pub fn format_explain(plan: &PhysicalPlan) -> Vec<String> {
    let mut lines = Vec::new();
    fmt_plan_node(plan, 0, &mut lines);
    lines
}

fn fmt_plan_node(plan: &PhysicalPlan, depth: usize, out: &mut Vec<String>) {
    let indent = "  ".repeat(depth);
    match plan {
        PhysicalPlan::Values { rows, .. } => {
            out.push(format!("{indent}Values (rows={})", rows.len()));
        }
        PhysicalPlan::PreAggregateShortcut { table_id, aggs, .. } => {
            out.push(format!(
                "{indent}PreAggregateShortcut [O(1) Cold-PAX] (table_id={}, aggs={})",
                table_id.0,
                aggs.len()
            ));
        }
        PhysicalPlan::PkPointLookup {
            table_id,
            residual_filter,
            ..
        } => {
            out.push(format!(
                "{indent}PkPointLookup [Single-Tablet Fast Path] (table_id={}, residual={})",
                table_id.0,
                residual_filter.is_some()
            ));
        }
        PhysicalPlan::PkMultiLookup {
            table_id,
            in_exprs,
            residual_filter,
            ..
        } => {
            out.push(format!(
                "{indent}PkMultiLookup [Multi-Point PK] (table_id={}, keys={}, residual={})",
                table_id.0,
                in_exprs.len(),
                residual_filter.is_some()
            ));
        }
        PhysicalPlan::IndexLookup {
            table_id,
            index_id,
            is_local,
            bucket_prune,
            key_exprs,
            range,
            reverse,
            limit_hint,
            residual_filter,
            ..
        } => {
            let kind = if *is_local { "LOCAL" } else { "GLOBAL" };
            let dir = if *reverse { "DESC" } else { "ASC" };
            let in_len = range.as_ref().map_or(0, |r| r.in_list.len());
            out.push(format!(
                "{indent}IndexLookup [{kind}, {dir}] (table_id={}, index_id={}, eq={}, range={}, in_keys={in_len}, limit={limit_hint:?}, bucket_prune={}, residual={})",
                table_id.0,
                index_id.0,
                key_exprs.len(),
                range.is_some(),
                bucket_prune.is_some(),
                residual_filter.is_some()
            ));
        }
        PhysicalPlan::ParallelTableScan {
            table_id,
            bucket_prune,
            zone_predicates,
            filter,
            needed_cols,
            ..
        } => {
            let mut line = format!(
                "{indent}ParallelTableScan [Morsel+AVX2] (table_id={}, bucket_prune={}, zone_preds={}, filter={}",
                table_id.0,
                bucket_prune.is_some(),
                zone_predicates.len(),
                filter.is_some()
            );
            if let Some(cols) = needed_cols {
                let _ = write!(line, ", cols={}", cols.len());
            }
            line.push(')');
            out.push(line);
        }
        PhysicalPlan::WithCte { ctes, main, .. } => {
            out.push(format!("{indent}WithCte (count={})", ctes.len()));
            for cte in ctes {
                out.push(format!("{indent}  CTE {}", cte.name));
                fmt_plan_node(&cte.plan, depth + 2, out);
            }
            fmt_plan_node(main, depth + 1, out);
        }
        PhysicalPlan::CteScan {
            cte_idx, filter, ..
        } => {
            out.push(format!(
                "{indent}CteScan (cte_idx={}, filter={})",
                cte_idx,
                filter.is_some()
            ));
        }
        PhysicalPlan::HashJoin {
            left,
            right,
            join_type,
            left_keys,
            build_side,
            sink,
            output_swapped,
            limit_hint,
            ..
        } => {
            let mut line = format!(
                "{indent}HashJoin ({join_type:?}, keys={}, build={build_side:?}, sink={sink:?}",
                left_keys.len()
            );
            if *output_swapped {
                line.push_str(", swapped=true");
            }
            if let Some(n) = limit_hint {
                let _ = write!(line, ", limit={n}");
            }
            line.push(')');
            out.push(line);
            fmt_plan_node(left, depth + 1, out);
            fmt_plan_node(right, depth + 1, out);
        }
        PhysicalPlan::CoLocatedJoin {
            left,
            right,
            join_type,
            left_keys,
            build_side,
            sink,
            output_swapped,
            limit_hint,
            ..
        } => {
            let mut line = format!(
                "{indent}CoLocatedJoin [Partition-Aligned] ({join_type:?}, keys={}, build={build_side:?}, sink={sink:?}",
                left_keys.len()
            );
            if *output_swapped {
                line.push_str(", swapped=true");
            }
            if let Some(n) = limit_hint {
                let _ = write!(line, ", limit={n}");
            }
            line.push(')');
            out.push(line);
            fmt_plan_node(left, depth + 1, out);
            fmt_plan_node(right, depth + 1, out);
        }
        PhysicalPlan::HashAggregate {
            input,
            group_exprs,
            aggs,
            having,
            ..
        } => {
            out.push(format!(
                "{indent}HashAggregate (groups={}, aggs={}, having={})",
                group_exprs.len(),
                aggs.len(),
                having.is_some()
            ));
            fmt_plan_node(input, depth + 1, out);
        }
        PhysicalPlan::Filter { input, .. } => {
            out.push(format!("{indent}Filter"));
            fmt_plan_node(input, depth + 1, out);
        }
        PhysicalPlan::Project { input, exprs, .. } => {
            out.push(format!("{indent}Project (cols={})", exprs.len()));
            fmt_plan_node(input, depth + 1, out);
        }
        PhysicalPlan::Distinct { input } => {
            out.push(format!("{indent}Distinct"));
            fmt_plan_node(input, depth + 1, out);
        }
        PhysicalPlan::Sort { input, keys } => {
            out.push(format!("{indent}Sort (keys={})", keys.len()));
            fmt_plan_node(input, depth + 1, out);
        }
        PhysicalPlan::Limit {
            input,
            limit,
            offset,
        } => {
            out.push(format!("{indent}Limit (limit={limit:?}, offset={offset})"));
            fmt_plan_node(input, depth + 1, out);
        }
        PhysicalPlan::RowLock {
            input,
            table_id,
            lock,
            limit,
            offset,
            ..
        } => {
            out.push(format!(
                "{indent}RowLock (table_id={}, mode={:?}, policy={:?}, limit={limit:?}, offset={offset})",
                table_id.0, lock.mode, lock.policy
            ));
            fmt_plan_node(input, depth + 1, out);
        }
        PhysicalPlan::DmlInsert {
            table_id,
            rows,
            on_conflict,
            ..
        } => {
            out.push(format!(
                "{indent}DmlInsert (table_id={}, rows={}, on_conflict={})",
                table_id.0,
                rows.len(),
                on_conflict.is_some()
            ));
        }
        PhysicalPlan::DmlUpdate {
            table_id, access, ..
        } => fmt_dml_access_node(&indent, "DmlUpdate", table_id.0, access, out),
        PhysicalPlan::DmlDelete {
            table_id, access, ..
        } => fmt_dml_access_node(&indent, "DmlDelete", table_id.0, access, out),
        PhysicalPlan::WriteCtePipeline(pipe) => {
            out.push(format!(
                "{indent}WriteCtePipeline (steps={}, perms={}, micro_cache_hits={})",
                pipe.steps.len(),
                pipe.required_perms.len(),
                pipe.micro_cache_hits
            ));
            for step in &pipe.steps {
                let mut line = format!(
                    "{indent}  Step[{}] {} guard={:?} hash={:#018x}",
                    step.cte_idx, step.cte_name, step.guard, step.micro_hash
                );
                match &step.kind {
                    WriteCteStepKind::Update { access, .. }
                    | WriteCteStepKind::Delete { access, .. } => match access {
                        DmlAccessPath::FullScan => {}
                        DmlAccessPath::PkPoint(_) => line.push_str(" access=PkPoint"),
                        DmlAccessPath::PkMulti(_) => line.push_str(" access=PkMulti"),
                        DmlAccessPath::Index(idx) => {
                            let _ = write!(line, " access=Index({})", idx.index_id.0);
                        }
                    },
                    _ => {}
                }
                out.push(line);
            }
            fmt_plan_node(&pipe.final_query.plan, depth + 1, out);
        }
        PhysicalPlan::BoxOp(op) => match op {
            BoxOpPlan::Push { box_name, .. } => {
                out.push(format!("{indent}BoxOp::Push (box={box_name})"));
            }
            BoxOpPlan::Claim {
                box_name,
                limit,
                lease_ms,
                ..
            } => {
                out.push(format!(
                    "{indent}BoxOp::Claim (box={box_name}, limit={limit}, lease_ms={lease_ms})"
                ));
            }
            BoxOpPlan::Ack { box_name, seqs } => {
                out.push(format!(
                    "{indent}BoxOp::Ack (box={box_name}, seqs={})",
                    seqs.len()
                ));
            }
            BoxOpPlan::Pop {
                box_name, limit, ..
            } => {
                out.push(format!(
                    "{indent}BoxOp::Pop (box={box_name}, limit={limit})"
                ));
            }
            BoxOpPlan::Peek {
                box_name,
                limit,
                as_json,
                ..
            } => {
                out.push(format!(
                    "{indent}BoxOp::Peek (box={box_name}, limit={limit}, as_json={as_json})"
                ));
            }
        },
        PhysicalPlan::Ddl(d) => out.push(format!("{indent}Ddl ({d:?})")),
        PhysicalPlan::TxControl(t) => out.push(format!("{indent}TxControl ({t:?})")),
        PhysicalPlan::Explain {
            analyze,
            perf,
            inner,
            ..
        } => {
            out.push(format!("{indent}Explain (analyze={analyze}, perf={perf})"));
            fmt_plan_node(inner, depth + 1, out);
        }
    }
}

fn fmt_dml_access_node(
    indent: &str,
    label: &str,
    table_id: u32,
    access: &DmlAccessPath,
    out: &mut Vec<String>,
) {
    let pk_fast = matches!(access, DmlAccessPath::PkPoint(_));
    let pk_multi = matches!(access, DmlAccessPath::PkMulti(_));
    let idx_id = match access {
        DmlAccessPath::Index(i) => Some(i.index_id.0),
        _ => None,
    };
    out.push(format!(
        "{indent}{label} (table_id={table_id}, pk_fast_path={pk_fast}, pk_multi={pk_multi}, index_id={idx_id:?})"
    ));
}
