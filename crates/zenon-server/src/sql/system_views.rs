use std::sync::atomic::Ordering;

use zenon_core::{ColType, NamespaceId, Result, Value, ZenonError};
use zenon_identity::{ActorContext, PermMask, UserId};
use zenon_planner::{Expr, OutputCol, QueryStmt, SelectItem, Statement};
use zenon_storage::SYSTEM_NS_ID;
use zenon_topology::TopologyMode;
use zenon_worker::ExecResult;

use crate::ingress::WorkerCtx;

pub(crate) fn match_system_view_query(
    ns_id: NamespaceId,
    stmt: &Statement,
) -> Option<(String, QueryStmt)> {
    let Statement::Query(q) = stmt else {
        return None;
    };
    let from = q.from.as_ref()?;
    let lower = from.name.to_ascii_lowercase();
    let view = if let Some(rest) = lower.strip_prefix("system.") {
        rest
    } else if ns_id.is_system() {
        lower.as_str()
    } else {
        return None;
    };
    if matches!(
        view,
        "namespaces" | "roles" | "users" | "nodes" | "wal" | "hardware" | "backup_profiles"
    ) {
        Some((view.to_owned(), q.clone()))
    } else {
        None
    }
}

fn project_virtual_rows(
    all_cols: Vec<OutputCol>,
    all_rows: Vec<Vec<Value>>,
    query: &QueryStmt,
) -> Result<ExecResult> {
    let is_wildcard = query.projection.len() == 1
        && matches!(
            query.projection[0],
            SelectItem::Wildcard | SelectItem::QualifiedWildcard(_)
        );
    if is_wildcard {
        let count = all_rows.len() as u64;
        return Ok(ExecResult {
            columns: all_cols,
            rows: all_rows,
            rows_affected: count,
            command_tag: format!("SELECT {count}"),
            batches_yielded: 0,
        });
    }

    let mut out_cols = Vec::with_capacity(query.projection.len());
    let mut col_idxs = Vec::with_capacity(query.projection.len());
    for item in &query.projection {
        match item {
            SelectItem::Wildcard | SelectItem::QualifiedWildcard(_) => {
                for (i, c) in all_cols.iter().enumerate() {
                    out_cols.push(c.clone());
                    col_idxs.push(i);
                }
            }
            SelectItem::Expr {
                expr: Expr::Column { name, .. },
                alias,
            } => {
                let idx = all_cols
                    .iter()
                    .position(|c| c.name.eq_ignore_ascii_case(name))
                    .ok_or_else(|| ZenonError::InvalidSql(format!("unknown column '{name}'")))?;
                out_cols.push(OutputCol {
                    name: alias.clone().unwrap_or_else(|| all_cols[idx].name.clone()),
                    col_type: all_cols[idx].col_type,
                });
                col_idxs.push(idx);
            }
            _ => {
                return Err(ZenonError::InvalidSql(
                    "system views support column projections and '*'".into(),
                ));
            }
        }
    }

    let mut out_rows = Vec::with_capacity(all_rows.len());
    for row in all_rows {
        let mut proj = Vec::with_capacity(col_idxs.len());
        for &idx in &col_idxs {
            proj.push(row[idx].clone());
        }
        out_rows.push(proj);
    }
    let count = out_rows.len() as u64;
    Ok(ExecResult {
        columns: out_cols,
        rows: out_rows,
        rows_affected: count,
        command_tag: format!("SELECT {count}"),
        batches_yielded: 0,
    })
}

pub(crate) fn exec_system_view_for_user(
    view_name: &str,
    query: &QueryStmt,
    user_id: UserId,
    ctx: &WorkerCtx<'_>,
) -> Result<ExecResult> {
    let sys_actor = if ctx.cfg.auth.is_identity() {
        let id_snap = ctx.identity.snapshot_guard();
        let sys_cache = id_snap
            .resolve_session_for_namespace(user_id, SYSTEM_NS_ID)
            .map_err(|_| {
                ZenonError::NotFound(format!("relation 'system.{view_name}' does not exist"))
            })?;
        let has_perm = if view_name == "backup_profiles" {
            sys_cache.base_mask.contains_all(PermMask::SELECT)
                || sys_cache.base_mask.contains_all(PermMask::BACKUP_ADMIN)
                || sys_cache.base_mask.contains_all(PermMask::SYSTEM_ADMIN)
        } else {
            sys_cache.base_mask.contains_all(PermMask::SELECT)
        };
        if !has_perm {
            return Err(ZenonError::AuthFailed("permission denied".into()));
        }
        sys_cache.to_actor()
    } else {
        ActorContext::root()
    };

    let (cols, rows) = match view_name {
        "namespaces" => {
            let rsnap = ctx.read_snapshot.load();
            let cols = vec![
                OutputCol {
                    name: "ns_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "name".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "state".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "ram_bytes".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "pax_disk_bytes".into(),
                    col_type: ColType::Int64,
                },
            ];
            let id_snap = ctx.identity.snapshot_guard();
            let rows = rsnap
                .namespaces
                .iter()
                .map(|n| {
                    let state = if id_snap.is_ns_suspended(n.ns_id) {
                        "Suspended".to_owned()
                    } else {
                        n.state.clone()
                    };
                    vec![
                        Value::Int64(i64::from(n.ns_id)),
                        Value::Text(n.name.clone()),
                        Value::Text(state),
                        Value::Int64(n.ram_bytes as i64),
                        Value::Int64(n.pax_disk_bytes as i64),
                    ]
                })
                .collect();
            (cols, rows)
        }
        "roles" => {
            let roles = ctx.identity.list_visible_roles(&sys_actor)?;
            let cols = vec![
                OutputCol {
                    name: "role_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "ns_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "role_name".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "base_mask_hex".into(),
                    col_type: ColType::Text,
                },
            ];
            let rows = roles
                .into_iter()
                .map(|r| {
                    vec![
                        Value::Int64(i64::from(r.role_id.0)),
                        Value::Int64(i64::from(r.tenant_id)),
                        Value::Text(r.role_name),
                        Value::Text(format!("0x{:016x}", r.base_mask.0)),
                    ]
                })
                .collect();
            (cols, rows)
        }
        "users" => {
            let users = ctx.identity.list_visible_users(&sys_actor)?;
            let cols = vec![
                OutputCol {
                    name: "user_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "ns_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "role_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "username".into(),
                    col_type: ColType::Text,
                },
            ];
            let rows = users
                .into_iter()
                .map(|u| {
                    vec![
                        Value::Int64(i64::from(u.user_id.0)),
                        Value::Int64(i64::from(u.tenant_id)),
                        Value::Int64(i64::from(u.role_id.0)),
                        Value::Text(u.username),
                    ]
                })
                .collect();
            (cols, rows)
        }
        "nodes" => {
            let topo = ctx.topology_watch.current();
            let mode = match ctx.cfg.topology_mode {
                TopologyMode::Standalone => "standalone",
                TopologyMode::Quorum => "quorum",
                TopologyMode::LocalAsync => "local_async",
            };
            let local_role = format!("{:?}", ctx.raft_view.role());
            let cols = vec![
                OutputCol {
                    name: "node_id".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "role".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "topology_mode".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "client_addr".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "peer_addr".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "alive".into(),
                    col_type: ColType::Bool,
                },
            ];
            let rows = topo
                .nodes
                .iter()
                .map(|n| {
                    let role = if n.id == ctx.cfg.node_id {
                        local_role.clone()
                    } else {
                        String::from("Peer")
                    };
                    vec![
                        Value::Int64(i64::from(n.id.0)),
                        Value::Text(role),
                        Value::Text(mode.into()),
                        Value::Text(n.client_addr.clone()),
                        Value::Text(n.peer_addr.clone()),
                        Value::Bool(n.alive),
                    ]
                })
                .collect();
            (cols, rows)
        }
        "wal" => {
            let rsnap = ctx.read_snapshot.load();
            let preconverted = ctx.wal_preconverted_slots.load(Ordering::Acquire);
            let pitr_archived = ctx.pitr_archived_segments.load(Ordering::Acquire);
            let pitr_gaps = ctx.pitr_archive_gaps.load(Ordering::Acquire);
            let cols = vec![
                OutputCol {
                    name: "wal_checkpoint_lsn".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "pax_checkpoint_lsn".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "pax_manifest_gen".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "wal_preconverted_slots".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "pitr_archived_segments".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "pitr_archive_gaps".into(),
                    col_type: ColType::Int64,
                },
            ];
            let rows = vec![vec![
                Value::Int64(rsnap.wal_checkpoint_lsn as i64),
                Value::Int64(rsnap.pax_checkpoint_lsn as i64),
                Value::Int64(rsnap.pax_manifest_gen as i64),
                Value::Int64(preconverted as i64),
                Value::Int64(pitr_archived as i64),
                Value::Int64(pitr_gaps as i64),
            ]];
            (cols, rows)
        }
        "backup_profiles" => {
            let profiles = ctx.backup_profiles_redacted.load();
            let cols = vec![
                OutputCol {
                    name: "name".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "target_kind".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "target_summary".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "encrypted".into(),
                    col_type: ColType::Bool,
                },
                OutputCol {
                    name: "pitr_enabled".into(),
                    col_type: ColType::Bool,
                },
                OutputCol {
                    name: "archive_timeout_ms".into(),
                    col_type: ColType::Int64,
                },
            ];
            let rows = profiles
                .iter()
                .map(|p| {
                    vec![
                        Value::Text(p.name.clone()),
                        Value::Text(p.target_kind.clone()),
                        Value::Text(p.target_summary.clone()),
                        Value::Bool(p.encryption_enabled),
                        Value::Bool(p.pitr_enabled),
                        Value::Int64(p.archive_timeout_ms as i64),
                    ]
                })
                .collect();
            (cols, rows)
        }
        "hardware" => {
            let hw = ctx.hardware;
            let cols = vec![
                OutputCol {
                    name: "kernel_version".into(),
                    col_type: ColType::Text,
                },
                OutputCol {
                    name: "logical_cpus".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "physical_cores".into(),
                    col_type: ColType::Int64,
                },
                OutputCol {
                    name: "avx2".into(),
                    col_type: ColType::Bool,
                },
                OutputCol {
                    name: "avx512".into(),
                    col_type: ColType::Bool,
                },
                OutputCol {
                    name: "io_uring_fixed".into(),
                    col_type: ColType::Bool,
                },
                OutputCol {
                    name: "ktls".into(),
                    col_type: ColType::Bool,
                },
            ];
            let rows = vec![vec![
                Value::Text(hw.kernel.version.to_string()),
                Value::Int64(i64::from(hw.cpu.logical_cpus)),
                Value::Int64(i64::from(hw.cpu.physical_cores)),
                Value::Bool(hw.isa.avx2),
                Value::Bool(hw.isa.avx512f),
                Value::Bool(hw.kernel.fixed_files),
                Value::Bool(hw.kernel.ktls_available),
            ]];
            (cols, rows)
        }
        _ => {
            return Err(ZenonError::NotFound(format!(
                "relation 'system.{view_name}' does not exist"
            )));
        }
    };

    project_virtual_rows(cols, rows, query)
}
