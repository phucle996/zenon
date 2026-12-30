use hashbrown::HashMap;
use zenon_core::{
    Lsn, NamespaceId, Result, StorageEnv, TableId, ZenonError, decode_tuple,
    derive_part_bytes_from_row, encode_tuple_into,
};
use zenon_storage::{DEFAULT_NS_ID, NamespaceQuota, PAX_PAGE_ROWS, SYSTEM_NS_ID};

use crate::ZenonEngine;
use crate::state::catalog::PersistedCatalog;
use crate::state::replication::{ReplicatedEntry, decode_replicated_entry};

const LIVE_SYNC_PAX_MAGIC: [u8; 4] = *b"ZNSP";
const LIVE_SYNC_HOT_MAGIC: [u8; 4] = *b"ZNSH";

struct EncodedSyncRow {
    table_id: TableId,
    part_bytes: Vec<u8>,
    pk_bytes: Vec<u8>,
    tuple_bytes: Vec<u8>,
}

fn push_sync_row(out: &mut Vec<u8>, row: &EncodedSyncRow) {
    out.extend_from_slice(&row.table_id.0.to_le_bytes());
    out.extend_from_slice(&(row.part_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(row.pk_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(row.tuple_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&row.part_bytes);
    out.extend_from_slice(&row.pk_bytes);
    out.extend_from_slice(&row.tuple_bytes);
}

const MIN_SYNC_ROW_LEN: usize = 16;

fn read_bytes<'a>(buf: &'a [u8], cur: &mut usize, len: usize, msg: &'static str) -> Result<&'a [u8]> {
    let end = cur
        .checked_add(len)
        .ok_or_else(|| ZenonError::Corruption("live sync offset overflow".into()))?;
    let slice = buf
        .get(*cur..end)
        .ok_or_else(|| ZenonError::Corruption(msg.into()))?;
    *cur = end;
    Ok(slice)
}

fn read_u16(buf: &[u8], cur: &mut usize) -> Result<u16> {
    let s = read_bytes(buf, cur, 2, "truncated live sync u16")?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(buf: &[u8], cur: &mut usize) -> Result<u32> {
    let s = read_bytes(buf, cur, 4, "truncated live sync u32")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(buf: &[u8], cur: &mut usize) -> Result<u64> {
    let s = read_bytes(buf, cur, 8, "truncated live sync u64")?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_sync_row(buf: &[u8], cur: &mut usize) -> Result<EncodedSyncRow> {
    let table_id = TableId(read_u32(buf, cur)?);
    let part_len = read_u32(buf, cur)? as usize;
    let pk_len = read_u32(buf, cur)? as usize;
    let tuple_len = read_u32(buf, cur)? as usize;
    let part_bytes = read_bytes(buf, cur, part_len, "truncated live sync part_bytes")?.to_vec();
    let pk_bytes = read_bytes(buf, cur, pk_len, "truncated live sync pk_bytes")?.to_vec();
    let tuple_bytes = read_bytes(buf, cur, tuple_len, "truncated live sync tuple_bytes")?.to_vec();
    Ok(EncodedSyncRow {
        table_id,
        part_bytes,
        pk_bytes,
        tuple_bytes,
    })
}

impl<E: StorageEnv + Send> ZenonEngine<E> {
    pub fn export_live_sync_snapshot(
        &self,
        raft_term: u64,
        base_lsn: Lsn,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut namespaces: Vec<(u32, String)> = self
            .ns_mgr
            .registry
            .list_all()
            .into_iter()
            .filter(|m| m.ns_id != SYSTEM_NS_ID && m.ns_id != DEFAULT_NS_ID)
            .map(|m| (m.ns_id, m.name))
            .collect();
        namespaces.sort_unstable_by_key(|(id, _)| *id);

        let catalog_json = serde_json::to_vec(&self.catalog.to_persisted(self.hibernated_ns_ids()))
            .map_err(|e| ZenonError::Io(std::io::Error::other(e)))?;

        let mut table_ids: Vec<TableId> = self.catalog.by_id.keys().copied().collect();
        table_ids.sort_unstable();

        let mut cold_rows: Vec<EncodedSyncRow> = Vec::new();
        let mut hot_rows: Vec<EncodedSyncRow> = Vec::new();
        let mut tuple_buf = Vec::with_capacity(256);

        for tid in table_ids {
            let Some(schema) = self.catalog.by_id.get(&tid) else {
                continue;
            };
            let Some(store) = self.tx_mgr.table(tid) else {
                continue;
            };
            for tablet in store.tablets_iter() {
                let mut hot_map: HashMap<Vec<u8>, Option<Vec<u8>>> = HashMap::new();
                for (k, meta, payload) in tablet.delta.overlay.scan_raw() {
                    if meta.is_deleted() {
                        hot_map.insert(k.to_vec(), None);
                    } else {
                        hot_map.insert(k.to_vec(), Some(payload.to_vec()));
                    }
                }
                for (k, meta, payload) in tablet.hot.scan_raw() {
                    if meta.is_deleted() {
                        hot_map.insert(k.to_vec(), None);
                    } else {
                        hot_map.insert(k.to_vec(), Some(payload.to_vec()));
                    }
                }

                if let Some(cold) = tablet.cold.as_ref() {
                    for (page_idx, page) in cold.pages.iter().enumerate() {
                        let base = page_idx * PAX_PAGE_ROWS;
                        for r in 0..page.row_count {
                            if tablet.delta.is_deleted(base + r) {
                                continue;
                            }
                            let pk_bytes = page.pk_key(r);
                            if hot_map.contains_key(pk_bytes) {
                                continue;
                            }
                            let row = page.decode_row(schema, r);
                            tuple_buf.clear();
                            encode_tuple_into(schema, &row, &mut tuple_buf)?;
                            let part_bytes = derive_part_bytes_from_row(schema, pk_bytes, &row);
                            cold_rows.push(EncodedSyncRow {
                                table_id: tid,
                                part_bytes,
                                pk_bytes: pk_bytes.to_vec(),
                                tuple_bytes: tuple_buf.clone(),
                            });
                        }
                    }
                }

                for (pk_bytes, maybe_payload) in hot_map {
                    let Some(tuple_bytes) = maybe_payload else {
                        continue;
                    };
                    let part_bytes = if schema.layout.partition_cols == schema.layout.pk_cols {
                        pk_bytes.clone()
                    } else {
                        let row = decode_tuple(schema, &tuple_bytes)?;
                        derive_part_bytes_from_row(schema, &pk_bytes, &row)
                    };
                    hot_rows.push(EncodedSyncRow {
                        table_id: tid,
                        part_bytes,
                        pk_bytes,
                        tuple_bytes,
                    });
                }
            }
        }

        let mut pax_bytes = Vec::with_capacity(64 + catalog_json.len() + cold_rows.len() * 64);
        pax_bytes.extend_from_slice(&LIVE_SYNC_PAX_MAGIC);
        pax_bytes.extend_from_slice(&raft_term.to_le_bytes());
        pax_bytes.extend_from_slice(&base_lsn.0.to_le_bytes());
        pax_bytes.extend_from_slice(&(namespaces.len() as u32).to_le_bytes());
        pax_bytes.extend_from_slice(&(catalog_json.len() as u32).to_le_bytes());
        pax_bytes.extend_from_slice(&(cold_rows.len() as u32).to_le_bytes());
        for (ns_id, name) in &namespaces {
            pax_bytes.extend_from_slice(&ns_id.to_le_bytes());
            pax_bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
            pax_bytes.extend_from_slice(name.as_bytes());
        }
        pax_bytes.extend_from_slice(&catalog_json);
        for row in &cold_rows {
            push_sync_row(&mut pax_bytes, row);
        }

        let mut seqs: Vec<(u32, u16, i64)> = self
            .bigserial_counters
            .iter()
            .map(|(&(tid, col), lease)| (tid.0, col, lease.next_val))
            .collect();
        seqs.sort_unstable();

        let mut hot_bytes = Vec::with_capacity(16 + hot_rows.len() * 64 + seqs.len() * 14);
        hot_bytes.extend_from_slice(&LIVE_SYNC_HOT_MAGIC);
        hot_bytes.extend_from_slice(&(hot_rows.len() as u32).to_le_bytes());
        hot_bytes.extend_from_slice(&(seqs.len() as u32).to_le_bytes());
        for row in &hot_rows {
            push_sync_row(&mut hot_bytes, row);
        }
        for (tid, col, val) in &seqs {
            hot_bytes.extend_from_slice(&tid.to_le_bytes());
            hot_bytes.extend_from_slice(&col.to_le_bytes());
            hot_bytes.extend_from_slice(&val.to_le_bytes());
        }

        Ok((pax_bytes, hot_bytes))
    }

    pub fn install_live_sync_snapshot(
        &mut self,
        pax_bytes: &[u8],
        hot_bytes: &[u8],
        wal_deltas: &[(Lsn, &[u8])],
    ) -> Result<(u64, usize)> {
        if pax_bytes.len() < 32 || pax_bytes[..4] != LIVE_SYNC_PAX_MAGIC {
            return Err(ZenonError::Corruption("invalid live sync PAX header".into()));
        }
        if hot_bytes.len() < 12 || hot_bytes[..4] != LIVE_SYNC_HOT_MAGIC {
            return Err(ZenonError::Corruption("invalid live sync HOT header".into()));
        }

        let mut cur = 4usize;
        let raft_term = read_u64(pax_bytes, &mut cur)?;
        let _base_lsn = read_u64(pax_bytes, &mut cur)?;
        let ns_count = read_u32(pax_bytes, &mut cur)? as usize;
        let cat_len = read_u32(pax_bytes, &mut cur)? as usize;
        let cold_count = read_u32(pax_bytes, &mut cur)? as usize;

        if ns_count
            .checked_mul(6)
            .and_then(|v| v.checked_add(cat_len))
            .and_then(|v| v.checked_add(cold_count.checked_mul(MIN_SYNC_ROW_LEN)?))
            .is_none_or(|need| need > pax_bytes.len().saturating_sub(cur))
        {
            return Err(ZenonError::Corruption(
                "live sync PAX header counts exceed payload".into(),
            ));
        }

        for _ in 0..ns_count {
            let ns_id = read_u32(pax_bytes, &mut cur)?;
            let name_len = read_u16(pax_bytes, &mut cur)? as usize;
            let name_raw = read_bytes(pax_bytes, &mut cur, name_len, "truncated ns name")?;
            let name = std::str::from_utf8(name_raw)
                .map_err(|_| ZenonError::Corruption("invalid UTF-8 ns name".into()))?;
            if self.ns_mgr.registry.get_by_id(ns_id).is_none() {
                self.create_namespace(name, Some(ns_id), NamespaceQuota::default())?;
            }
        }

        let cat_raw = read_bytes(pax_bytes, &mut cur, cat_len, "truncated catalog payload")?;
        let persisted: PersistedCatalog = serde_json::from_slice(cat_raw)
            .map_err(|e| ZenonError::Corruption(format!("invalid live sync catalog: {e}")))?;

        self.catalog.next_table_id = self.catalog.next_table_id.max(persisted.next_table_id);
        self.catalog.next_index_id = self.catalog.next_index_id.max(persisted.next_index_id);
        self.catalog.next_box_id = self.catalog.next_box_id.max(persisted.next_box_id);
        self.catalog.next_box_rule_id = self
            .catalog
            .next_box_rule_id
            .max(persisted.next_box_rule_id);
        for schema in persisted.tables {
            let tid = schema.id;
            if self.tx_mgr.table(tid).is_none() {
                self.tx_mgr.create_table(schema.clone())?;
            }
            if !self.catalog.by_id.contains_key(&tid) {
                self.catalog.insert_table(schema);
            }
        }
        for b in persisted.boxes {
            if !self.catalog.boxes.contains_key(&b.id) {
                self.box_store.create_box(b.clone())?;
                self.catalog.insert_box(b);
            }
        }
        for r in persisted.box_rules {
            if !self.catalog.box_rules.iter().any(|x| x.id == r.id) {
                self.catalog.box_rules.push(r);
            }
        }
        self.persist_catalog()?;

        let mut all_rows = Vec::with_capacity(cold_count);
        for _ in 0..cold_count {
            all_rows.push(read_sync_row(pax_bytes, &mut cur)?);
        }

        let mut hcur = 4usize;
        let hot_count = read_u32(hot_bytes, &mut hcur)? as usize;
        let seq_count = read_u32(hot_bytes, &mut hcur)? as usize;
        if hot_count
            .checked_mul(MIN_SYNC_ROW_LEN)
            .and_then(|v| v.checked_add(seq_count.checked_mul(14)?))
            .is_none_or(|need| need > hot_bytes.len().saturating_sub(hcur))
        {
            return Err(ZenonError::Corruption(
                "live sync HOT header counts exceed payload".into(),
            ));
        }
        all_rows.reserve(hot_count);
        for _ in 0..hot_count {
            all_rows.push(read_sync_row(hot_bytes, &mut hcur)?);
        }

        let mut rows_installed = 0usize;
        if !all_rows.is_empty() {
            let tx_id = self.tx_mgr.begin_tx();
            let stage_res: Result<()> = (|| {
                for r in &all_rows {
                    let Some(schema) = self.catalog.by_id.get(&r.table_id).cloned() else {
                        continue;
                    };
                    let row = decode_tuple(&schema, &r.tuple_bytes)?;
                    self.tx_mgr.tx_put_replicated(
                        tx_id,
                        r.table_id,
                        r.part_bytes.clone(),
                        r.pk_bytes.clone(),
                        row,
                        r.tuple_bytes.clone(),
                    )?;
                    self.mark_tx_dirty(tx_id, r.table_id, r.pk_bytes.clone());
                    rows_installed += 1;
                }
                Ok(())
            })();
            if let Err(e) = stage_res {
                self.abort_tx(tx_id);
                return Err(e);
            }
            let _ = self.commit_staged_tx_deferred(tx_id)?;
        }

        for _ in 0..seq_count {
            let tid = TableId(read_u32(hot_bytes, &mut hcur)?);
            let col = read_u16(hot_bytes, &mut hcur)?;
            let val = read_u64(hot_bytes, &mut hcur)? as i64;
            self.sync_bigserial_max(tid, col, val);
        }

        for (_, payload) in wal_deltas {
            match decode_replicated_entry(payload)? {
                ReplicatedEntry::Ddl { ns_id, sql, .. } => {
                    let mut local_tx = None;
                    let _ = self.execute_sql_statement_deferred(
                        NamespaceId(ns_id),
                        &mut local_tx,
                        &sql,
                        &[],
                    )?;
                }
                ReplicatedEntry::RowBatch {
                    ns_id,
                    row_ops,
                    box_ops,
                    idempotency,
                    ..
                } => {
                    rows_installed += row_ops.len();
                    let _ =
                        self.apply_replicated_batch(NamespaceId(ns_id), &row_ops, &box_ops)?;
                    if let Some((ph, seq, rows)) = idempotency {
                        self.record_idempotent(ph, seq, rows);
                    }
                }
            }
        }

        self.flush_wal_group_commit_with_sync(true)?;
        Ok((raft_term, rows_installed))
    }
}

#[cfg(test)]
mod tests {
    use zenon_wal::{LinuxPosixEnv, WalConfig};

    use super::*;
    use crate::state::replication::encode_replicated_entry;

    #[test]
    fn live_sync_snapshot_export_and_install() {
        let base = std::env::temp_dir().join(format!(
            "zenon_live_sync_test_{}",
            std::process::id()
        ));
        let dir_src = base.join("src");
        let dir_dst = base.join("dst");
        let _ = std::fs::remove_dir_all(&base);
        let mut src = ZenonEngine::open_with_pax(
            LinuxPosixEnv::new(101).unwrap(),
            &dir_src,
            WalConfig::default(),
        )
        .unwrap();
        let mut dst = ZenonEngine::open_with_pax(
            LinuxPosixEnv::new(102).unwrap(),
            &dir_dst,
            WalConfig::default(),
        )
        .unwrap();

        src.execute_sql_statement(&mut None, "CREATE TABLE items (id INT PRIMARY KEY, v TEXT)", &[])
            .unwrap();
        for i in 1..=20 {
            src.execute_sql_statement(
                &mut None,
                &format!("INSERT INTO items VALUES ({i}, 'cold-{i}')"),
                &[],
            )
            .unwrap();
        }
        let _ = src.seal_and_checkpoint_pax(Some(1)).unwrap();
        for i in 21..=30 {
            src.execute_sql_statement(
                &mut None,
                &format!("INSERT INTO items VALUES ({i}, 'hot-{i}')"),
                &[],
            )
            .unwrap();
        }

        let (pax_bytes, hot_bytes) = src.export_live_sync_snapshot(7, Lsn(50)).unwrap();

        let tx_id = src.tx_manager_mut().begin_tx();
        let mut tx_opt = Some(tx_id);
        src.execute_sql_statement_deferred(
            NamespaceId::DEFAULT,
            &mut tx_opt,
            "INSERT INTO items VALUES (31, 'delta-31')",
            &[],
        )
        .unwrap();
        let batch = src.export_tx_for_raft(tx_id).unwrap();
        src.commit_staged_tx_deferred(tx_id).unwrap();
        let delta_payload = encode_replicated_entry(&ReplicatedEntry::RowBatch {
            commit_ts: tx_id,
            ns_id: NamespaceId::DEFAULT.0,
            row_ops: batch.row_ops,
            box_ops: batch.box_ops,
            idempotency: None,
        });

        let (term, installed) = dst
            .install_live_sync_snapshot(&pax_bytes, &hot_bytes, &[(Lsn(51), &delta_payload)])
            .unwrap();
        assert_eq!(term, 7);
        assert_eq!(installed, 31);

        let res = dst
            .execute_sql_statement(&mut None, "SELECT COUNT(*) FROM items", &[])
            .unwrap();
        assert_eq!(res.rows[0][0], zenon_core::Value::Int64(31));
        let row31 = dst
            .execute_sql_statement(&mut None, "SELECT v FROM items WHERE id = 31", &[])
            .unwrap();
        assert_eq!(row31.rows[0][0], zenon_core::Value::Text("delta-31".into()));

        let _ = src.close();
        let _ = dst.close();
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Forged PAX/HOT live-sync header counts exceeding payload size must be rejected before allocation.
    #[test]
    fn install_oom_count_rejected() {
        let base = std::env::temp_dir().join(format!("zenon_livesync_oom_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let mut dst = ZenonEngine::open_with_pax(
            LinuxPosixEnv::new(103).unwrap(),
            base.join("dst"),
            WalConfig::default(),
        )
        .unwrap();

        let mut forged_pax = vec![0u8; 32];
        forged_pax[..4].copy_from_slice(&LIVE_SYNC_PAX_MAGIC);
        forged_pax[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut valid_hot = vec![0u8; 12];
        valid_hot[..4].copy_from_slice(&LIVE_SYNC_HOT_MAGIC);

        assert!(matches!(
            dst.install_live_sync_snapshot(&forged_pax, &valid_hot, &[]),
            Err(ZenonError::Corruption(_))
        ));

        let _ = dst.close();
        let _ = std::fs::remove_dir_all(&base);
    }
}
