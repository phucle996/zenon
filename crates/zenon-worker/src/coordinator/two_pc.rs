use std::path::PathBuf;

use hashbrown::{HashMap, HashSet};
use zenon_core::{
    IndexId, Lsn, RaftTerm, Result, StorageEnv, TableId, TableSchema, TabletId, TxId, ZenonError,
};
use zenon_storage::{ColdPaxTablet, Tablet, decode_wal_delete_payload, decode_wal_put_payload};
use zenon_wal::{CoreWal, WalConfig, WalRecord, WalRecordKind};

use crate::tx_table::{ParticipantKey, TxState};

use super::{
    CommitPlan, DecodedWalIntent, DecodedWalStage, IntentMessage, PreparedIntent, StagedTxContext,
    TxManager, wal_tablet_id,
};

impl<E: StorageEnv> TxManager<E> {
    pub fn recover(
        env: E,
        wal_dir: impl Into<PathBuf>,
        wal_cfg: WalConfig,
        schemas: Vec<TableSchema>,
    ) -> Result<Self> {
        Self::recover_with_pax(env, wal_dir, wal_cfg, schemas, Lsn(0), Vec::new())
    }

    pub fn recover_with_pax(
        env: E,
        wal_dir: impl Into<PathBuf>,
        wal_cfg: WalConfig,
        schemas: Vec<TableSchema>,
        pax_checkpoint_lsn: Lsn,
        pax_tablets: Vec<(TableId, ColdPaxTablet)>,
    ) -> Result<Self> {
        let wall_ms = env.wall_unix_us() / 1_000;
        let (wal, records) = CoreWal::recover(env, wal_dir, wal_cfg)?;
        let mut mgr = Self::from_wal(wal, wall_ms);

        for schema in schemas {
            mgr.create_table(schema)?;
        }

        let mut pax_by_table: HashMap<TableId, Vec<ColdPaxTablet>> = HashMap::new();
        for (table_id, cold) in pax_tablets {
            pax_by_table.entry(table_id).or_default().push(cold);
        }
        let mut restored_tablets: HashSet<(TableId, TabletId)> = HashSet::new();
        let mut restored_tables: HashSet<TableId> = HashSet::new();
        for (table_id, tablets) in pax_by_table {
            if let Some(store) = mgr.tables.get_mut(&table_id) {
                for cold in &tablets {
                    for page in &cold.pages {
                        for &tx in &page.row_tx_ids {
                            mgr.hlc.advance_to(tx);
                            mgr.tx_table.commit(tx, tx);
                        }
                    }
                }
                let installed = store.install_cold_pax_tablets(tablets, pax_checkpoint_lsn);
                if installed.len() == store.tablet_count() {
                    restored_tables.insert(table_id);
                }
                for tid in installed {
                    restored_tablets.insert((table_id, tid));
                }
            }
        }

        let mut intents_by_tx: HashMap<TxId, Vec<(Lsn, DecodedWalIntent)>> = HashMap::new();
        let mut stages_by_tx: HashMap<TxId, DecodedWalStage> = HashMap::new();
        let mut aborted_txs: HashSet<TxId> = HashSet::new();

        for rec in &records {
            mgr.hlc.advance_to(rec.tx_id);
            match rec.kind {
                WalRecordKind::TxPrepare => {
                    let intent = decode_wal_intent_payload(&rec.payload)?;
                    mgr.hlc.advance_to(intent.commit_ts);
                    intents_by_tx
                        .entry(rec.tx_id)
                        .or_default()
                        .push((rec.tablet_lsn, intent));
                }
                WalRecordKind::TxStage => {
                    let stage = decode_wal_stage_payload(&rec.payload)?;
                    mgr.hlc.advance_to(stage.commit_ts);
                    stages_by_tx.insert(rec.tx_id, stage);
                }
                WalRecordKind::TxAbort => {
                    aborted_txs.insert(rec.tx_id);
                }
                WalRecordKind::BoxPush | WalRecordKind::BoxAck => {
                    mgr.recovered_box_records.push(rec.clone());
                }
                _ => {}
            }
        }

        let mut committed_2pc: HashSet<TxId> = HashSet::new();
        for (&tx_id, stage) in &stages_by_tx {
            if aborted_txs.contains(&tx_id) {
                continue;
            }
            let Some(tx_intents) = intents_by_tx.get(&tx_id) else {
                continue;
            };
            let present: HashSet<(&TableId, &Option<IndexId>, &[u8])> = tx_intents
                .iter()
                .filter(|(_, i)| i.commit_ts == stage.commit_ts)
                .map(|(_, i)| (&i.table_id, &i.index_id, i.key.as_slice()))
                .collect();
            let all_present = stage
                .participants
                .iter()
                .all(|p| present.contains(&(&p.table_id, &p.index_id, p.key.as_slice())));
            if all_present {
                committed_2pc.insert(tx_id);
            }
        }

        for rec in &records {
            match rec.kind {
                WalRecordKind::Put => {
                    let put = decode_wal_put_payload(&rec.payload)?;
                    if let Some(store) = mgr.tables.get_mut(&put.table_id) {
                        let skip = pax_checkpoint_lsn.0 > 0
                            && rec.tablet_lsn <= pax_checkpoint_lsn
                            && (restored_tables.contains(&put.table_id)
                                || restored_tablets.contains(&(
                                    put.table_id,
                                    store.route_tablet(put.partition_key, put.pk_bytes),
                                )));
                        if skip {
                            mgr.hlc.advance_to(rec.tx_id);
                            continue;
                        }
                        let tid = store.put(
                            put.partition_key,
                            put.pk_bytes.to_vec(),
                            put.tuple_bytes.to_vec(),
                            rec.tx_id,
                        )?;
                        if let Some(t) = store.tablet_mut(tid) {
                            t.last_lsn = t.last_lsn.max(rec.tablet_lsn);
                            t.raft_term = t.raft_term.max(rec.raft_term);
                        }
                        let _ = store.check_and_split(tid);
                        mgr.hlc.advance_to(rec.tx_id);
                        mgr.tx_table.commit(rec.tx_id, rec.tx_id);
                    }
                }
                WalRecordKind::Delete => {
                    let del = decode_wal_delete_payload(&rec.payload)?;
                    if let Some(store) = mgr.tables.get_mut(&del.table_id) {
                        let skip = pax_checkpoint_lsn.0 > 0
                            && rec.tablet_lsn <= pax_checkpoint_lsn
                            && (restored_tables.contains(&del.table_id)
                                || restored_tablets.contains(&(
                                    del.table_id,
                                    store.route_tablet(del.partition_key, del.pk_bytes),
                                )));
                        if skip {
                            mgr.hlc.advance_to(rec.tx_id);
                            continue;
                        }
                        let (tid, _) = store.delete(del.partition_key, del.pk_bytes, rec.tx_id)?;
                        if let Some(t) = store.tablet_mut(tid) {
                            t.last_lsn = t.last_lsn.max(rec.tablet_lsn);
                            t.raft_term = t.raft_term.max(rec.raft_term);
                        }
                        mgr.hlc.advance_to(rec.tx_id);
                        mgr.tx_table.commit(rec.tx_id, rec.tx_id);
                    }
                }
                WalRecordKind::TxStage => {
                    if !committed_2pc.contains(&rec.tx_id) {
                        continue;
                    }
                    let Some(stage) = stages_by_tx.get(&rec.tx_id) else {
                        continue;
                    };
                    let commit_ts = stage.commit_ts;
                    if let Some(tx_intents) = intents_by_tx.get(&rec.tx_id) {
                        for (lsn, intent) in tx_intents {
                            if intent.commit_ts != commit_ts {
                                continue;
                            }
                            match intent.index_id {
                                None => {
                                    if let Some(store) = mgr.tables.get_mut(&intent.table_id) {
                                        let skip = pax_checkpoint_lsn.0 > 0
                                            && rec.tablet_lsn <= pax_checkpoint_lsn
                                            && (restored_tables.contains(&intent.table_id)
                                                || restored_tablets.contains(&(
                                                    intent.table_id,
                                                    store.route_tablet(
                                                        &intent.part_bytes,
                                                        &intent.key,
                                                    ),
                                                )));
                                        if skip {
                                            continue;
                                        }
                                        let tid = match &intent.value {
                                            Some(val) => store.put(
                                                &intent.part_bytes,
                                                intent.key.clone(),
                                                val.clone(),
                                                commit_ts,
                                            )?,
                                            None => {
                                                store
                                                    .delete(
                                                        &intent.part_bytes,
                                                        &intent.key,
                                                        commit_ts,
                                                    )?
                                                    .0
                                            }
                                        };
                                        if let Some(t) = store.tablet_mut(tid) {
                                            t.last_lsn = t.last_lsn.max(*lsn);
                                        }
                                        let _ = store.check_and_split(tid);
                                    }
                                }
                                Some(idx_id) => {
                                    if let Some(idx_store) = mgr.global_indexes.get_mut(&idx_id) {
                                        let tid = match &intent.value {
                                            Some(val) => idx_store.put(
                                                &intent.part_bytes,
                                                intent.key.clone(),
                                                val.clone(),
                                                commit_ts,
                                            )?,
                                            None => {
                                                idx_store
                                                    .delete(
                                                        &intent.part_bytes,
                                                        &intent.key,
                                                        commit_ts,
                                                    )?
                                                    .0
                                            }
                                        };
                                        if let Some(t) = idx_store.tablet_mut(tid) {
                                            t.last_lsn = t.last_lsn.max(*lsn);
                                        }
                                        let _ = idx_store.check_and_split(tid);
                                    }
                                }
                            }
                        }
                    }
                    mgr.hlc.advance_to(rec.tx_id);
                    mgr.hlc.advance_to(commit_ts);
                    mgr.tx_table.commit(rec.tx_id, commit_ts);
                }
                _ => {}
            }
        }

        mgr.rebuild_local_indexes()?;
        Ok(mgr)
    }

    pub fn stage_tx(&mut self, tx_id: TxId) -> Result<TxId> {
        self.ensure_tx_pending(tx_id)?;
        let ws = self.write_sets.remove(&tx_id).unwrap_or_default();
        if ws.ops.is_empty() {
            let commit_ts = self.hlc.next_ts(self.wal.env().wall_unix_us() / 1_000);
            self.tx_table.commit(tx_id, commit_ts);
            return Ok(commit_ts);
        }

        let plan = match self.validate_and_plan_commit(tx_id, &ws) {
            Ok(p) => p,
            Err(e) => {
                self.tx_table.abort(tx_id);
                return Err(e);
            }
        };

        let commit_ts = self.hlc.next_ts(self.wal.env().wall_unix_us() / 1_000);
        self.execute_stage_2pc(tx_id, commit_ts, plan, true)
    }

    pub fn resolve_staged_tx(&mut self, tx_id: TxId) -> Result<TxId> {
        let Some(ctx) = self.staged_contexts.remove(&tx_id) else {
            if let Some(TxState::Committed(ts)) = self.tx_table.status(tx_id) {
                return Ok(*ts);
            }
            return Err(ZenonError::NotFound(format!(
                "staged tx {} not found",
                tx_id.0
            )));
        };

        let commit_ts = ctx.commit_ts;
        self.tx_table.commit(tx_id, commit_ts);

        for (p, lsn) in &ctx.participant_lsns {
            match p.index_id {
                None => {
                    if let Some(store) = self.tables.get_mut(&p.table_id)
                        && let Some(tablet) = store.tablet_mut(p.tablet_id)
                    {
                        resolve_tablet_intent_commit(tablet, &p.key, commit_ts)?;
                        tablet.last_lsn = tablet.last_lsn.max(*lsn);
                    }
                }
                Some(idx_id) => {
                    if let Some(idx_store) = self.global_indexes.get_mut(&idx_id)
                        && let Some(tablet) = idx_store.tablet_mut(p.tablet_id)
                    {
                        resolve_tablet_intent_commit(tablet, &p.key, commit_ts)?;
                        tablet.last_lsn = tablet.last_lsn.max(*lsn);
                    }
                }
            }
        }

        self.apply_local_index_ops(&ctx.local_index_ops, commit_ts)?;
        self.apply_rollup_deltas(&ctx.base_deltas);

        for (table_id, tablet_id) in ctx.touched_tablets {
            if let Some(store) = self.tables.get_mut(&table_id) {
                let _ = store.check_and_split(tablet_id);
            }
        }

        self.parallel_2pc_commits += 1;
        Ok(commit_ts)
    }

    pub fn abort_tx(&mut self, tx_id: TxId) -> Result<()> {
        self.write_sets.remove(&tx_id);

        if let Some(ctx) = self.staged_contexts.remove(&tx_id) {
            for p in &ctx.participants {
                self.rollback_participant_intent(p, ctx.commit_ts, tx_id)?;
            }
            if let Some(first) = ctx.participants.first() {
                let rec = WalRecord {
                    kind: WalRecordKind::TxAbort,
                    tablet_id: wal_tablet_id(first.table_id, first.index_id, first.tablet_id),
                    raft_term: RaftTerm(0),
                    tablet_lsn: Lsn(0),
                    tx_id,
                    payload: Vec::new(),
                };
                self.wal.append_record(&rec);
                self.wal.flush_group_commit(true)?;
            }
        } else if let Some(TxState::Staging {
            commit_ts,
            participants,
        }) = self.tx_table.status(tx_id).cloned()
        {
            for p in &participants {
                self.rollback_participant_intent(p, commit_ts, tx_id)?;
            }
        }

        self.tx_table.abort(tx_id);
        Ok(())
    }

    pub(super) fn execute_stage_2pc(
        &mut self,
        tx_id: TxId,
        commit_ts: TxId,
        plan: CommitPlan,
        sync_wal: bool,
    ) -> Result<TxId> {
        let mut prepared: Vec<PreparedIntent> =
            Vec::with_capacity(plan.base_ops.len() + plan.global_index_ops.len());

        for op in plan.base_ops {
            let raft_term = self
                .tables
                .get(&op.table_id)
                .and_then(|s| s.tablet(op.tablet_id))
                .map_or(RaftTerm(0), |t| t.raft_term);
            prepared.push(PreparedIntent {
                participant: ParticipantKey {
                    table_id: op.table_id,
                    index_id: None,
                    tablet_id: op.tablet_id,
                    key: op.pk_bytes,
                },
                part_bytes: op.part_bytes,
                value: op.tuple_bytes,
                raft_term,
            });
        }

        for gop in plan.global_index_ops {
            let raft_term = self
                .global_indexes
                .get(&gop.index_id)
                .and_then(|s| s.tablet(gop.tablet_id))
                .map_or(RaftTerm(0), |t| t.raft_term);
            prepared.push(PreparedIntent {
                participant: ParticipantKey {
                    table_id: gop.table_id,
                    index_id: Some(gop.index_id),
                    tablet_id: gop.tablet_id,
                    key: gop.key,
                },
                part_bytes: gop.part_bytes,
                value: gop.tuple_bytes,
                raft_term,
            });
        }

        let channel_count = self.intent_channels.len();
        let mut applied_intents: Vec<ParticipantKey> = Vec::with_capacity(prepared.len());

        for item in &prepared {
            let msg = IntentMessage {
                table_id: item.participant.table_id,
                index_id: item.participant.index_id,
                tablet_id: item.participant.tablet_id,
                key: item.participant.key.clone(),
                value: item.value.clone(),
                commit_ts,
            };
            let ch = (item.participant.tablet_id.0 as usize) % channel_count;
            if let Err(returned) = self.intent_channels[ch].try_push(msg) {
                if let Err(e) = self.drain_intent_channel(ch, &mut applied_intents) {
                    self.rollback_applied_intents(&applied_intents, commit_ts, tx_id);
                    self.tx_table.abort(tx_id);
                    return Err(e);
                }
                let _ = self.intent_channels[ch].try_push(returned);
            }
        }

        for ch in 0..channel_count {
            if let Err(e) = self.drain_intent_channel(ch, &mut applied_intents) {
                self.rollback_applied_intents(&applied_intents, commit_ts, tx_id);
                self.tx_table.abort(tx_id);
                return Err(e);
            }
        }

        let participants: Vec<ParticipantKey> =
            prepared.iter().map(|p| p.participant.clone()).collect();
        self.tx_table.stage(tx_id, commit_ts, participants.clone());

        let mut participant_lsns = Vec::with_capacity(prepared.len());
        for item in &prepared {
            let payload = encode_wal_intent_payload(
                &item.participant,
                commit_ts,
                &item.part_bytes,
                item.value.as_deref(),
            );
            let rec = WalRecord {
                kind: WalRecordKind::TxPrepare,
                tablet_id: wal_tablet_id(
                    item.participant.table_id,
                    item.participant.index_id,
                    item.participant.tablet_id,
                ),
                raft_term: item.raft_term,
                tablet_lsn: Lsn(0),
                tx_id,
                payload,
            };
            let lsn = self.wal.append_record(&rec);
            participant_lsns.push((item.participant.clone(), lsn));
        }

        let coord_first = &prepared[0];
        let stage_rec = WalRecord {
            kind: WalRecordKind::TxStage,
            tablet_id: wal_tablet_id(
                coord_first.participant.table_id,
                coord_first.participant.index_id,
                coord_first.participant.tablet_id,
            ),
            raft_term: coord_first.raft_term,
            tablet_lsn: Lsn(0),
            tx_id,
            payload: encode_wal_stage_payload(commit_ts, &participants),
        };
        self.wal.append_record(&stage_rec);

        if sync_wal && let Err(e) = self.wal.flush_group_commit(true) {
            self.rollback_applied_intents(&applied_intents, commit_ts, tx_id);
            self.tx_table.abort(tx_id);
            return Err(e);
        }

        self.staged_contexts.insert(
            tx_id,
            StagedTxContext {
                commit_ts,
                participants,
                participant_lsns,
                base_deltas: plan.base_deltas,
                local_index_ops: plan.local_index_ops,
                touched_tablets: plan.touched_base_tablets.into_iter().collect(),
            },
        );
        Ok(commit_ts)
    }

    fn drain_intent_channel(&mut self, ch: usize, applied: &mut Vec<ParticipantKey>) -> Result<()> {
        while let Some(msg) = self.intent_channels[ch].try_pop() {
            let p = ParticipantKey {
                table_id: msg.table_id,
                index_id: msg.index_id,
                tablet_id: msg.tablet_id,
                key: msg.key.clone(),
            };
            match msg.index_id {
                None => {
                    let store = self
                        .tables
                        .get_mut(&msg.table_id)
                        .ok_or_else(|| ZenonError::NotFound(format!("table {}", msg.table_id.0)))?;
                    let tablet = store.tablet_mut(msg.tablet_id).ok_or_else(|| {
                        ZenonError::NotFound(format!("tablet {}", msg.tablet_id.0))
                    })?;
                    write_tablet_intent(tablet, msg.key, msg.value, msg.commit_ts)?;
                }
                Some(idx_id) => {
                    let idx_store = self.global_indexes.get_mut(&idx_id).ok_or_else(|| {
                        ZenonError::NotFound(format!("global index {}", idx_id.0))
                    })?;
                    let tablet = idx_store.tablet_mut(msg.tablet_id).ok_or_else(|| {
                        ZenonError::NotFound(format!("index tablet {}", msg.tablet_id.0))
                    })?;
                    write_tablet_intent(tablet, msg.key, msg.value, msg.commit_ts)?;
                }
            }
            applied.push(p);
        }
        Ok(())
    }

    fn rollback_applied_intents(
        &mut self,
        applied: &[ParticipantKey],
        commit_ts: TxId,
        tx_id: TxId,
    ) {
        for ch in &self.intent_channels {
            while ch.try_pop().is_some() {}
        }
        for p in applied {
            let _ = self.rollback_participant_intent(p, commit_ts, tx_id);
        }
    }

    fn rollback_participant_intent(
        &mut self,
        p: &ParticipantKey,
        commit_ts: TxId,
        tx_id: TxId,
    ) -> Result<()> {
        match p.index_id {
            None => {
                if let Some(store) = self.tables.get_mut(&p.table_id)
                    && let Some(tablet) = store.tablet_mut(p.tablet_id)
                {
                    resolve_tablet_intent_abort(tablet, &p.key, commit_ts, tx_id)?;
                }
            }
            Some(idx_id) => {
                if let Some(idx_store) = self.global_indexes.get_mut(&idx_id)
                    && let Some(tablet) = idx_store.tablet_mut(p.tablet_id)
                {
                    resolve_tablet_intent_abort(tablet, &p.key, commit_ts, tx_id)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn all_participants_staged(
        &self,
        intent_tx: TxId,
        commit_ts: TxId,
        participants: &[ParticipantKey],
    ) -> bool {
        for p in participants {
            let tablet = match p.index_id {
                None => self
                    .tables
                    .get(&p.table_id)
                    .and_then(|s| s.tablet(p.tablet_id)),
                Some(idx_id) => self
                    .global_indexes
                    .get(&idx_id)
                    .and_then(|s| s.tablet(p.tablet_id)),
            };
            let Some(tablet) = tablet else {
                return false;
            };
            let matched = [&tablet.hot, &tablet.delta.overlay]
                .into_iter()
                .any(|tree| {
                    tree.get_raw(&p.key).is_some_and(|(m, _)| {
                        m.intent_tx == intent_tx
                            || m.intent_tx == commit_ts
                            || (!m.has_intent() && m.tx_id == commit_ts)
                    })
                });
            if !matched {
                return false;
            }
        }
        true
    }
}

fn write_tablet_intent(
    tablet: &mut Tablet,
    key: Vec<u8>,
    value: Option<Vec<u8>>,
    commit_ts: TxId,
) -> Result<()> {
    let in_cold = tablet
        .cold
        .as_ref()
        .is_some_and(|c| c.find_row_by_key(&key).is_some());
    if in_cold {
        tablet
            .delta
            .overlay
            .write_intent(&key, value.as_deref(), commit_ts, &mut tablet.undo)
    } else {
        tablet
            .hot
            .write_intent(&key, value.as_deref(), commit_ts, &mut tablet.undo)
    }
}

fn resolve_tablet_intent_commit(tablet: &mut Tablet, key: &[u8], commit_ts: TxId) -> Result<()> {
    if let Some((_, _, global_idx)) = tablet.cold.as_ref().and_then(|c| c.find_row_by_key(key))
        && tablet.delta.overlay.resolve_intent_commit(key, commit_ts)?
    {
        tablet.delta.mark_deleted(global_idx);
        return Ok(());
    }
    let _ = tablet.hot.resolve_intent_commit(key, commit_ts)?;
    Ok(())
}

fn resolve_tablet_intent_abort(
    tablet: &mut Tablet,
    key: &[u8],
    commit_ts: TxId,
    tx_id: TxId,
) -> Result<()> {
    if !tablet
        .hot
        .resolve_intent_abort(key, commit_ts, &tablet.undo)?
    {
        let _ = tablet.hot.resolve_intent_abort(key, tx_id, &tablet.undo)?;
    }
    if !tablet
        .delta
        .overlay
        .resolve_intent_abort(key, commit_ts, &tablet.undo)?
    {
        let _ = tablet
            .delta
            .overlay
            .resolve_intent_abort(key, tx_id, &tablet.undo)?;
    }
    Ok(())
}

pub(crate) fn encode_wal_intent_payload(
    p: &ParticipantKey,
    commit_ts: TxId,
    part_bytes: &[u8],
    value: Option<&[u8]>,
) -> Vec<u8> {
    let val_len = value.map_or(0, |v| v.len());
    let mut out = Vec::with_capacity(38 + part_bytes.len() + p.key.len() + val_len);
    out.extend_from_slice(&p.table_id.0.to_le_bytes());
    match p.index_id {
        Some(idx) => {
            out.push(1);
            out.extend_from_slice(&idx.0.to_le_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&0u32.to_le_bytes());
        }
    }
    out.extend_from_slice(&p.tablet_id.0.to_le_bytes());
    out.extend_from_slice(&commit_ts.0.to_le_bytes());
    out.push(u8::from(value.is_some()));
    out.extend_from_slice(&(part_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&(p.key.len() as u32).to_le_bytes());
    out.extend_from_slice(&(val_len as u32).to_le_bytes());
    out.extend_from_slice(part_bytes);
    out.extend_from_slice(&p.key);
    if let Some(v) = value {
        out.extend_from_slice(v);
    }
    out
}

fn decode_wal_intent_payload(src: &[u8]) -> Result<DecodedWalIntent> {
    if src.len() < 38 {
        return Err(ZenonError::Corruption(
            "truncated wal intent payload".into(),
        ));
    }
    let table_id = TableId(u32::from_le_bytes(src[0..4].try_into().unwrap()));
    let has_index = src[4] != 0;
    let raw_idx = u32::from_le_bytes(src[5..9].try_into().unwrap());
    let index_id = has_index.then_some(IndexId(raw_idx));
    let _tablet_id = TabletId(u64::from_le_bytes(src[9..17].try_into().unwrap()));
    let commit_ts = TxId(u64::from_le_bytes(src[17..25].try_into().unwrap()));
    let is_put = src[25] != 0;
    let part_len = u32::from_le_bytes(src[26..30].try_into().unwrap()) as usize;
    let key_len = u32::from_le_bytes(src[30..34].try_into().unwrap()) as usize;
    let val_len = u32::from_le_bytes(src[34..38].try_into().unwrap()) as usize;

    let part_end = 38usize
        .checked_add(part_len)
        .ok_or_else(|| ZenonError::Corruption("wal intent part_len overflow".into()))?;
    let key_end = part_end
        .checked_add(key_len)
        .ok_or_else(|| ZenonError::Corruption("wal intent key_len overflow".into()))?;
    let val_end = key_end
        .checked_add(val_len)
        .ok_or_else(|| ZenonError::Corruption("wal intent val_len overflow".into()))?;
    if val_end != src.len() {
        return Err(ZenonError::Corruption("wal intent length mismatch".into()));
    }

    let part_bytes = src[38..part_end].to_vec();
    let key = src[part_end..key_end].to_vec();
    let value = if is_put {
        Some(src[key_end..val_end].to_vec())
    } else {
        None
    };

    Ok(DecodedWalIntent {
        table_id,
        index_id,
        commit_ts,
        part_bytes,
        key,
        value,
    })
}

fn encode_wal_stage_payload(commit_ts: TxId, participants: &[ParticipantKey]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + participants.len() * 32);
    out.extend_from_slice(&commit_ts.0.to_le_bytes());
    out.extend_from_slice(&(participants.len() as u32).to_le_bytes());
    for p in participants {
        out.extend_from_slice(&p.table_id.0.to_le_bytes());
        match p.index_id {
            Some(idx) => {
                out.push(1);
                out.extend_from_slice(&idx.0.to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        out.extend_from_slice(&p.tablet_id.0.to_le_bytes());
        out.extend_from_slice(&(p.key.len() as u32).to_le_bytes());
        out.extend_from_slice(&p.key);
    }
    out
}

fn decode_wal_stage_payload(src: &[u8]) -> Result<DecodedWalStage> {
    if src.len() < 12 {
        return Err(ZenonError::Corruption("truncated wal stage payload".into()));
    }
    let commit_ts = TxId(u64::from_le_bytes(src[0..8].try_into().unwrap()));
    let count = u32::from_le_bytes(src[8..12].try_into().unwrap()) as usize;
    let mut pos = 12usize;
    let mut participants = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 21 > src.len() {
            return Err(ZenonError::Corruption(
                "truncated wal stage participant".into(),
            ));
        }
        let table_id = TableId(u32::from_le_bytes(src[pos..pos + 4].try_into().unwrap()));
        let has_index = src[pos + 4] != 0;
        let raw_idx = u32::from_le_bytes(src[pos + 5..pos + 9].try_into().unwrap());
        let index_id = has_index.then_some(IndexId(raw_idx));
        let tablet_id = TabletId(u64::from_le_bytes(
            src[pos + 9..pos + 17].try_into().unwrap(),
        ));
        let key_len = u32::from_le_bytes(src[pos + 17..pos + 21].try_into().unwrap()) as usize;
        pos += 21;
        let end = pos
            .checked_add(key_len)
            .ok_or_else(|| ZenonError::Corruption("wal stage key_len overflow".into()))?;
        if end > src.len() {
            return Err(ZenonError::Corruption("truncated wal stage key".into()));
        }
        participants.push(ParticipantKey {
            table_id,
            index_id,
            tablet_id,
            key: src[pos..end].to_vec(),
        });
        pos = end;
    }
    if pos != src.len() {
        return Err(ZenonError::Corruption("wal stage trailing bytes".into()));
    }
    Ok(DecodedWalStage {
        commit_ts,
        participants,
    })
}
