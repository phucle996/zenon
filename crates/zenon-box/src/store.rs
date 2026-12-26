use std::collections::VecDeque;
use std::fs;
use std::path::Path;

use hashbrown::{HashMap, HashSet};
use zenon_core::{
    BoxId, BoxMode, BoxOpKind, BoxRuleAction, BoxRuleDef, BoxRuleTrigger, BoxSchema, Lsn,
    NamespaceId, ProducerId, Result, TableId, ZenonError, fast_hash_bytes_asm,
};

use crate::persist::{
    BoxDiskMeta, BoxWalPush, box_dir, read_box_meta, read_segment_file, remove_box_dir,
    seg_file_path, unlink_segment, write_box_meta, write_segment_file,
};
use crate::slab::{BOX_RECORD_HEADER_SIZE, BoxRecordOwned, BoxSlab};

#[derive(Debug, Clone, Copy)]
struct BoxClaim {
    owner: ProducerId,
    deadline_ns: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct BoxStats {
    pub live_records: u64,
    pub claimed_records: u64,
    pub slab_count: usize,
    pub total_bytes: u64,
    pub next_seq: u64,
}

pub struct BoxPushInput<'a> {
    pub seq: u64,
    pub created_ms: u64,
    pub source_table: TableId,
    pub op: BoxOpKind,
    pub key: &'a [u8],
    pub payload: &'a [u8],
}

struct BoxInstance {
    schema: BoxSchema,
    slabs: VecDeque<BoxSlab>,
    next_seq: u64,
    checkpoint_lsn: Lsn,
    last_lsn: Lsn,
    total_bytes: u64,
    claims: HashMap<u64, BoxClaim>,
}

impl BoxInstance {
    fn new(schema: BoxSchema) -> Self {
        Self {
            schema,
            slabs: VecDeque::new(),
            next_seq: 1,
            checkpoint_lsn: Lsn(0),
            last_lsn: Lsn(0),
            total_bytes: 0,
            claims: HashMap::new(),
        }
    }

    #[inline(always)]
    fn maybe_reclaim_head_slabs(&mut self, data_dir: Option<&Path>, now_ms: u64) {
        let Some(front) = self.slabs.front() else {
            return;
        };
        let needs = front.live_count == 0
            || (self.schema.ttl_ms > 0
                && front.max_created_ms > 0
                && now_ms.saturating_sub(front.max_created_ms) >= self.schema.ttl_ms)
            || (self.schema.mode == BoxMode::Ring
                && self.schema.max_bytes > 0
                && self.total_bytes > self.schema.max_bytes
                && self.slabs.len() > 1);
        if needs {
            self.reclaim_head_slabs(data_dir, now_ms);
        }
    }

    #[cold]
    #[inline(never)]
    fn reclaim_head_slabs(&mut self, data_dir: Option<&Path>, now_ms: u64) {
        while let Some(front) = self.slabs.front() {
            let empty_live = front.live_count == 0;
            let ttl_expired = self.schema.ttl_ms > 0
                && front.max_created_ms > 0
                && now_ms.saturating_sub(front.max_created_ms) >= self.schema.ttl_ms;
            let hold_for_dedup_ttl = self.schema.dedup && self.schema.ttl_ms > 0 && !ttl_expired;
            let should_drop = match self.schema.mode {
                BoxMode::Queue | BoxMode::Ring => {
                    (empty_live && !hold_for_dedup_ttl) || ttl_expired
                }
                BoxMode::Ttl => ttl_expired,
            };
            if !should_drop {
                break;
            }
            if let Some(dropped) = self.slabs.pop_front() {
                self.on_slab_dropped(dropped, data_dir);
            }
        }
        if self.schema.mode == BoxMode::Ring && self.schema.max_bytes > 0 {
            while self.total_bytes > self.schema.max_bytes && self.slabs.len() > 1 {
                if let Some(dropped) = self.slabs.pop_front() {
                    self.on_slab_dropped(dropped, data_dir);
                }
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn on_slab_dropped(&mut self, slab: BoxSlab, data_dir: Option<&Path>) {
        self.total_bytes = self.total_bytes.saturating_sub(slab.data.len() as u64);
        if slab.first_seq > 0 {
            self.claims
                .retain(|&seq, _| seq < slab.first_seq || seq > slab.last_seq);
        }
        if let Some(seg_seq) = slab.disk_seg_seq
            && let Some(dir) = data_dir
        {
            unlink_segment(dir, self.schema.ns_id, self.schema.id, seg_seq);
        }
    }

    #[cold]
    #[inline(never)]
    fn push_new_slab(&mut self, min_cap: usize) {
        self.slabs
            .push_back(BoxSlab::new(self.schema.dedup, min_cap));
    }

    fn contains_dedup(&self, key: &[u8]) -> bool {
        if !self.schema.dedup || key.is_empty() {
            return false;
        }
        let h = fast_hash_bytes_asm(key);
        self.slabs.iter().any(|s| s.contains_dedup_key(h, key))
    }

    fn append_raw(&mut self, input: BoxPushInput<'_>, lsn: Lsn, data_dir: Option<&Path>) {
        if input.seq >= self.next_seq {
            self.next_seq = input.seq.saturating_add(1);
        }
        self.last_lsn = self.last_lsn.max(lsn);
        let need_new = self
            .slabs
            .back()
            .is_none_or(|s| !s.can_fit(input.key.len(), input.payload.len()));
        if need_new {
            let min_cap = BOX_RECORD_HEADER_SIZE + input.key.len() + input.payload.len();
            self.push_new_slab(min_cap);
        }
        let rec_bytes = (BOX_RECORD_HEADER_SIZE + input.key.len() + input.payload.len()) as u64;
        if let Some(tail) = self.slabs.back_mut() {
            tail.append(
                input.seq,
                input.created_ms,
                input.source_table,
                input.op,
                input.key,
                input.payload,
            );
            self.total_bytes = self.total_bytes.saturating_add(rec_bytes);
        }
        self.maybe_reclaim_head_slabs(data_dir, input.created_ms);
    }

    fn ack_seq(&mut self, seq: u64, lsn: Lsn, data_dir: Option<&Path>, now_ms: u64) -> bool {
        self.claims.remove(&seq);
        self.last_lsn = self.last_lsn.max(lsn);
        for slab in &mut self.slabs {
            if let Some(slot) = slab.find_slot_by_seq(seq) {
                let changed = slab.mark_acked(slot);
                self.maybe_reclaim_head_slabs(data_dir, now_ms);
                return changed;
            }
        }
        false
    }

    fn stats(&self) -> BoxStats {
        let live_records: u64 = self.slabs.iter().map(|s| u64::from(s.live_count)).sum();
        BoxStats {
            live_records,
            claimed_records: self.claims.len() as u64,
            slab_count: self.slabs.len(),
            total_bytes: self.total_bytes,
            next_seq: self.next_seq,
        }
    }
}

#[derive(Default)]
pub struct BoxStore {
    boxes: HashMap<BoxId, BoxInstance>,
}

impl BoxStore {
    pub fn new() -> Self {
        Self {
            boxes: HashMap::new(),
        }
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.boxes.is_empty()
    }

    pub fn create_box(&mut self, schema: BoxSchema) {
        self.boxes.insert(schema.id, BoxInstance::new(schema));
    }

    pub fn drop_box(&mut self, box_id: BoxId, data_dir: Option<&Path>) -> bool {
        if let Some(inst) = self.boxes.remove(&box_id) {
            if let Some(dir) = data_dir {
                remove_box_dir(dir, inst.schema.ns_id, box_id);
            }
            true
        } else {
            false
        }
    }

    pub fn schema(&self, box_id: BoxId) -> Option<&BoxSchema> {
        self.boxes.get(&box_id).map(|b| &b.schema)
    }

    pub fn schemas(&self) -> impl Iterator<Item = &BoxSchema> {
        self.boxes.values().map(|b| &b.schema)
    }

    pub fn stats(&self, box_id: BoxId) -> Option<BoxStats> {
        self.boxes.get(&box_id).map(BoxInstance::stats)
    }

    pub fn alloc_seq(&mut self, box_id: BoxId) -> Result<u64> {
        let inst = self
            .boxes
            .get_mut(&box_id)
            .ok_or_else(|| ZenonError::NotFound(format!("box {} not found", box_id.0)))?;
        let seq = inst.next_seq;
        inst.next_seq = seq.saturating_add(1);
        Ok(seq)
    }

    pub fn check_dedup(&mut self, box_id: BoxId, key: &[u8], now_ms: u64) -> Result<bool> {
        let inst = self
            .boxes
            .get_mut(&box_id)
            .ok_or_else(|| ZenonError::NotFound(format!("box {} not found", box_id.0)))?;
        inst.maybe_reclaim_head_slabs(None, now_ms);
        Ok(inst.contains_dedup(key))
    }

    pub fn push_committed(
        &mut self,
        box_id: BoxId,
        input: BoxPushInput<'_>,
        lsn: Lsn,
        data_dir: Option<&Path>,
    ) -> Result<bool> {
        let inst = self
            .boxes
            .get_mut(&box_id)
            .ok_or_else(|| ZenonError::NotFound(format!("box {} not found", box_id.0)))?;
        if input.key.len() > u16::MAX as usize {
            return Err(ZenonError::InvalidArg("box key exceeds u16::MAX".into()));
        }
        inst.maybe_reclaim_head_slabs(data_dir, input.created_ms);
        if inst.contains_dedup(input.key) {
            return Ok(false);
        }
        inst.append_raw(input, lsn, data_dir);
        Ok(true)
    }

    pub fn claim(
        &mut self,
        box_id: BoxId,
        owner: ProducerId,
        limit: usize,
        lease_ms: u64,
        now_ns: u64,
        now_ms: u64,
    ) -> Result<Vec<BoxRecordOwned>> {
        let inst = self
            .boxes
            .get_mut(&box_id)
            .ok_or_else(|| ZenonError::NotFound(format!("box {} not found", box_id.0)))?;
        inst.maybe_reclaim_head_slabs(None, now_ms);
        if !inst.claims.is_empty() {
            inst.claims.retain(|_, c| c.deadline_ns > now_ns);
        }
        if limit == 0 {
            return Ok(Vec::new());
        }
        let deadline_ns = now_ns.saturating_add(lease_ms.max(1).saturating_mul(1_000_000));
        let mut out = Vec::with_capacity(limit.min(64));
        for slab in &inst.slabs {
            if slab.live_count == 0 {
                continue;
            }
            let total_slots = slab.record_count();
            for (word_idx, &acked_word) in slab.acked_bits.iter().enumerate() {
                let mut live_bits = !acked_word;
                let base = word_idx << 6;
                while live_bits != 0 {
                    let slot = base + live_bits.trailing_zeros() as usize;
                    if slot >= total_slots {
                        break;
                    }
                    live_bits &= live_bits - 1;
                    let Some(seq) = slab.read_seq(slot) else {
                        continue;
                    };
                    if inst.claims.contains_key(&seq) {
                        continue;
                    }
                    let Some(rec) = slab.read_owned(slot) else {
                        continue;
                    };
                    inst.claims.insert(seq, BoxClaim { owner, deadline_ns });
                    out.push(rec);
                    if out.len() >= limit {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn ack(
        &mut self,
        box_id: BoxId,
        seq: u64,
        lsn: Lsn,
        data_dir: Option<&Path>,
        now_ms: u64,
    ) -> Result<bool> {
        let inst = self
            .boxes
            .get_mut(&box_id)
            .ok_or_else(|| ZenonError::NotFound(format!("box {} not found", box_id.0)))?;
        Ok(inst.ack_seq(seq, lsn, data_dir, now_ms))
    }

    pub fn nack(&mut self, box_id: BoxId, seq: u64, owner: ProducerId) -> bool {
        let Some(inst) = self.boxes.get_mut(&box_id) else {
            return false;
        };
        if inst.claims.get(&seq).is_some_and(|c| c.owner == owner) {
            inst.claims.remove(&seq);
            true
        } else {
            false
        }
    }

    pub fn peek(
        &mut self,
        box_id: BoxId,
        limit: usize,
        now_ms: u64,
    ) -> Result<Vec<BoxRecordOwned>> {
        let inst = self
            .boxes
            .get_mut(&box_id)
            .ok_or_else(|| ZenonError::NotFound(format!("box {} not found", box_id.0)))?;
        inst.maybe_reclaim_head_slabs(None, now_ms);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(limit.min(64));
        for slab in &inst.slabs {
            if slab.live_count == 0 {
                continue;
            }
            let total_slots = slab.record_count();
            for (word_idx, &acked_word) in slab.acked_bits.iter().enumerate() {
                let mut live_bits = !acked_word;
                let base = word_idx << 6;
                while live_bits != 0 {
                    let slot = base + live_bits.trailing_zeros() as usize;
                    if slot >= total_slots {
                        break;
                    }
                    live_bits &= live_bits - 1;
                    if let Some(rec) = slab.read_owned(slot) {
                        out.push(rec);
                        if out.len() >= limit {
                            return Ok(out);
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    pub fn release_claims_for_producer(
        &mut self,
        ns_id: NamespaceId,
        producer: ProducerId,
    ) -> Vec<BoxId> {
        let mut freed = Vec::new();
        for (&box_id, inst) in &mut self.boxes {
            if inst.schema.ns_id != ns_id || inst.claims.is_empty() {
                continue;
            }
            let before = inst.claims.len();
            inst.claims.retain(|_, c| c.owner != producer);
            if inst.claims.len() < before {
                freed.push(box_id);
            }
        }
        freed
    }

    pub fn sweep_expired(
        &mut self,
        now_ns: u64,
        now_ms: u64,
        data_dir: Option<&Path>,
    ) -> Vec<BoxId> {
        let mut awakened = Vec::new();
        for (&box_id, inst) in &mut self.boxes {
            let before = inst.claims.len();
            inst.claims.retain(|_, c| c.deadline_ns > now_ns);
            if inst.claims.len() < before {
                awakened.push(box_id);
            }
            inst.reclaim_head_slabs(data_dir, now_ms);
        }
        awakened
    }

    pub fn checkpoint_all(
        &mut self,
        data_dir: &Path,
        checkpoint_lsn: Lsn,
        now_ms: u64,
    ) -> Result<Vec<(BoxId, Lsn)>> {
        let mut checkpoints = Vec::with_capacity(self.boxes.len());
        for (&box_id, inst) in &mut self.boxes {
            inst.reclaim_head_slabs(Some(data_dir), now_ms);
            let dir = box_dir(data_dir, inst.schema.ns_id, box_id);
            fs::create_dir_all(&dir)?;

            let mut seg_seqs = Vec::with_capacity(inst.slabs.len());
            for slab in &mut inst.slabs {
                if slab.live_count == 0 {
                    continue;
                }
                if slab.dirty || slab.disk_seg_seq != Some(slab.first_seq) {
                    write_segment_file(&dir, slab)?;
                    slab.disk_seg_seq = Some(slab.first_seq);
                    slab.dirty = false;
                }
                seg_seqs.push(slab.first_seq);
            }
            let eff_lsn = checkpoint_lsn.max(inst.last_lsn);
            write_box_meta(
                &dir,
                &BoxDiskMeta {
                    checkpoint_lsn: eff_lsn,
                    next_seq: inst.next_seq,
                    seg_seqs,
                },
            )?;
            inst.checkpoint_lsn = eff_lsn;
            checkpoints.push((box_id, eff_lsn));
        }
        Ok(checkpoints)
    }

    pub fn load_from_disk(&mut self, data_dir: &Path, schemas: &[BoxSchema]) -> Result<()> {
        for schema in schemas {
            let mut inst = BoxInstance::new(schema.clone());
            let dir = box_dir(data_dir, schema.ns_id, schema.id);
            if let Some(meta) = read_box_meta(&dir)? {
                inst.checkpoint_lsn = meta.checkpoint_lsn;
                inst.last_lsn = meta.checkpoint_lsn;
                inst.next_seq = meta.next_seq.max(1);
                for seg_seq in meta.seg_seqs {
                    let path = seg_file_path(&dir, seg_seq);
                    if path.is_file() {
                        let slab = read_segment_file(&path, seg_seq, schema.dedup)?;
                        inst.total_bytes = inst.total_bytes.saturating_add(slab.data.len() as u64);
                        inst.slabs.push_back(slab);
                    }
                }
            }
            self.boxes.insert(schema.id, inst);
        }
        Ok(())
    }

    pub fn replay_wal_push(&mut self, rec: &BoxWalPush, lsn: Lsn) {
        let Some(inst) = self.boxes.get_mut(&rec.box_id) else {
            return;
        };
        if lsn <= inst.checkpoint_lsn && inst.checkpoint_lsn.0 > 0 {
            return;
        }
        if inst
            .slabs
            .iter()
            .any(|s| s.find_slot_by_seq(rec.seq).is_some())
        {
            return;
        }
        inst.append_raw(
            BoxPushInput {
                seq: rec.seq,
                created_ms: rec.created_ms,
                source_table: rec.source_table,
                op: rec.op,
                key: &rec.key,
                payload: &rec.payload,
            },
            lsn,
            None,
        );
    }

    pub fn replay_wal_ack(&mut self, box_id: BoxId, seq: u64, lsn: Lsn, data_dir: Option<&Path>) {
        let Some(inst) = self.boxes.get_mut(&box_id) else {
            return;
        };
        if lsn <= inst.checkpoint_lsn && inst.checkpoint_lsn.0 > 0 {
            return;
        }
        inst.ack_seq(seq, lsn, data_dir, 0);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum DagNode {
    Table(TableId),
    Box(BoxId),
}

pub fn validate_rule_no_cycle(existing: &[BoxRuleDef], candidate: &BoxRuleDef) -> Result<()> {
    let mut adj: HashMap<DagNode, Vec<DagNode>> = HashMap::new();
    for rule in existing.iter().chain(std::iter::once(candidate)) {
        if rule.ns_id != candidate.ns_id {
            continue;
        }
        let src = match rule.trigger {
            BoxRuleTrigger::TableWrite { table_id, .. } => DagNode::Table(table_id),
            BoxRuleTrigger::BoxPush { box_id } => DagNode::Box(box_id),
        };
        let dst = match rule.action {
            BoxRuleAction::PushIntoBox { box_id, .. } => DagNode::Box(box_id),
            BoxRuleAction::ApplyIntoTable { table_id, .. } => DagNode::Table(table_id),
        };
        adj.entry(src).or_default().push(dst);
    }

    let start = match candidate.trigger {
        BoxRuleTrigger::TableWrite { table_id, .. } => DagNode::Table(table_id),
        BoxRuleTrigger::BoxPush { box_id } => DagNode::Box(box_id),
    };
    let target = match candidate.action {
        BoxRuleAction::PushIntoBox { box_id, .. } => DagNode::Box(box_id),
        BoxRuleAction::ApplyIntoTable { table_id, .. } => DagNode::Table(table_id),
    };
    if start == target {
        return Err(ZenonError::InvalidArg(
            "box rule cycle detected: self-loop".into(),
        ));
    }

    let mut stack = vec![target];
    let mut visited = HashSet::new();
    while let Some(cur) = stack.pop() {
        if cur == start {
            return Err(ZenonError::InvalidArg(
                "box rule cycle detected across table/box graph".into(),
            ));
        }
        if !visited.insert(cur) {
            continue;
        }
        if let Some(nexts) = adj.get(&cur) {
            for &n in nexts {
                stack.push(n);
            }
        }
    }
    Ok(())
}

