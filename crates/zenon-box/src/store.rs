use std::collections::VecDeque;
use std::fs;
use std::path::Path;

use zenon_core::{
    BoxId, Lsn, NamespaceId, ProducerId, Result, TableId, ZenonError, fast_hash_bytes_asm,
};

use crate::claim::{ClaimTable, ClaimTarget};
use crate::persist::{
    BoxDiskMeta, BoxWalPush, box_dir, read_box_meta, read_segment_body_bytes, read_segment_file,
    remove_box_dir, seg_file_path, unlink_segments_batch, write_box_meta, write_segment_file,
};
use crate::schema::{BoxOpKind, BoxSchema, DEFAULT_NS_BOX_RAM_BYTES};
use crate::slab::{
    BOX_RECORD_HEADER_SIZE, BoxRecordOwned, BoxSlab, retention_window_ms,
};

#[derive(Debug, Clone, Copy, Default)]
pub struct BoxStats {
    pub live_records: u64,
    pub claimed_records: u64,
    pub slab_count: usize,
    pub evicted_slabs: usize,
    pub resident_bytes: u64,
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

#[derive(Debug, Clone, Copy)]
pub struct BoxClaimReq {
    pub box_id: BoxId,
    pub owner: ProducerId,
    pub limit: usize,
    pub lease_ms: u64,
    pub now_ns: u64,
    pub now_ms: u64,
}

struct BoxState {
    slabs: VecDeque<BoxSlab>,
    claims: ClaimTable,
    next_seq: u64,
    checkpoint_lsn: Lsn,
    last_lsn: Lsn,
    resident_bytes: u64,
    total_bytes: u64,
    retention_ms: u64,
    window_ms: u64,
    max_ram_bytes: u64,
    id: BoxId,
    ns_id: NamespaceId,
    dedup: bool,
    schema: Box<BoxSchema>,
}

impl BoxState {
    fn new(schema: BoxSchema) -> Result<Self> {
        if schema.retention_ms == 0 {
            return Err(ZenonError::InvalidArg(
                "box retention_ms must be > 0".into(),
            ));
        }
        if schema.max_ram_bytes == 0 {
            return Err(ZenonError::InvalidArg(
                "box max_ram_bytes must be > 0".into(),
            ));
        }
        let id = schema.id;
        let ns_id = schema.ns_id;
        let dedup = schema.dedup;
        let retention_ms = schema.retention_ms;
        let window_ms = retention_window_ms(retention_ms);
        let max_ram_bytes = schema.max_ram_bytes;
        Ok(Self {
            slabs: VecDeque::new(),
            claims: ClaimTable::new(),
            next_seq: 1,
            checkpoint_lsn: Lsn(0),
            last_lsn: Lsn(0),
            resident_bytes: 0,
            total_bytes: 0,
            retention_ms,
            window_ms,
            max_ram_bytes,
            id,
            ns_id,
            dedup,
            schema: Box::new(schema),
        })
    }

    #[inline(always)]
    fn find_slab_idx_by_seq(&self, seq: u64) -> Option<usize> {
        let idx = self.slabs.partition_point(|s| s.last_seq < seq);
        let slab = self.slabs.get(idx)?;
        if slab.first_seq > 0 && seq >= slab.first_seq && seq <= slab.last_seq {
            Some(idx)
        } else {
            None
        }
    }

    #[inline(always)]
    fn clear_claim_bit(&mut self, target: ClaimTarget) {
        if let Some(idx) = self.find_slab_idx_by_seq(target.slab_first_seq)
            && let Some(slab) = self.slabs.get_mut(idx)
        {
            slab.clear_claimed(target.slot as usize);
        }
    }

    #[cold]
    #[inline(never)]
    fn expire_claims(&mut self, now_ns: u64) -> bool {
        let claims = &mut self.claims;
        let slabs = &mut self.slabs;
        claims.drain_expired(now_ns, |_seq, target| {
            let idx = slabs.partition_point(|s| s.last_seq < target.slab_first_seq);
            if let Some(slab) = slabs.get_mut(idx)
                && slab.first_seq == target.slab_first_seq
            {
                slab.clear_claimed(target.slot as usize);
            }
        })
    }

    #[inline(always)]
    fn maybe_reclaim_expired(&mut self, data_dir: Option<&Path>, now_ms: u64) {
        let Some(front) = self.slabs.front() else {
            return;
        };
        if now_ms >= front.expires_ms {
            self.reclaim_expired_slabs(data_dir, now_ms);
        }
    }

    #[cold]
    #[inline(never)]
    fn reclaim_expired_slabs(&mut self, data_dir: Option<&Path>, now_ms: u64) {
        let mut unlinked_segs: Vec<(u64, u64)> = Vec::new();
        while let Some(front) = self.slabs.front() {
            if now_ms < front.expires_ms {
                break;
            }
            if let Some(dropped) = self.slabs.pop_front() {
                self.on_slab_dropped(dropped, &mut unlinked_segs);
            }
        }
        if !unlinked_segs.is_empty()
            && let Some(dir) = data_dir
        {
            unlink_segments_batch(dir, self.ns_id, self.id, &unlinked_segs);
        }
    }

    #[cold]
    #[inline(never)]
    fn on_slab_dropped(&mut self, slab: BoxSlab, unlinked_segs: &mut Vec<(u64, u64)>) {
        self.total_bytes = self.total_bytes.saturating_sub(u64::from(slab.data_bytes));
        self.resident_bytes = self.resident_bytes.saturating_sub(slab.resident_bytes());
        if slab.first_seq > 0 {
            self.claims.drop_seq_range(slab.first_seq, slab.last_seq);
        }
        if let Some(seg) = slab.disk_seg {
            unlinked_segs.push(seg);
        }
    }

    #[cold]
    #[inline(never)]
    fn reload_slab_body(&mut self, slab_idx: usize, data_dir: Option<&Path>) -> Result<bool> {
        let Some(slab) = self.slabs.get(slab_idx) else {
            return Ok(false);
        };
        if !slab.evicted {
            return Ok(false);
        }
        let Some(dir_root) = data_dir else {
            return Err(ZenonError::Corruption(
                "cannot reload evicted box slab without data_dir".into(),
            ));
        };
        let Some((bucket, first_seq)) = slab.disk_seg else {
            return Err(ZenonError::Corruption(
                "evicted box slab missing disk segment pointer".into(),
            ));
        };
        let path = seg_file_path(&box_dir(dir_root, self.ns_id, self.id), bucket, first_seq);
        let body = read_segment_body_bytes(&path, bucket)?;
        let dedup_enabled = self.dedup;
        if let Some(slab_mut) = self.slabs.get_mut(slab_idx) {
            let loaded_bytes = slab_mut.reload_body(body, dedup_enabled);
            self.resident_bytes = self.resident_bytes.saturating_add(loaded_bytes);
            return Ok(true);
        }
        Ok(false)
    }

    #[cold]
    #[inline(never)]
    fn evict_cold_slabs(
        &mut self,
        data_dir: &Path,
        target_resident_bytes: u64,
        keep_tail: bool,
    ) -> Result<u64> {
        if self.resident_bytes <= target_resident_bytes || self.slabs.is_empty() {
            return Ok(0);
        }
        let limit_idx = if keep_tail {
            self.slabs.len().saturating_sub(1)
        } else {
            self.slabs.len()
        };
        if limit_idx == 0 {
            return Ok(0);
        }
        let dir = box_dir(data_dir, self.ns_id, self.id);
        let mut dir_ready = false;
        let mut freed_total = 0u64;

        for prefer_empty_live in [true, false] {
            for idx in 0..limit_idx {
                if self.resident_bytes <= target_resident_bytes {
                    return Ok(freed_total);
                }
                let Some(slab) = self.slabs.get_mut(idx) else {
                    break;
                };
                if slab.evicted || slab.record_count == 0 {
                    continue;
                }
                if prefer_empty_live && slab.live_count > 0 {
                    continue;
                }
                let expected = (slab.time_bucket, slab.first_seq);
                if slab.dirty || slab.disk_seg != Some(expected) {
                    if !dir_ready {
                        fs::create_dir_all(&dir)?;
                        dir_ready = true;
                    }
                    write_segment_file(&dir, slab)?;
                    slab.disk_seg = Some(expected);
                    slab.dirty = false;
                }
                let freed = slab.evict_body();
                self.resident_bytes = self.resident_bytes.saturating_sub(freed);
                freed_total = freed_total.saturating_add(freed);
            }
        }
        Ok(freed_total)
    }

    #[cold]
    #[inline(never)]
    fn push_new_slab(&mut self, min_cap: usize, created_ms: u64) {
        let raw_bucket = created_ms.checked_div(self.window_ms).unwrap_or(0);
        let bucket = self
            .slabs
            .back()
            .map_or(raw_bucket, |prev| raw_bucket.max(prev.time_bucket));
        let end_ms = bucket.saturating_add(1).saturating_mul(self.window_ms);
        self.slabs.push_back(BoxSlab::new(
            self.dedup,
            min_cap,
            bucket,
            end_ms,
            self.retention_ms,
        ));
    }

    fn contains_dedup(&mut self, key: &[u8], data_dir: Option<&Path>) -> Result<(bool, bool)> {
        if !self.dedup || key.is_empty() {
            return Ok((false, false));
        }
        let h = fast_hash_bytes_asm(key);
        let mut reloaded_any = false;
        let len = self.slabs.len();
        for idx in 0..len {
            let (may_match, is_evicted) = match self.slabs.get(idx) {
                Some(s) => (s.may_contain_dedup_bloom(h), s.evicted),
                None => continue,
            };
            if !may_match {
                continue;
            }
            if is_evicted {
                reloaded_any |= self.reload_slab_body(idx, data_dir)?;
            }
            if self
                .slabs
                .get(idx)
                .is_some_and(|s| s.contains_dedup_key(h, key))
            {
                return Ok((true, reloaded_any));
            }
        }
        Ok((false, reloaded_any))
    }

    fn append_raw(&mut self, input: BoxPushInput<'_>, lsn: Lsn, data_dir: Option<&Path>) {
        if input.seq >= self.next_seq {
            self.next_seq = input.seq.saturating_add(1);
        }
        if lsn > self.last_lsn {
            self.last_lsn = lsn;
        }
        let need_new = self
            .slabs
            .back()
            .is_none_or(|s| !s.can_fit(input.key.len(), input.payload.len(), input.created_ms));
        if need_new {
            let min_cap = BOX_RECORD_HEADER_SIZE + input.key.len() + input.payload.len();
            self.push_new_slab(min_cap, input.created_ms);
        }
        let rec_bytes = (BOX_RECORD_HEADER_SIZE + input.key.len() + input.payload.len()) as u64;
        if let Some(tail) = self.slabs.back_mut() {
            let before_res = tail.resident_bytes();
            tail.append(
                input.seq,
                input.created_ms,
                input.source_table,
                input.op,
                input.key,
                input.payload,
            );
            let after_res = tail.resident_bytes();
            self.resident_bytes = self
                .resident_bytes
                .saturating_add(after_res.saturating_sub(before_res));
            self.total_bytes = self.total_bytes.saturating_add(rec_bytes);
        }
        self.maybe_reclaim_expired(data_dir, input.created_ms);
    }

    fn ack_seq(&mut self, seq: u64, lsn: Lsn, data_dir: Option<&Path>, now_ms: u64) -> bool {
        let claimed_target = self.claims.remove_by_seq(seq);
        if lsn > self.last_lsn {
            self.last_lsn = lsn;
        }
        if let Some(target) = claimed_target {
            if let Some(idx) = self.find_slab_idx_by_seq(target.slab_first_seq)
                && let Some(slab) = self.slabs.get_mut(idx)
            {
                let changed = slab.mark_acked(target.slot as usize);
                self.maybe_reclaim_expired(data_dir, now_ms);
                return changed;
            }
            return false;
        }
        let Some(idx) = self.find_slab_idx_by_seq(seq) else {
            return false;
        };
        if self.slabs.get(idx).is_some_and(|s| s.evicted)
            && self.reload_slab_body(idx, data_dir).is_err()
        {
            return false;
        }
        let changed = if let Some(slab) = self.slabs.get_mut(idx)
            && let Some(slot) = slab.find_slot_by_seq(seq)
        {
            slab.mark_acked(slot)
        } else {
            false
        };
        if changed {
            self.maybe_reclaim_expired(data_dir, now_ms);
        }
        changed
    }

    fn stats(&self) -> BoxStats {
        let mut live_records = 0u64;
        let mut evicted_slabs = 0usize;
        for s in &self.slabs {
            live_records += u64::from(s.live_count);
            if s.evicted {
                evicted_slabs += 1;
            }
        }
        BoxStats {
            live_records,
            claimed_records: self.claims.len() as u64,
            slab_count: self.slabs.len(),
            evicted_slabs,
            resident_bytes: self.resident_bytes,
            total_bytes: self.total_bytes,
            next_seq: self.next_seq,
        }
    }
}

pub struct BoxStore {
    ids: Vec<BoxId>,
    states: Vec<BoxState>,
    ns_ram_budget: u64,
}

impl Default for BoxStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BoxStore {
    pub fn new() -> Self {
        Self {
            ids: Vec::new(),
            states: Vec::new(),
            ns_ram_budget: DEFAULT_NS_BOX_RAM_BYTES,
        }
    }

    #[inline]
    pub fn set_ns_ram_budget(&mut self, bytes: u64) {
        self.ns_ram_budget = bytes.max(BOX_RECORD_HEADER_SIZE as u64);
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    #[inline(always)]
    fn find_idx(&self, box_id: BoxId) -> Option<usize> {
        self.ids.binary_search(&box_id).ok()
    }

    #[inline(always)]
    fn state(&self, box_id: BoxId) -> Option<&BoxState> {
        let idx = self.find_idx(box_id)?;
        self.states.get(idx)
    }

    #[inline(always)]
    fn state_mut(&mut self, box_id: BoxId) -> Option<&mut BoxState> {
        let idx = self.find_idx(box_id)?;
        self.states.get_mut(idx)
    }

    fn upsert_state(&mut self, state: BoxState) {
        let id = state.id;
        match self.ids.binary_search(&id) {
            Ok(idx) => {
                if let Some(slot) = self.states.get_mut(idx) {
                    *slot = state;
                }
            }
            Err(ins) => {
                self.ids.insert(ins, id);
                self.states.insert(ins, state);
            }
        }
    }

    #[inline]
    fn ns_resident_bytes(&self, ns_id: NamespaceId) -> u64 {
        let mut total = 0u64;
        for s in &self.states {
            if s.ns_id == ns_id {
                total = total.saturating_add(s.resident_bytes);
            }
        }
        total
    }

    #[inline(always)]
    fn maybe_enforce_ram_budget(
        &mut self,
        ns_id: NamespaceId,
        hot_box_id: BoxId,
        data_dir: Option<&Path>,
    ) -> Result<()> {
        let Some(dir) = data_dir else {
            return Ok(());
        };
        let box_over = self
            .state(hot_box_id)
            .is_some_and(|s| s.resident_bytes > s.max_ram_bytes);
        let ns_over = self.ns_resident_bytes(ns_id) > self.ns_ram_budget;
        if box_over || ns_over {
            self.enforce_ram_budget_cold(ns_id, hot_box_id, dir)?;
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn enforce_ram_budget_cold(
        &mut self,
        ns_id: NamespaceId,
        hot_box_id: BoxId,
        data_dir: &Path,
    ) -> Result<()> {
        if let Some(state) = self.state_mut(hot_box_id)
            && state.resident_bytes > state.max_ram_bytes
        {
            let cap = state.max_ram_bytes;
            state.evict_cold_slabs(data_dir, cap, true)?;
        }
        let budget = self.ns_ram_budget;
        let mut ns_res = self.ns_resident_bytes(ns_id);
        if ns_res <= budget {
            return Ok(());
        }
        for state in &mut self.states {
            if state.ns_id != ns_id || state.id == hot_box_id || state.resident_bytes == 0 {
                continue;
            }
            let excess = ns_res.saturating_sub(budget);
            let target = state.resident_bytes.saturating_sub(excess);
            let freed = state.evict_cold_slabs(data_dir, target, false)?;
            ns_res = ns_res.saturating_sub(freed);
            if ns_res <= budget {
                return Ok(());
            }
        }
        if ns_res > budget
            && let Some(state) = self.state_mut(hot_box_id)
        {
            let excess = ns_res.saturating_sub(budget);
            let target = state.resident_bytes.saturating_sub(excess);
            state.evict_cold_slabs(data_dir, target, true)?;
        }
        Ok(())
    }

    pub fn create_box(&mut self, schema: BoxSchema) -> Result<()> {
        let state = BoxState::new(schema)?;
        self.upsert_state(state);
        Ok(())
    }

    pub fn drop_box(&mut self, box_id: BoxId, data_dir: Option<&Path>) -> bool {
        let Some(idx) = self.find_idx(box_id) else {
            return false;
        };
        self.ids.remove(idx);
        let state = self.states.remove(idx);
        if let Some(dir) = data_dir {
            remove_box_dir(dir, state.ns_id, box_id);
        }
        true
    }

    pub fn schema(&self, box_id: BoxId) -> Option<&BoxSchema> {
        self.state(box_id).map(|b| b.schema.as_ref())
    }

    pub fn schemas(&self) -> impl Iterator<Item = &BoxSchema> {
        self.states.iter().map(|b| b.schema.as_ref())
    }

    pub fn stats(&self, box_id: BoxId) -> Option<BoxStats> {
        self.state(box_id).map(BoxState::stats)
    }

    pub fn alloc_seq(&mut self, box_id: BoxId) -> Result<u64> {
        let state = self
            .state_mut(box_id)
            .ok_or_else(|| box_not_found(box_id))?;
        let seq = state.next_seq;
        state.next_seq = seq.saturating_add(1);
        Ok(seq)
    }

    pub fn check_dedup(
        &mut self,
        box_id: BoxId,
        key: &[u8],
        now_ms: u64,
        data_dir: Option<&Path>,
    ) -> Result<bool> {
        let (ns_id, found, reloaded) = {
            let state = self
                .state_mut(box_id)
                .ok_or_else(|| box_not_found(box_id))?;
            state.maybe_reclaim_expired(data_dir, now_ms);
            let (found, reloaded) = state.contains_dedup(key, data_dir)?;
            (state.ns_id, found, reloaded)
        };
        if reloaded {
            self.maybe_enforce_ram_budget(ns_id, box_id, data_dir)?;
        }
        Ok(found)
    }

    pub fn push_committed(
        &mut self,
        box_id: BoxId,
        input: BoxPushInput<'_>,
        lsn: Lsn,
        data_dir: Option<&Path>,
    ) -> Result<bool> {
        if input.key.len() > u16::MAX as usize {
            return Err(box_key_too_large());
        }
        let (ns_id, inserted, reloaded) = {
            let state = self
                .state_mut(box_id)
                .ok_or_else(|| box_not_found(box_id))?;
            state.maybe_reclaim_expired(data_dir, input.created_ms);
            let (dup, reloaded) = state.contains_dedup(input.key, data_dir)?;
            if dup {
                (state.ns_id, false, reloaded)
            } else {
                state.append_raw(input, lsn, data_dir);
                (state.ns_id, true, reloaded)
            }
        };
        if inserted || reloaded {
            self.maybe_enforce_ram_budget(ns_id, box_id, data_dir)?;
        }
        Ok(inserted)
    }

    pub fn claim(
        &mut self,
        req: BoxClaimReq,
        data_dir: Option<&Path>,
    ) -> Result<Vec<BoxRecordOwned>> {
        let BoxClaimReq {
            box_id,
            owner,
            limit,
            lease_ms,
            now_ns,
            now_ms,
        } = req;
        let (ns_id, out, reloaded) = {
            let state = self
                .state_mut(box_id)
                .ok_or_else(|| box_not_found(box_id))?;
            state.maybe_reclaim_expired(data_dir, now_ms);
            if state.claims.has_expired(now_ns) {
                state.expire_claims(now_ns);
            }
            if limit == 0 {
                return Ok(Vec::new());
            }
            let deadline_ns = now_ns.saturating_add(lease_ms.max(1).saturating_mul(1_000_000));
            let mut out = Vec::with_capacity(limit.min(64));
            let mut reloaded = false;
            let slab_len = state.slabs.len();

            for slab_idx in 0..slab_len {
                let (unclaimed, is_evicted) = match state.slabs.get(slab_idx) {
                    Some(s) => (s.unclaimed_live, s.evicted),
                    None => continue,
                };
                if unclaimed == 0 {
                    continue;
                }
                if is_evicted {
                    reloaded |= state.reload_slab_body(slab_idx, data_dir)?;
                }
                let claims = &mut state.claims;
                let Some(slab) = state.slabs.get_mut(slab_idx) else {
                    continue;
                };
                let total_slots = slab.record_count();
                let word_count = slab.acked_bits.len().min(slab.claimed_bits.len());
                for word_idx in 0..word_count {
                    let (Some(&acked_word), Some(&claimed_word)) =
                        (slab.acked_bits.get(word_idx), slab.claimed_bits.get(word_idx))
                    else {
                        break;
                    };
                    let mut avail = !(acked_word | claimed_word);
                    let base = word_idx << 6;
                    while avail != 0 {
                        let bit = avail.trailing_zeros() as usize;
                        let slot = base + bit;
                        if slot >= total_slots {
                            break;
                        }
                        avail &= avail - 1;
                        let Some(rec) = slab.read_owned(slot) else {
                            continue;
                        };
                        slab.mark_claimed_word(word_idx, bit);
                        claims.insert(rec.seq, owner, deadline_ns, slab.first_seq, slot as u32);
                        out.push(rec);
                        if out.len() >= limit {
                            break;
                        }
                    }
                    if out.len() >= limit {
                        break;
                    }
                }
                if out.len() >= limit {
                    break;
                }
            }
            (state.ns_id, out, reloaded)
        };
        if reloaded {
            self.maybe_enforce_ram_budget(ns_id, box_id, data_dir)?;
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
        let state = self
            .state_mut(box_id)
            .ok_or_else(|| box_not_found(box_id))?;
        Ok(state.ack_seq(seq, lsn, data_dir, now_ms))
    }

    pub fn nack(&mut self, box_id: BoxId, seq: u64, owner: ProducerId) -> bool {
        let Some(state) = self.state_mut(box_id) else {
            return false;
        };
        let Some(target) = state.claims.remove_by_seq_and_owner(seq, owner) else {
            return false;
        };
        state.clear_claim_bit(target);
        true
    }

    pub fn peek(
        &mut self,
        box_id: BoxId,
        limit: usize,
        now_ms: u64,
        data_dir: Option<&Path>,
    ) -> Result<Vec<BoxRecordOwned>> {
        let (ns_id, out, reloaded) = {
            let state = self
                .state_mut(box_id)
                .ok_or_else(|| box_not_found(box_id))?;
            state.maybe_reclaim_expired(data_dir, now_ms);
            if limit == 0 {
                return Ok(Vec::new());
            }
            let mut out = Vec::with_capacity(limit.min(64));
            let mut reloaded = false;
            let slab_len = state.slabs.len();
            for slab_idx in 0..slab_len {
                let (live, is_evicted) = match state.slabs.get(slab_idx) {
                    Some(s) => (s.live_count, s.evicted),
                    None => continue,
                };
                if live == 0 {
                    continue;
                }
                if is_evicted {
                    reloaded |= state.reload_slab_body(slab_idx, data_dir)?;
                }
                let Some(slab) = state.slabs.get(slab_idx) else {
                    continue;
                };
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
                                break;
                            }
                        }
                    }
                    if out.len() >= limit {
                        break;
                    }
                }
                if out.len() >= limit {
                    break;
                }
            }
            (state.ns_id, out, reloaded)
        };
        if reloaded {
            self.maybe_enforce_ram_budget(ns_id, box_id, data_dir)?;
        }
        Ok(out)
    }

    pub fn release_claims_for_producer(
        &mut self,
        ns_id: NamespaceId,
        producer: ProducerId,
    ) -> Vec<BoxId> {
        let mut freed = Vec::new();
        for state in &mut self.states {
            if state.ns_id != ns_id || state.claims.is_empty() {
                continue;
            }
            let claims = &mut state.claims;
            let slabs = &mut state.slabs;
            let released = claims.drain_for_owner(producer, |_seq, target| {
                let idx = slabs.partition_point(|s| s.last_seq < target.slab_first_seq);
                if let Some(slab) = slabs.get_mut(idx)
                    && slab.first_seq == target.slab_first_seq
                {
                    slab.clear_claimed(target.slot as usize);
                }
            });
            if released {
                freed.push(state.id);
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
        for state in &mut self.states {
            if state.claims.has_expired(now_ns) && state.expire_claims(now_ns) {
                awakened.push(state.id);
            }
            state.maybe_reclaim_expired(data_dir, now_ms);
        }
        awakened
    }

    pub fn checkpoint_all(
        &mut self,
        data_dir: &Path,
        checkpoint_lsn: Lsn,
        now_ms: u64,
    ) -> Result<Vec<(BoxId, Lsn)>> {
        let mut checkpoints = Vec::with_capacity(self.states.len());
        for state in &mut self.states {
            state.reclaim_expired_slabs(Some(data_dir), now_ms);
            let dir = box_dir(data_dir, state.ns_id, state.id);
            fs::create_dir_all(&dir)?;

            let mut segs = Vec::with_capacity(state.slabs.len());
            for slab in &mut state.slabs {
                if slab.record_count == 0 {
                    continue;
                }
                let expected = (slab.time_bucket, slab.first_seq);
                if slab.dirty || slab.disk_seg != Some(expected) {
                    if slab.evicted
                        && let Some((bucket, first_seq)) = slab.disk_seg
                    {
                        let body =
                            read_segment_body_bytes(&seg_file_path(&dir, bucket, first_seq), bucket)?;
                        slab.data = body;
                        write_segment_file(&dir, slab)?;
                        slab.data = Vec::new();
                    } else {
                        write_segment_file(&dir, slab)?;
                    }
                    slab.disk_seg = Some(expected);
                    slab.dirty = false;
                }
                segs.push(expected);
            }
            let eff_lsn = checkpoint_lsn.max(state.last_lsn);
            write_box_meta(
                &dir,
                &BoxDiskMeta {
                    checkpoint_lsn: eff_lsn,
                    next_seq: state.next_seq,
                    segs,
                },
            )?;
            state.checkpoint_lsn = eff_lsn;
            checkpoints.push((state.id, eff_lsn));
        }
        Ok(checkpoints)
    }

    pub fn load_from_disk(&mut self, data_dir: &Path, schemas: &[BoxSchema]) -> Result<()> {
        for schema in schemas {
            let mut state = BoxState::new(schema.clone())?;
            let dir = box_dir(data_dir, schema.ns_id, schema.id);
            if let Some(meta) = read_box_meta(&dir)? {
                state.checkpoint_lsn = meta.checkpoint_lsn;
                state.last_lsn = meta.checkpoint_lsn;
                state.next_seq = meta.next_seq.max(1);
                for (bucket, seg_seq) in meta.segs {
                    let path = seg_file_path(&dir, bucket, seg_seq);
                    if path.is_file() {
                        let slab = read_segment_file(
                            &path,
                            bucket,
                            seg_seq,
                            state.dedup,
                            state.window_ms,
                            state.retention_ms,
                        )?;
                        state.total_bytes =
                            state.total_bytes.saturating_add(u64::from(slab.data_bytes));
                        state.resident_bytes =
                            state.resident_bytes.saturating_add(slab.resident_bytes());
                        state.slabs.push_back(slab);
                    }
                }
            }
            let ns_id = state.ns_id;
            let box_id = state.id;
            self.upsert_state(state);
            self.maybe_enforce_ram_budget(ns_id, box_id, Some(data_dir))?;
        }
        Ok(())
    }

    pub fn replay_wal_push(&mut self, rec: &BoxWalPush, lsn: Lsn) {
        let Some(state) = self.state_mut(rec.box_id) else {
            return;
        };
        if lsn <= state.checkpoint_lsn && state.checkpoint_lsn.0 > 0 {
            return;
        }
        if let Some(idx) = state.find_slab_idx_by_seq(rec.seq)
            && state
                .slabs
                .get(idx)
                .is_some_and(|s| s.evicted || s.find_slot_by_seq(rec.seq).is_some())
        {
            return;
        }
        state.append_raw(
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
        let Some(state) = self.state_mut(box_id) else {
            return;
        };
        if lsn <= state.checkpoint_lsn && state.checkpoint_lsn.0 > 0 {
            return;
        }
        state.ack_seq(seq, lsn, data_dir, 0);
    }
}

#[cold]
#[inline(never)]
fn box_not_found(box_id: BoxId) -> ZenonError {
    ZenonError::NotFound(format!("box {} not found", box_id.0))
}

#[cold]
#[inline(never)]
fn box_key_too_large() -> ZenonError {
    ZenonError::InvalidArg("box key exceeds u16::MAX".into())
}
