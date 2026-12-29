use std::fmt::Write;
use std::sync::Arc;

use ahash::RandomState;
use hashbrown::HashMap;
use zenon_core::vocab::{fast_hash_bytes, keyword_str};
use zenon_core::{Result, TableId, wyhash_bytes};

use crate::sql::{Token, TokenKind, parse_tokens, tokenize};
use super::CatalogProvider;
use super::backup::{build_sql_subtask, plan_can_stream};
use super::ir::{CompiledPlan, PhysicalPlan};
use super::optimize::{collect_referenced_tables, compute_tables_stats_epoch};
use super::pipeline::compile_batch_pipeline;
use super::plan_statement_with_micro_cache;
use super::wcte::{DEFAULT_MICRO_CACHE_CAP, MicroPlanCache, MicroPlanCacheStats};

const RAW_IDX_EMPTY: u32 = 0;
const RAW_IDX_TOMBSTONE: u32 = 1;
const RAW_SQL_BLOB_MAX_BYTES: usize = 256 * 1024;

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct RawIdxSlot {
    hash: u32,
    ns_id: u32,
    sql_off: u32,
    sql_len: u16,
    slot_idx: u16,
}

const _: () = assert!(std::mem::size_of::<RawIdxSlot>() == 16);

impl RawIdxSlot {
    const EMPTY: Self = Self {
        hash: RAW_IDX_EMPTY,
        ns_id: 0,
        sql_off: 0,
        sql_len: 0,
        slot_idx: 0,
    };
}

#[inline(always)]
fn hash_raw_sql(ns_id: u32, sql: &[u8]) -> u32 {
    let h = wyhash_bytes(sql) ^ (ns_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let folded = (h as u32) ^ ((h >> 32) as u32);
    if folded < 2 { 2 } else { folded }
}

struct CacheEntry {
    canon_key: String,
    compiled: Arc<CompiledPlan>,
    referenced_tables: Vec<TableId>,
    stats_epoch: u64,
    last_used: u64,
}

pub struct PlanCache {
    capacity: usize,
    schema_epoch: u64,
    clock: u64,
    slots: Vec<Option<CacheEntry>>,
    free_slots: Vec<usize>,
    canon_entries: HashMap<String, usize, RandomState>,
    raw_idx_table: Vec<RawIdxSlot>,
    raw_idx_mask: usize,
    raw_idx_occupied: usize,
    raw_sql_blob: Vec<u8>,
    hits: u64,
    misses: u64,
    micro_cache: MicroPlanCache,
}

impl PlanCache {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(1, u16::MAX as usize);
        let idx_len = cap.saturating_mul(4).next_power_of_two().max(64);
        Self {
            capacity: cap,
            schema_epoch: 0,
            clock: 0,
            slots: Vec::with_capacity(cap),
            free_slots: Vec::new(),
            canon_entries: HashMap::with_capacity_and_hasher(cap, RandomState::default()),
            raw_idx_table: vec![RawIdxSlot::EMPTY; idx_len],
            raw_idx_mask: idx_len - 1,
            raw_idx_occupied: 0,
            raw_sql_blob: Vec::with_capacity(cap.saturating_mul(64).min(RAW_SQL_BLOB_MAX_BYTES)),
            hits: 0,
            misses: 0,
            micro_cache: MicroPlanCache::new(DEFAULT_MICRO_CACHE_CAP),
        }
    }

    pub fn invalidate(&mut self, new_epoch: u64) {
        self.slots.clear();
        self.free_slots.clear();
        self.canon_entries.clear();
        self.clear_raw_index();
        self.micro_cache.invalidate(new_epoch);
        self.schema_epoch = new_epoch;
    }

    #[inline]
    fn clear_raw_index(&mut self) {
        self.raw_idx_table.fill(RawIdxSlot::EMPTY);
        self.raw_idx_occupied = 0;
        self.raw_sql_blob.clear();
    }

    #[inline(always)]
    fn lookup_raw_slot(&self, ns_id: u32, sql: &str) -> Option<usize> {
        let sql_bytes = sql.as_bytes();
        if sql_bytes.len() > u16::MAX as usize {
            return None;
        }
        let h = hash_raw_sql(ns_id, sql_bytes);
        let mask = self.raw_idx_mask;
        let mut pos = (h as usize) & mask;
        loop {
            let entry = self.raw_idx_table[pos];
            if entry.hash == RAW_IDX_EMPTY {
                return None;
            }
            if entry.hash == h && entry.ns_id == ns_id && entry.sql_len as usize == sql_bytes.len()
            {
                let start = entry.sql_off as usize;
                let end = start + entry.sql_len as usize;
                if &self.raw_sql_blob[start..end] == sql_bytes {
                    return Some(entry.slot_idx as usize);
                }
            }
            pos = (pos + 1) & mask;
        }
    }

    pub fn get(&mut self, key: &str, schema_epoch: u64) -> Option<&CompiledPlan> {
        if self.schema_epoch != schema_epoch {
            self.invalidate(schema_epoch);
            self.misses += 1;
            return None;
        }
        let Some(&slot_idx) = self.canon_entries.get(key) else {
            self.misses += 1;
            return None;
        };
        let Some(entry) = self.slots.get_mut(slot_idx).and_then(Option::as_mut) else {
            self.misses += 1;
            return None;
        };
        self.clock += 1;
        entry.last_used = self.clock;
        self.hits += 1;
        Some(&entry.compiled)
    }

    pub fn insert(&mut self, key: String, compiled: CompiledPlan, schema_epoch: u64) {
        self.insert_with_stats(key, None, Arc::new(compiled), schema_epoch, Vec::new(), 0);
    }

    fn remove_slot(&mut self, slot_idx: usize) {
        if let Some(entry) = self.slots.get_mut(slot_idx).and_then(Option::take) {
            self.canon_entries.remove(&entry.canon_key);
            let target = slot_idx as u16;
            for idx_slot in &mut self.raw_idx_table {
                if idx_slot.hash >= 2 && idx_slot.slot_idx == target {
                    idx_slot.hash = RAW_IDX_TOMBSTONE;
                }
            }
            self.free_slots.push(slot_idx);
        }
    }

    fn bind_raw_alias(&mut self, ns_id: u32, raw_sql: &str, slot_idx: usize) {
        let sql_bytes = raw_sql.as_bytes();
        let Ok(sql_len) = u16::try_from(sql_bytes.len()) else {
            return;
        };
        let Ok(slot_u16) = u16::try_from(slot_idx) else {
            return;
        };
        if self.raw_idx_occupied.saturating_mul(2) >= self.raw_idx_table.len()
            || self.raw_sql_blob.len().saturating_add(sql_bytes.len()) > RAW_SQL_BLOB_MAX_BYTES
        {
            self.clear_raw_index();
        }
        let h = hash_raw_sql(ns_id, sql_bytes);
        let mask = self.raw_idx_mask;
        let mut pos = (h as usize) & mask;
        let mut first_tombstone: Option<usize> = None;
        loop {
            let entry = self.raw_idx_table[pos];
            if entry.hash == RAW_IDX_EMPTY {
                let target_pos = first_tombstone.unwrap_or(pos);
                let sql_off = self.raw_sql_blob.len() as u32;
                self.raw_sql_blob.extend_from_slice(sql_bytes);
                self.raw_idx_table[target_pos] = RawIdxSlot {
                    hash: h,
                    ns_id,
                    sql_off,
                    sql_len,
                    slot_idx: slot_u16,
                };
                if first_tombstone.is_none() {
                    self.raw_idx_occupied += 1;
                }
                return;
            }
            if entry.hash == RAW_IDX_TOMBSTONE {
                if first_tombstone.is_none() {
                    first_tombstone = Some(pos);
                }
            } else if entry.hash == h
                && entry.ns_id == ns_id
                && entry.sql_len == sql_len
                && &self.raw_sql_blob
                    [entry.sql_off as usize..entry.sql_off as usize + sql_bytes.len()]
                    == sql_bytes
            {
                self.raw_idx_table[pos].slot_idx = slot_u16;
                return;
            }
            pos = (pos + 1) & mask;
        }
    }

    fn insert_with_stats(
        &mut self,
        canon_key: String,
        raw_alias: Option<(u32, &str)>,
        compiled: Arc<CompiledPlan>,
        schema_epoch: u64,
        referenced_tables: Vec<TableId>,
        stats_epoch: u64,
    ) {
        if self.schema_epoch != schema_epoch {
            self.invalidate(schema_epoch);
        }
        if let Some(&existing_slot) = self.canon_entries.get(&canon_key) {
            self.clock += 1;
            if let Some(entry) = self.slots.get_mut(existing_slot).and_then(Option::as_mut) {
                entry.compiled = compiled;
                entry.referenced_tables = referenced_tables;
                entry.stats_epoch = stats_epoch;
                entry.last_used = self.clock;
            }
            if let Some((ns_id, raw_sql)) = raw_alias {
                self.bind_raw_alias(ns_id, raw_sql, existing_slot);
            }
            return;
        }
        if self.canon_entries.len() >= self.capacity
            && let Some(victim_slot) = self
                .slots
                .iter()
                .enumerate()
                .filter_map(|(idx, e)| e.as_ref().map(|entry| (idx, entry.last_used)))
                .min_by_key(|&(_, ts)| ts)
                .map(|(idx, _)| idx)
        {
            self.remove_slot(victim_slot);
        }
        self.clock += 1;
        let entry = CacheEntry {
            canon_key: canon_key.clone(),
            compiled,
            referenced_tables,
            stats_epoch,
            last_used: self.clock,
        };
        let slot_idx = if let Some(free) = self.free_slots.pop() {
            self.slots[free] = Some(entry);
            free
        } else {
            let idx = self.slots.len();
            self.slots.push(Some(entry));
            idx
        };
        self.canon_entries.insert(canon_key, slot_idx);
        if let Some((ns_id, raw_sql)) = raw_alias {
            self.bind_raw_alias(ns_id, raw_sql, slot_idx);
        }
    }

    #[inline]
    fn get_raw_checked<C: CatalogProvider>(
        &mut self,
        catalog: &C,
        ns_id: u32,
        sql: &str,
        schema_epoch: u64,
    ) -> Option<Arc<CompiledPlan>> {
        if self.schema_epoch != schema_epoch {
            self.invalidate(schema_epoch);
            return None;
        }
        let slot_idx = self.lookup_raw_slot(ns_id, sql)?;
        let stale = {
            let entry = self.slots.get(slot_idx)?.as_ref()?;
            !entry.referenced_tables.is_empty()
                && entry.stats_epoch
                    != compute_tables_stats_epoch(catalog, &entry.referenced_tables)
        };
        if stale {
            self.remove_slot(slot_idx);
            return None;
        }
        let entry = self.slots[slot_idx].as_mut()?;
        self.clock += 1;
        entry.last_used = self.clock;
        self.hits += 1;
        Some(Arc::clone(&entry.compiled))
    }

    fn get_canon_checked<C: CatalogProvider>(
        &mut self,
        catalog: &C,
        canon_key: &str,
        ns_id: u32,
        raw_sql: &str,
        schema_epoch: u64,
    ) -> Option<Arc<CompiledPlan>> {
        if self.schema_epoch != schema_epoch {
            self.invalidate(schema_epoch);
            self.misses += 1;
            return None;
        }
        let Some(&slot_idx) = self.canon_entries.get(canon_key) else {
            self.misses += 1;
            return None;
        };
        let stale = {
            let Some(entry) = self.slots.get(slot_idx).and_then(Option::as_ref) else {
                self.misses += 1;
                return None;
            };
            !entry.referenced_tables.is_empty()
                && entry.stats_epoch
                    != compute_tables_stats_epoch(catalog, &entry.referenced_tables)
        };
        if stale {
            self.remove_slot(slot_idx);
            self.misses += 1;
            return None;
        }
        self.clock += 1;
        let compiled = {
            let entry = self.slots[slot_idx].as_mut()?;
            entry.last_used = self.clock;
            Arc::clone(&entry.compiled)
        };
        self.hits += 1;
        self.bind_raw_alias(ns_id, raw_sql, slot_idx);
        Some(compiled)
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
        self.canon_entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.canon_entries.is_empty()
    }

    #[inline]
    pub fn micro_cache(&self) -> &MicroPlanCache {
        &self.micro_cache
    }

    #[inline]
    pub fn micro_cache_mut(&mut self) -> &mut MicroPlanCache {
        &mut self.micro_cache
    }

    #[inline]
    pub fn micro_cache_stats(&self) -> MicroPlanCacheStats {
        self.micro_cache.stats()
    }
}

pub fn plan_sql_cached_arc<C: CatalogProvider>(
    catalog: &C,
    cache: &mut PlanCache,
    sql: &str,
) -> Result<Arc<CompiledPlan>> {
    let epoch = catalog.schema_epoch();
    let ns_id = catalog.namespace_id();
    if let Some(hit) = cache.get_raw_checked(catalog, ns_id, sql, epoch) {
        return Ok(hit);
    }
    let tokens = tokenize(sql)?;
    let base_key = format_sql_tokens(&tokens, false, sql.len());
    let cache_key = if ns_id == 1 {
        base_key
    } else {
        format!("ns{ns_id}:{base_key}")
    };
    if let Some(hit) = cache.get_canon_checked(catalog, &cache_key, ns_id, sql, epoch) {
        return Ok(hit);
    }
    let fingerprint = format_sql_tokens(&tokens, true, sql.len());
    let stmt = parse_tokens(tokens)?;
    let plan = plan_statement_with_micro_cache(catalog, &stmt, &mut cache.micro_cache)?;
    let output_cols = plan.output_cols().to_vec();
    let batch_pipeline = compile_batch_pipeline(&plan);
    let jit_filter = crate::jit::compile_plan_filter_jit(&plan);
    let mut referenced_tables = Vec::new();
    collect_referenced_tables(&plan, &mut referenced_tables);
    let stats_epoch = compute_tables_stats_epoch(catalog, &referenced_tables);
    let sub_task = build_sql_subtask(&plan, ns_id, epoch);
    let can_stream_chunks = plan_can_stream(&plan);
    let compiled = Arc::new(CompiledPlan {
        fingerprint,
        schema_epoch: epoch,
        plan,
        output_cols,
        batch_pipeline,
        jit_filter,
        sub_task,
        can_stream_chunks,
    });
    if !matches!(
        compiled.plan,
        PhysicalPlan::Ddl(_) | PhysicalPlan::TxControl(_)
    ) {
        cache.insert_with_stats(
            cache_key,
            Some((ns_id, sql)),
            Arc::clone(&compiled),
            epoch,
            referenced_tables,
            stats_epoch,
        );
    }
    Ok(compiled)
}

pub fn plan_sql_cached<C: CatalogProvider>(
    catalog: &C,
    cache: &mut PlanCache,
    sql: &str,
) -> Result<CompiledPlan> {
    plan_sql_cached_arc(catalog, cache, sql).map(|arc| (*arc).clone())
}

pub(crate) fn format_sql_tokens(tokens: &[Token], mask_literals: bool, cap_hint: usize) -> String {
    let mut out = String::with_capacity(cap_hint);
    for (idx, tok) in tokens.iter().enumerate() {
        if matches!(tok.kind, TokenKind::Eof | TokenKind::Semicolon) {
            break;
        }
        if idx > 0 {
            out.push(' ');
        }
        match &tok.kind {
            TokenKind::Keyword(kw) => out.push_str(keyword_str(*kw)),
            TokenKind::Ident(s) | TokenKind::QuotedIdent(s) => out.push_str(s),
            TokenKind::IntLit(v) => {
                if mask_literals {
                    out.push('?');
                } else {
                    let _ = write!(out, "i:{v}");
                }
            }
            TokenKind::FloatLit(v) => {
                if mask_literals {
                    out.push('?');
                } else {
                    let _ = write!(out, "f:{}", v.to_bits());
                }
            }
            TokenKind::DecimalLit(s) => {
                if mask_literals {
                    out.push('?');
                } else {
                    out.push_str("d:");
                    out.push_str(s);
                }
            }
            TokenKind::StringLit(s) => {
                if mask_literals {
                    out.push('?');
                } else {
                    out.push('\'');
                    out.push_str(s);
                    out.push('\'');
                }
            }
            TokenKind::Param(p) => {
                let _ = write!(out, "${p}");
            }
            TokenKind::Eq => out.push('='),
            TokenKind::Neq => out.push_str("!="),
            TokenKind::Lt => out.push('<'),
            TokenKind::Le => out.push_str("<="),
            TokenKind::Gt => out.push('>'),
            TokenKind::Ge => out.push_str(">="),
            TokenKind::Plus => out.push('+'),
            TokenKind::Minus => out.push('-'),
            TokenKind::Star => out.push('*'),
            TokenKind::Slash => out.push('/'),
            TokenKind::Percent => out.push('%'),
            TokenKind::Concat => out.push_str("||"),
            TokenKind::DoubleColon => out.push_str("::"),
            TokenKind::LParen => out.push('('),
            TokenKind::RParen => out.push(')'),
            TokenKind::Comma => out.push(','),
            TokenKind::Dot => out.push('.'),
            TokenKind::Semicolon | TokenKind::Eof => {}
        }
    }
    out
}

pub fn normalize_sql_fingerprint(sql: &str) -> String {
    let Ok(tokens) = tokenize(sql) else {
        return sql.trim().to_ascii_lowercase();
    };
    format_sql_tokens(&tokens, true, sql.len())
}

pub fn sql_fingerprint_hash(sql: &str) -> u64 {
    let fp = normalize_sql_fingerprint(sql);
    fast_hash_bytes(fp.as_bytes())
}
