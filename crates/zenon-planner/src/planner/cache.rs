use std::fmt::Write as _;

use ahash::RandomState;
use hashbrown::HashMap;
use zenon_core::vocab::keyword_str;
use zenon_core::{Result, TableId};

use crate::ir::{CompiledPlan, PhysicalPlan, normalize_sql_fingerprint};
use crate::lexer::{TokenKind, tokenize};
use crate::parser::parse_sql;
use crate::pipeline::compile_batch_pipeline;

use super::cost::{collect_referenced_tables, compute_tables_stats_epoch};
use super::wcte::{DEFAULT_MICRO_CACHE_CAP, MicroPlanCache, MicroPlanCacheStats};
use super::{CatalogProvider, plan_statement_with_micro_cache};

fn canonical_cache_key(sql: &str) -> String {
    let Ok(tokens) = tokenize(sql) else {
        return sql.trim().to_string();
    };
    let mut out = String::with_capacity(sql.len());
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
                let _ = write!(out, "i:{v}");
            }
            TokenKind::FloatLit(v) => {
                let _ = write!(out, "f:{}", v.to_bits());
            }
            TokenKind::StringLit(s) => {
                out.push('\'');
                out.push_str(s);
                out.push('\'');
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

struct CacheEntry {
    compiled: CompiledPlan,
    referenced_tables: Vec<TableId>,
    stats_epoch: u64,
    last_used: u64,
}

pub struct PlanCache {
    capacity: usize,
    schema_epoch: u64,
    clock: u64,
    entries: HashMap<String, CacheEntry, RandomState>,
    hits: u64,
    misses: u64,
    micro_cache: MicroPlanCache,
}

impl PlanCache {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            schema_epoch: 0,
            clock: 0,
            entries: HashMap::with_capacity_and_hasher(cap, RandomState::default()),
            hits: 0,
            misses: 0,
            micro_cache: MicroPlanCache::new(DEFAULT_MICRO_CACHE_CAP),
        }
    }

    pub fn invalidate(&mut self, new_epoch: u64) {
        self.entries.clear();
        self.micro_cache.invalidate(new_epoch);
        self.schema_epoch = new_epoch;
    }

    pub fn get(&mut self, key: &str, schema_epoch: u64) -> Option<&CompiledPlan> {
        if self.schema_epoch != schema_epoch {
            self.invalidate(schema_epoch);
            self.misses += 1;
            return None;
        }
        if let Some(entry) = self.entries.get_mut(key) {
            self.clock += 1;
            entry.last_used = self.clock;
            self.hits += 1;
            return Some(&entry.compiled);
        }
        self.misses += 1;
        None
    }

    pub fn insert(&mut self, key: String, compiled: CompiledPlan, schema_epoch: u64) {
        self.insert_with_stats(key, compiled, schema_epoch, Vec::new(), 0);
    }

    fn insert_with_stats(
        &mut self,
        key: String,
        compiled: CompiledPlan,
        schema_epoch: u64,
        referenced_tables: Vec<TableId>,
        stats_epoch: u64,
    ) {
        if self.schema_epoch != schema_epoch {
            self.invalidate(schema_epoch);
        }
        if self.entries.len() >= self.capacity
            && !self.entries.contains_key(&key)
            && let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&victim);
        }
        self.clock += 1;
        self.entries.insert(
            key,
            CacheEntry {
                compiled,
                referenced_tables,
                stats_epoch,
                last_used: self.clock,
            },
        );
    }

    fn get_checked<C: CatalogProvider>(
        &mut self,
        catalog: &C,
        key: &str,
        schema_epoch: u64,
    ) -> Option<&CompiledPlan> {
        if self.schema_epoch != schema_epoch {
            self.invalidate(schema_epoch);
            self.misses += 1;
            return None;
        }
        let stale = match self.entries.get(key) {
            Some(entry) => {
                !entry.referenced_tables.is_empty()
                    && entry.stats_epoch
                        != compute_tables_stats_epoch(catalog, &entry.referenced_tables)
            }
            None => {
                self.misses += 1;
                return None;
            }
        };
        if stale {
            self.entries.remove(key);
            self.misses += 1;
            return None;
        }
        let entry = self.entries.get_mut(key)?;
        self.clock += 1;
        entry.last_used = self.clock;
        self.hits += 1;
        Some(&entry.compiled)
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
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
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

pub fn plan_sql_cached<C: CatalogProvider>(
    catalog: &C,
    cache: &mut PlanCache,
    sql: &str,
) -> Result<CompiledPlan> {
    let epoch = catalog.schema_epoch();
    let ns_id = catalog.namespace_id();
    let base_key = canonical_cache_key(sql);
    let cache_key = if ns_id == 1 {
        base_key
    } else {
        format!("ns{ns_id}:{base_key}")
    };
    if let Some(hit) = cache.get_checked(catalog, &cache_key, epoch) {
        return Ok(hit.clone());
    }
    let stmt = parse_sql(sql)?;
    let plan = plan_statement_with_micro_cache(catalog, &stmt, &mut cache.micro_cache)?;
    let output_cols = plan.output_cols().to_vec();
    let batch_pipeline = compile_batch_pipeline(&plan);
    let mut referenced_tables = Vec::new();
    collect_referenced_tables(&plan, &mut referenced_tables);
    let stats_epoch = compute_tables_stats_epoch(catalog, &referenced_tables);
    let compiled = CompiledPlan {
        fingerprint: normalize_sql_fingerprint(sql),
        plan,
        output_cols,
        batch_pipeline,
    };
    if !matches!(
        compiled.plan,
        PhysicalPlan::Ddl(_) | PhysicalPlan::TxControl(_)
    ) {
        cache.insert_with_stats(
            cache_key,
            compiled.clone(),
            epoch,
            referenced_tables,
            stats_epoch,
        );
    }
    Ok(compiled)
}
