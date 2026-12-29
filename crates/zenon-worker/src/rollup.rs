use std::collections::BTreeMap;

use hashbrown::HashMap;
use serde::{Deserialize, Serialize};
use zenon_core::{TableId, Value, encode_key_into};
use zenon_storage::PreAggregates;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollupDef {
    pub name: String,
    pub table_id: TableId,
    pub group_cols: Vec<u16>,
    pub agg_col: Option<u16>,
}

#[derive(Debug, Clone, Default)]
struct ExtremaTracker {
    i64_counts: BTreeMap<i64, u64>,
    f64_counts: BTreeMap<u64, u64>,
}

impl ExtremaTracker {
    fn insert_i64(&mut self, v: i64) {
        *self.i64_counts.entry(v).or_insert(0) += 1;
    }

    fn remove_i64(&mut self, v: i64) {
        if let Some(cnt) = self.i64_counts.get_mut(&v) {
            if *cnt <= 1 {
                self.i64_counts.remove(&v);
            } else {
                *cnt -= 1;
            }
        }
    }

    fn insert_f64(&mut self, v: f64) {
        *self.f64_counts.entry(f64_to_ordered(v)).or_insert(0) += 1;
    }

    fn remove_f64(&mut self, v: f64) {
        let k = f64_to_ordered(v);
        if let Some(cnt) = self.f64_counts.get_mut(&k) {
            if *cnt <= 1 {
                self.f64_counts.remove(&k);
            } else {
                *cnt -= 1;
            }
        }
    }

    fn refresh_agg(&self, agg: &mut PreAggregates) {
        if let (Some((&min_v, _)), Some((&max_v, _))) = (
            self.i64_counts.first_key_value(),
            self.i64_counts.last_key_value(),
        ) {
            agg.has_i64 = true;
            agg.min_i64 = min_v;
            agg.max_i64 = max_v;
        } else {
            agg.has_i64 = false;
            agg.min_i64 = i64::MAX;
            agg.max_i64 = i64::MIN;
        }
        if let (Some((&min_k, _)), Some((&max_k, _))) = (
            self.f64_counts.first_key_value(),
            self.f64_counts.last_key_value(),
        ) {
            agg.has_f64 = true;
            agg.min_f64 = ordered_to_f64(min_k);
            agg.max_f64 = ordered_to_f64(max_k);
        } else {
            agg.has_f64 = false;
            agg.min_f64 = f64::INFINITY;
            agg.max_f64 = f64::NEG_INFINITY;
        }
    }
}

#[derive(Debug, Clone)]
pub struct RollupStore {
    def: RollupDef,
    groups: HashMap<Vec<u8>, (Vec<Value>, PreAggregates)>,
    extrema: HashMap<Vec<u8>, ExtremaTracker>,
    key_scratch: Vec<u8>,
}

impl RollupStore {
    pub fn new(def: RollupDef) -> Self {
        Self {
            def,
            groups: HashMap::new(),
            extrema: HashMap::new(),
            key_scratch: Vec::with_capacity(64),
        }
    }

    #[inline(always)]
    pub fn def(&self) -> &RollupDef {
        &self.def
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.groups.len()
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    pub fn clear(&mut self) {
        self.groups.clear();
        self.extrema.clear();
    }

    pub fn apply_insert(&mut self, row: &[Value]) {
        let group_vals = self.extract_group_values(row);
        self.key_scratch.clear();
        encode_key_into(&group_vals, &mut self.key_scratch);
        let key = self.key_scratch.clone();

        let (_, agg) = self
            .groups
            .entry(key.clone())
            .or_insert_with(|| (group_vals, PreAggregates::default()));

        match self.def.agg_col {
            None => {
                agg.row_count += 1;
            }
            Some(col_idx) => {
                let val = row.get(col_idx as usize).unwrap_or(&Value::Null);
                let tracker = self.extrema.entry(key).or_default();
                match *val {
                    Value::Null => agg.add_null(),
                    Value::Int32(n) => {
                        let v = n as i64;
                        agg.add_i64(v);
                        tracker.insert_i64(v);
                    }
                    Value::Int64(v) | Value::Timestamp(v) => {
                        agg.add_i64(v);
                        tracker.insert_i64(v);
                    }
                    Value::Float64(v) => {
                        agg.add_f64(v);
                        tracker.insert_f64(v);
                    }
                    _ => {
                        agg.row_count += 1;
                    }
                }
            }
        }
    }

    pub fn apply_delete(&mut self, row: &[Value]) {
        let group_vals = self.extract_group_values(row);
        self.key_scratch.clear();
        encode_key_into(&group_vals, &mut self.key_scratch);

        let Some((_, agg)) = self.groups.get_mut(&self.key_scratch) else {
            return;
        };

        if agg.row_count <= 1 {
            self.groups.remove(&self.key_scratch);
            self.extrema.remove(&self.key_scratch);
            return;
        }

        agg.row_count -= 1;
        if let Some(col_idx) = self.def.agg_col {
            let val = row.get(col_idx as usize).unwrap_or(&Value::Null);
            match *val {
                Value::Null => {
                    agg.null_count = agg.null_count.saturating_sub(1);
                }
                Value::Int32(n) => {
                    let v = n as i64;
                    agg.sum_i128 -= v as i128;
                    if let Some(tracker) = self.extrema.get_mut(&self.key_scratch) {
                        tracker.remove_i64(v);
                        tracker.refresh_agg(agg);
                    }
                }
                Value::Int64(v) | Value::Timestamp(v) => {
                    agg.sum_i128 -= v as i128;
                    if let Some(tracker) = self.extrema.get_mut(&self.key_scratch) {
                        tracker.remove_i64(v);
                        tracker.refresh_agg(agg);
                    }
                }
                Value::Float64(v) => {
                    agg.sum_f64 -= v;
                    if let Some(tracker) = self.extrema.get_mut(&self.key_scratch) {
                        tracker.remove_f64(v);
                        tracker.refresh_agg(agg);
                    }
                }
                _ => {}
            }
        }
    }

    pub fn query_all(&self) -> Vec<(Vec<Value>, PreAggregates)> {
        let mut entries: Vec<_> = self.groups.iter().collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        entries
            .into_iter()
            .map(|(_, (vals, agg))| (vals.clone(), *agg))
            .collect()
    }

    pub fn query_group(&self, group_values: &[Value]) -> Option<PreAggregates> {
        let mut key = Vec::with_capacity(64);
        encode_key_into(group_values, &mut key);
        self.groups.get(&key).map(|(_, agg)| *agg)
    }

    fn extract_group_values(&self, row: &[Value]) -> Vec<Value> {
        let mut vals = Vec::with_capacity(self.def.group_cols.len());
        for &col_idx in &self.def.group_cols {
            vals.push(row.get(col_idx as usize).cloned().unwrap_or(Value::Null));
        }
        vals
    }
}

#[inline(always)]
const fn f64_to_ordered(v: f64) -> u64 {
    let bits = v.to_bits();
    if (bits & 0x8000_0000_0000_0000) != 0 {
        !bits
    } else {
        bits ^ 0x8000_0000_0000_0000
    }
}

#[inline(always)]
const fn ordered_to_f64(ordered: u64) -> f64 {
    let bits = if (ordered & 0x8000_0000_0000_0000) != 0 {
        ordered ^ 0x8000_0000_0000_0000
    } else {
        !ordered
    };
    f64::from_bits(bits)
}
