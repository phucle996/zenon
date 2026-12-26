use std::sync::Arc;

use hashbrown::HashMap;
use serde::{Deserialize, Serialize};
use zenon_core::{
    BucketId, Lsn, PreAggregates, RaftTerm, Result, TableId, TableSchema, TabletId, TxId,
    ZenonError,
};

use crate::pax::{ColdDeltaOverlay, ColdPaxTablet};
use crate::tablet::{BucketRangeTable, RangeEntry, TableStore, Tablet};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TabletSnapshotEntry {
    pub tablet_id: TabletId,
    pub bucket_id: BucketId,
    pub min_key: Vec<u8>,
    pub max_key: Vec<u8>,
    pub checkpoint_lsn: Lsn,
    pub raft_term: RaftTerm,
    pub hot_row_count: usize,
    pub cold_page_count: usize,
    pub cold_total_rows: usize,
    pub cold_all_visible: bool,
    #[serde(with = "serde_pre_agg_vec")]
    pub cold_pre_aggregates: Vec<PreAggregates>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableSnapshotEntry {
    pub schema: TableSchema,
    pub tablets: Vec<TabletSnapshotEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CowSnapshotManifest {
    pub snapshot_id: u64,
    pub created_at_ns: u64,
    pub read_ts: TxId,
    pub tables: Vec<TableSnapshotEntry>,
    #[serde(skip)]
    pub cold_tablets: HashMap<TabletId, Arc<ColdPaxTablet>>,
}

impl CowSnapshotManifest {
    pub fn capture(
        snapshot_id: u64,
        created_at_ns: u64,
        read_ts: TxId,
        stores: &[&TableStore],
    ) -> Self {
        let mut tables = Vec::with_capacity(stores.len());
        let mut cold_tablets = HashMap::new();

        for store in stores {
            let mut tablet_entries = Vec::with_capacity(store.tablet_count());
            for bucket in &store.buckets {
                for range in &bucket.ranges {
                    let Some(tablet) = store.tablet(range.tablet_id) else {
                        continue;
                    };
                    let (cold_page_count, cold_total_rows, cold_all_visible, cold_pre_aggregates) =
                        if let Some(cold) = tablet.cold.as_ref() {
                            cold_tablets.insert(tablet.id, Arc::clone(cold));
                            (
                                cold.pages.len(),
                                cold.total_rows,
                                cold.all_visible,
                                cold.tablet_pre_aggregates.clone(),
                            )
                        } else {
                            (0, 0, false, Vec::new())
                        };
                    tablet_entries.push(TabletSnapshotEntry {
                        tablet_id: tablet.id,
                        bucket_id: tablet.bucket_id,
                        min_key: tablet.min_key.clone(),
                        max_key: tablet.max_key.clone(),
                        checkpoint_lsn: tablet.last_lsn,
                        raft_term: tablet.raft_term,
                        hot_row_count: tablet.hot.len(),
                        cold_page_count,
                        cold_total_rows,
                        cold_all_visible,
                        cold_pre_aggregates,
                    });
                }
            }
            tables.push(TableSnapshotEntry {
                schema: store.schema.clone(),
                tablets: tablet_entries,
            });
        }

        Self {
            snapshot_id,
            created_at_ns,
            read_ts,
            tables,
            cold_tablets,
        }
    }

    #[inline]
    pub fn cold_tablet(&self, tablet_id: TabletId) -> Option<&Arc<ColdPaxTablet>> {
        self.cold_tablets.get(&tablet_id)
    }

    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self)
            .map_err(|e| ZenonError::InvalidArg(format!("snapshot serialize failed: {e}")))
    }

    pub fn from_json(json: &str) -> Result<Self> {
        serde_json::from_str(json)
            .map_err(|e| ZenonError::Corruption(format!("snapshot deserialize failed: {e}")))
    }

    pub fn branch_table_store(&self, table_id: TableId, max_pages: usize) -> Option<TableStore> {
        let entry = self.tables.iter().find(|t| t.schema.id == table_id)?;
        let bucket_count = if entry.schema.pure_range {
            1usize
        } else {
            entry.schema.bucket_count.max(1) as usize
        };
        let mut buckets = vec![BucketRangeTable::default(); bucket_count];
        let mut tablets = HashMap::with_capacity(entry.tablets.len());
        let mut max_tid = 0u64;

        for te in &entry.tablets {
            max_tid = max_tid.max(te.tablet_id.0);
            let mut tablet = Tablet::new(
                te.tablet_id,
                table_id,
                te.bucket_id,
                te.min_key.clone(),
                te.max_key.clone(),
                max_pages,
            );
            tablet.last_lsn = te.checkpoint_lsn;
            tablet.raft_term = te.raft_term;
            if let Some(cold) = self.cold_tablets.get(&te.tablet_id) {
                tablet.cold = Some(Arc::clone(cold));
                tablet.delta = ColdDeltaOverlay::new(cold.total_rows);
            }
            tablets.insert(te.tablet_id, tablet);
            let b = te.bucket_id.0 as usize;
            if b < buckets.len() {
                buckets[b].ranges.push(RangeEntry {
                    min_key: te.min_key.clone(),
                    max_key: te.max_key.clone(),
                    tablet_id: te.tablet_id,
                });
            }
        }

        Some(TableStore::from_parts(
            entry.schema.clone(),
            buckets,
            tablets,
            max_tid + 1,
            max_pages,
        ))
    }
}

mod serde_pre_agg_vec {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use zenon_core::PreAggregates;

    #[derive(Serialize, Deserialize)]
    struct JsonPreAgg {
        row_count: u64,
        null_count: u64,
        sum_i128: i128,
        sum_f64: f64,
        min_i64: Option<i64>,
        max_i64: Option<i64>,
        min_f64: Option<f64>,
        max_f64: Option<f64>,
    }

    pub(super) fn serialize<S>(items: &[PreAggregates], s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded: Vec<JsonPreAgg> = items
            .iter()
            .map(|a| JsonPreAgg {
                row_count: a.row_count,
                null_count: a.null_count,
                sum_i128: a.sum_i128,
                sum_f64: if a.sum_f64.is_finite() {
                    a.sum_f64
                } else {
                    0.0
                },
                min_i64: a.has_i64.then_some(a.min_i64),
                max_i64: a.has_i64.then_some(a.max_i64),
                min_f64: (a.has_f64 && a.min_f64.is_finite()).then_some(a.min_f64),
                max_f64: (a.has_f64 && a.max_f64.is_finite()).then_some(a.max_f64),
            })
            .collect();
        encoded.serialize(s)
    }

    pub(super) fn deserialize<'de, D>(d: D) -> Result<Vec<PreAggregates>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let decoded = Vec::<JsonPreAgg>::deserialize(d)?;
        Ok(decoded
            .into_iter()
            .map(|a| PreAggregates {
                row_count: a.row_count,
                null_count: a.null_count,
                sum_i128: a.sum_i128,
                sum_f64: a.sum_f64,
                min_i64: a.min_i64.unwrap_or(i64::MAX),
                max_i64: a.max_i64.unwrap_or(i64::MIN),
                min_f64: a.min_f64.unwrap_or(f64::INFINITY),
                max_f64: a.max_f64.unwrap_or(f64::NEG_INFINITY),
                has_i64: a.min_i64.is_some(),
                has_f64: a.min_f64.is_some(),
            })
            .collect())
    }
}
