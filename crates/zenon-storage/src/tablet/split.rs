use std::sync::Arc;

use zenon_core::{BucketId, Lsn, Result, TX_ID_NONE, TabletId, TxId, ZenonError, encode_key_into};

use crate::pax::{ColdDeltaOverlay, ColdPaxTablet, HotSealRow, PAX_PAGE_ROWS};
use crate::undo::RowVersionMeta;

use super::{COALESCE_FILL_THRESHOLD, RangeEntry, TableStore, Tablet};

impl TableStore {
    pub fn check_and_split(
        &mut self,
        tablet_id: TabletId,
    ) -> Result<Option<(TabletId, TabletId, Vec<u8>)>> {
        let (needs_split, bucket_id, has_cold) = {
            let Some(t) = self.tablets.get(&tablet_id) else {
                return Err(ZenonError::NotFound(format!("tablet {}", tablet_id.0)));
            };
            (t.needs_pre_split(), t.bucket_id, t.cold.is_some())
        };
        if !needs_split {
            return Ok(None);
        }

        let right_id = TabletId(self.next_tablet_id);
        self.next_tablet_id += 1;

        let (split_key, right_hot, old_min, old_max, max_pages, last_lsn, raft_term, cold_split) = {
            let left = self.tablets.get_mut(&tablet_id).unwrap();
            let Some((split_key, right_hot)) = left.hot.split_at_mid() else {
                return Ok(None);
            };
            let old_min = left.min_key.clone();
            let old_max = left.max_key.clone();
            let max_pages = left.max_pages;
            let last_lsn = left.last_lsn;
            let raft_term = left.raft_term;

            let cold_split = if has_cold {
                let mut left_rows = Vec::new();
                let mut right_rows = Vec::new();
                if let Some(cold) = left.cold.as_ref() {
                    let mut buf = Vec::with_capacity(128);
                    for (p_idx, page) in cold.pages.iter().enumerate() {
                        let base = p_idx * PAX_PAGE_ROWS;
                        for r in 0..page.row_count {
                            if left.delta.is_deleted(base + r) {
                                continue;
                            }
                            buf.clear();
                            page.encode_row_tuple(&self.schema, r, &mut buf)?;
                            let item = (
                                page.pk_keys[r].clone(),
                                RowVersionMeta {
                                    tx_id: page.row_tx_id(r),
                                    undo_ptr: 0,
                                    deleted: false,
                                    intent_tx: TxId(TX_ID_NONE),
                                },
                                buf.clone(),
                            );
                            if item.0.as_slice() < split_key.as_slice() {
                                left_rows.push(item);
                            } else {
                                right_rows.push(item);
                            }
                        }
                    }
                }
                for (k, m, p) in left.delta.overlay.scan_raw() {
                    if !m.deleted {
                        let item = (k.to_vec(), *m, p.to_vec());
                        if k < split_key.as_slice() {
                            left_rows.push(item);
                        } else {
                            right_rows.push(item);
                        }
                    }
                }
                let left_refs: Vec<HotSealRow<'_>> = left_rows
                    .iter()
                    .map(|(k, m, p)| HotSealRow {
                        key: k,
                        meta: *m,
                        payload: p,
                    })
                    .collect();
                let right_refs: Vec<HotSealRow<'_>> = right_rows
                    .iter()
                    .map(|(k, m, p)| HotSealRow {
                        key: k,
                        meta: *m,
                        payload: p,
                    })
                    .collect();
                let left_cold = if left_refs.is_empty() {
                    None
                } else {
                    Some(ColdPaxTablet::seal_from_hot(
                        tablet_id,
                        &self.schema,
                        &left_refs,
                        TxId(TX_ID_NONE),
                        old_min.clone(),
                        split_key.clone(),
                    )?)
                };
                let right_cold = if right_refs.is_empty() {
                    None
                } else {
                    Some(ColdPaxTablet::seal_from_hot(
                        right_id,
                        &self.schema,
                        &right_refs,
                        TxId(TX_ID_NONE),
                        split_key.clone(),
                        old_max.clone(),
                    )?)
                };
                Some((left_cold, right_cold))
            } else {
                None
            };

            left.max_key = split_key.clone();
            if let Some((left_cold, _)) = &cold_split {
                let total = left_cold.as_ref().map_or(0, |c| c.total_rows);
                left.cold = left_cold.clone();
                left.delta = ColdDeltaOverlay::new(total);
            }

            (
                split_key, right_hot, old_min, old_max, max_pages, last_lsn, raft_term, cold_split,
            )
        };
        let _ = old_min;

        let mut right_tablet = Tablet::new(
            right_id,
            self.schema.id,
            bucket_id,
            split_key.clone(),
            old_max.clone(),
            max_pages,
        );
        right_tablet.hot = right_hot;
        right_tablet.last_lsn = last_lsn;
        right_tablet.raft_term = raft_term;
        if let Some((_, Some(right_cold))) = cold_split {
            let total = right_cold.total_rows;
            right_tablet.cold = Some(right_cold);
            right_tablet.delta = ColdDeltaOverlay::new(total);
        }
        self.tablets.insert(right_id, right_tablet);

        let ranges = &mut self.buckets[bucket_id.0 as usize].ranges;
        let pos = ranges
            .iter()
            .position(|r| r.tablet_id == tablet_id)
            .ok_or_else(|| ZenonError::Corruption("tablet missing from bucket routing".into()))?;
        ranges[pos].max_key = split_key.clone();
        ranges.insert(
            pos + 1,
            RangeEntry {
                min_key: split_key.clone(),
                max_key: old_max,
                tablet_id: right_id,
            },
        );
        self.publish_routing();
        Ok(Some((tablet_id, right_id, split_key)))
    }

    pub fn seal_tablet(
        &mut self,
        tablet_id: TabletId,
        min_active_tx: TxId,
    ) -> Result<Arc<ColdPaxTablet>> {
        let tablet = self
            .tablets
            .get_mut(&tablet_id)
            .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", tablet_id.0)))?;
        let owned_rows = tablet.collect_live_rows(&self.schema)?;
        let refs: Vec<HotSealRow<'_>> = owned_rows
            .iter()
            .map(|(k, m, p)| HotSealRow {
                key: k.as_slice(),
                meta: *m,
                payload: p.as_slice(),
            })
            .collect();
        let sealed = ColdPaxTablet::seal_from_hot(
            tablet_id,
            &self.schema,
            &refs,
            min_active_tx,
            tablet.min_key.clone(),
            tablet.max_key.clone(),
        )?;
        let total = sealed.total_rows;
        tablet.cold = Some(Arc::clone(&sealed));
        tablet.delta = ColdDeltaOverlay::new(total);
        tablet.hot.clear();
        Ok(sealed)
    }

    pub fn install_cold_pax_tablets(
        &mut self,
        cold_tablets: Vec<ColdPaxTablet>,
        checkpoint_lsn: Lsn,
    ) -> Vec<TabletId> {
        if cold_tablets.is_empty() {
            return Vec::new();
        }
        let unsplit_match = cold_tablets.iter().all(|c| {
            c.min_key.is_empty() && c.max_key.is_empty() && self.tablets.contains_key(&c.tablet_id)
        });
        if unsplit_match {
            let mut installed = Vec::with_capacity(cold_tablets.len());
            for cold in cold_tablets {
                let tid = cold.tablet_id;
                if let Some(tablet) = self.tablets.get_mut(&tid) {
                    tablet.install_cold_pax(Arc::new(cold), checkpoint_lsn);
                    installed.push(tid);
                }
            }
            return installed;
        }

        let bucket_count = self.buckets.len().max(1);
        let mut by_bucket: Vec<Vec<ColdPaxTablet>> = vec![Vec::new(); bucket_count];
        let mut part_buf = Vec::with_capacity(32);
        let mut part_vals = Vec::with_capacity(self.schema.layout.partition_cols.len());

        for cold in cold_tablets {
            let b_idx = if self.schema.pure_range {
                0usize
            } else if cold.total_rows > 0
                && let Some(first_page) = cold.pages.iter().find(|p| p.row_count > 0)
            {
                if self.schema.layout.partition_cols == self.schema.layout.pk_cols {
                    self.bucket_for_partition_key(&first_page.pk_keys[0]).0 as usize
                } else {
                    let row = first_page.decode_row(&self.schema, 0);
                    part_vals.clear();
                    for &c in &self.schema.layout.partition_cols {
                        part_vals.push(row[c as usize].clone());
                    }
                    part_buf.clear();
                    encode_key_into(&part_vals, &mut part_buf);
                    self.bucket_for_partition_key(&part_buf).0 as usize
                }
            } else if cold.tablet_id.0 >= 1 && (cold.tablet_id.0 as usize) <= bucket_count {
                (cold.tablet_id.0 - 1) as usize
            } else if !cold.min_key.is_empty()
                && self.schema.layout.partition_cols == self.schema.layout.pk_cols
            {
                self.bucket_for_partition_key(&cold.min_key).0 as usize
            } else {
                0usize
            };
            by_bucket[b_idx.min(bucket_count - 1)].push(cold);
        }

        let mut installed = Vec::new();
        for (b_idx, mut bucket_tablets) in by_bucket.into_iter().enumerate() {
            if bucket_tablets.is_empty() {
                continue;
            }
            bucket_tablets.sort_by(|a, b| a.min_key.cmp(&b.min_key));
            for old_range in &self.buckets[b_idx].ranges {
                self.tablets.remove(&old_range.tablet_id);
            }
            let mut new_ranges = Vec::with_capacity(bucket_tablets.len());
            for cold in bucket_tablets {
                let tid = cold.tablet_id;
                let min_key = cold.min_key.clone();
                let max_key = cold.max_key.clone();
                self.next_tablet_id = self.next_tablet_id.max(tid.0.saturating_add(1));
                let mut tablet = Tablet::new(
                    tid,
                    self.schema.id,
                    BucketId(b_idx as u16),
                    min_key.clone(),
                    max_key.clone(),
                    self.default_max_pages,
                );
                tablet.install_cold_pax(Arc::new(cold), checkpoint_lsn);
                self.tablets.insert(tid, tablet);
                new_ranges.push(RangeEntry {
                    min_key,
                    max_key,
                    tablet_id: tid,
                });
                installed.push(tid);
            }
            self.buckets[b_idx].ranges = new_ranges;
        }
        self.publish_routing();
        installed
    }

    pub fn coalesce_adjacent(
        &mut self,
        bucket_id: BucketId,
        min_active_tx: TxId,
    ) -> Result<Option<(TabletId, TabletId)>> {
        let b_idx = bucket_id.0 as usize;
        if b_idx >= self.buckets.len() {
            return Err(ZenonError::InvalidArg("bucket_id out of range".into()));
        }

        let pair_idx = {
            let ranges = &self.buckets[b_idx].ranges;
            if ranges.len() < 2 {
                return Ok(None);
            }
            let mut found = None;
            for i in 0..ranges.len() - 1 {
                let left_id = ranges[i].tablet_id;
                let right_id = ranges[i + 1].tablet_id;
                let (Some(left), Some(right)) =
                    (self.tablets.get(&left_id), self.tablets.get(&right_id))
                else {
                    continue;
                };
                if left.fill_ratio() < COALESCE_FILL_THRESHOLD
                    && right.fill_ratio() < COALESCE_FILL_THRESHOLD
                    && !left.hot.has_unresolved_intents()
                    && !right.hot.has_unresolved_intents()
                    && !left.delta.overlay.has_unresolved_intents()
                    && !right.delta.overlay.has_unresolved_intents()
                {
                    found = Some((i, left_id, right_id));
                    break;
                }
            }
            found
        };

        let Some((idx, left_id, right_id)) = pair_idx else {
            return Ok(None);
        };

        let right = self
            .tablets
            .remove(&right_id)
            .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", right_id.0)))?;
        let left = self
            .tablets
            .get_mut(&left_id)
            .ok_or_else(|| ZenonError::NotFound(format!("tablet {}", left_id.0)))?;

        let new_max = right.max_key.clone();
        let has_cold = left.cold.is_some() || right.cold.is_some();

        if has_cold {
            let mut combined = left.collect_live_rows(&self.schema)?;
            let mut right_rows = right.collect_live_rows(&self.schema)?;
            combined.append(&mut right_rows);
            let refs: Vec<HotSealRow<'_>> = combined
                .iter()
                .map(|(k, m, p)| HotSealRow {
                    key: k.as_slice(),
                    meta: *m,
                    payload: p.as_slice(),
                })
                .collect();
            let sealed = ColdPaxTablet::seal_from_hot(
                left_id,
                &self.schema,
                &refs,
                min_active_tx,
                left.min_key.clone(),
                new_max.clone(),
            )?;
            let total = sealed.total_rows;
            left.cold = Some(sealed);
            left.delta = ColdDeltaOverlay::new(total);
            left.hot.clear();
        } else {
            left.hot.merge_from(right.hot);
        }

        left.max_key = new_max.clone();
        left.last_lsn = left.last_lsn.max(right.last_lsn);
        left.raft_term = left.raft_term.max(right.raft_term);

        let ranges = &mut self.buckets[b_idx].ranges;
        ranges[idx].max_key = new_max;
        ranges.remove(idx + 1);
        self.publish_routing();
        Ok(Some((left_id, right_id)))
    }
}
