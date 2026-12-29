use std::collections::BTreeSet;

use hashbrown::HashMap;
use serde::{Deserialize, Serialize};
use zenon_core::{IndexId, TX_ID_NONE, TableId, TabletId, TxId};
use zenon_storage::Snapshot;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ParticipantKey {
    pub table_id: TableId,
    pub index_id: Option<IndexId>,
    pub tablet_id: TabletId,
    pub key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TxState {
    Pending,
    Staging {
        commit_ts: TxId,
        participants: Vec<ParticipantKey>,
    },
    Committed(TxId),
    Aborted,
}

const TX_TABLE_GC_THRESHOLD: usize = 16_384;

#[derive(Debug)]
pub struct TxTable {
    states: HashMap<TxId, TxState>,
    active: BTreeSet<TxId>,
    snapshots: HashMap<TxId, Snapshot>,
    commit_to_tx: HashMap<TxId, TxId>,
    next_gc_at: usize,
}

impl Default for TxTable {
    fn default() -> Self {
        Self::new()
    }
}

impl TxTable {
    pub fn new() -> Self {
        Self {
            states: HashMap::new(),
            active: BTreeSet::new(),
            snapshots: HashMap::new(),
            commit_to_tx: HashMap::new(),
            next_gc_at: TX_TABLE_GC_THRESHOLD,
        }
    }

    pub fn begin(&mut self, tx_id: TxId) -> Snapshot {
        let active_txs = self.collect_active_excluding(tx_id);
        let snap = Snapshot {
            read_ts: tx_id,
            active_txs,
        };
        self.states.insert(tx_id, TxState::Pending);
        self.active.insert(tx_id);
        self.snapshots.insert(tx_id, snap.clone());
        snap
    }

    pub fn snapshot(&self, tx_id: TxId) -> Snapshot {
        if let Some(snap) = self.snapshots.get(&tx_id) {
            return snap.clone();
        }
        Snapshot {
            read_ts: tx_id,
            active_txs: self.collect_active_excluding(tx_id),
        }
    }

    #[inline]
    pub fn min_active_tx(&self) -> TxId {
        self.active.iter().next().copied().unwrap_or(TxId(u64::MAX))
    }

    #[inline(always)]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    pub fn stage(&mut self, tx_id: TxId, commit_ts: TxId, participants: Vec<ParticipantKey>) {
        self.commit_to_tx.insert(commit_ts, tx_id);
        self.states.insert(
            tx_id,
            TxState::Staging {
                commit_ts,
                participants,
            },
        );
    }

    pub fn commit(&mut self, tx_id: TxId, commit_ts: TxId) {
        self.commit_to_tx.insert(commit_ts, tx_id);
        self.states.insert(tx_id, TxState::Committed(commit_ts));
        self.active.remove(&tx_id);
        self.snapshots.remove(&tx_id);
        if self.states.len() >= self.next_gc_at {
            self.gc_committed_cold();
        }
    }

    #[cold]
    #[inline(never)]
    fn gc_committed_cold(&mut self) {
        let min_active = self.min_active_tx();
        let commit_to_tx = &mut self.commit_to_tx;
        self.states.retain(|&tx_id, state| {
            if let TxState::Committed(commit_ts) = *state
                && tx_id < min_active
                && commit_ts < min_active
            {
                commit_to_tx.remove(&commit_ts);
                return false;
            }
            true
        });
        self.next_gc_at = self
            .states
            .len()
            .saturating_mul(2)
            .max(TX_TABLE_GC_THRESHOLD);
    }

    pub fn abort(&mut self, tx_id: TxId) {
        self.states.insert(tx_id, TxState::Aborted);
        self.active.remove(&tx_id);
        self.snapshots.remove(&tx_id);
    }

    #[inline]
    pub fn status(&self, tx_id: TxId) -> Option<&TxState> {
        self.states.get(&tx_id)
    }

    #[inline]
    pub fn status_for_intent(&self, intent_tx: TxId) -> Option<&TxState> {
        if let Some(st) = self.states.get(&intent_tx) {
            return Some(st);
        }
        let orig = self.commit_to_tx.get(&intent_tx)?;
        self.states.get(orig)
    }

    #[inline]
    pub fn is_committed_ts(&self, ts: TxId) -> bool {
        if ts.0 == TX_ID_NONE {
            return true;
        }
        if let Some(&orig) = self.commit_to_tx.get(&ts) {
            return matches!(
                self.states.get(&orig),
                Some(TxState::Committed(_) | TxState::Staging { .. })
            );
        }
        match self.states.get(&ts) {
            Some(TxState::Committed(_)) | None => true,
            Some(TxState::Pending | TxState::Staging { .. } | TxState::Aborted) => false,
        }
    }

    fn collect_active_excluding(&self, read_ts: TxId) -> Vec<TxId> {
        if self.active.is_empty()
            || (self.active.len() == 1 && self.active.contains(&read_ts))
        {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(self.active.len());
        for &id in &self.active {
            if id == read_ts {
                continue;
            }
            match self.states.get(&id) {
                Some(TxState::Staging { commit_ts, .. }) if *commit_ts <= read_ts => {}
                _ => out.push(id),
            }
        }
        out
    }
}
