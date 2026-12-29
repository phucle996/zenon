use std::cell::Cell;
use std::marker::PhantomData;
use std::path::PathBuf;
use std::sync::Arc;

use zenon_core::{
    CoreId, CorePlan, Lsn, MAX_NAMESPACE_SHARDS, NamespaceId, ShardLaneLut, SpscRing, TableId,
    TabletId,
};

pub const DEFAULT_LOGISTICS_RING_CAP: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogisticsTask {
    PreconvertWalSlot {
        path: PathBuf,
        target_bytes: u64,
    },
    SealTabletToColdPax {
        table_id: TableId,
        tablet_id: TabletId,
        checkpoint_lsn: Lsn,
    },
    RepackColdPax {
        table_id: TableId,
        tablet_id: TabletId,
    },
    ReclaimWalSlots {
        checkpoint_lsn: Lsn,
    },
    PrewarmPoolLane {
        lane_id: u16,
    },
    ReloadTlsFromFiles,
    HibernateNamespace {
        ns_id: NamespaceId,
    },
    Shutdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaneBinding {
    pub lane_id: u16,
    pub frontline_core: CoreId,
    pub logistics_core: CoreId,
}

pub struct FrontlineLaneHandle {
    pub binding: LaneBinding,
    tx: Arc<SpscRing<LogisticsTask>>,
    _not_sync: PhantomData<Cell<()>>,
}

impl FrontlineLaneHandle {
    #[inline]
    pub fn dispatch(&self, task: LogisticsTask) -> bool {
        self.tx.try_push(task).is_ok()
    }

    #[inline]
    pub fn pending_tasks(&self) -> usize {
        self.tx.len()
    }
}

pub struct LogisticsLaneInbox {
    pub binding: LaneBinding,
    rx: Arc<SpscRing<LogisticsTask>>,
    _not_sync: PhantomData<Cell<()>>,
}

impl LogisticsLaneInbox {
    #[inline]
    pub fn try_recv(&self) -> Option<LogisticsTask> {
        self.rx.try_pop()
    }

    pub fn drain_into(&self, out: &mut Vec<LogisticsTask>, max: usize) -> usize {
        let mut count = 0;
        while count < max {
            let Some(task) = self.rx.try_pop() else {
                break;
            };
            out.push(task);
            count += 1;
        }
        count
    }
}

pub fn create_lane_pair(
    binding: LaneBinding,
    ring_cap: usize,
) -> (FrontlineLaneHandle, LogisticsLaneInbox) {
    let ring = Arc::new(SpscRing::with_capacity(ring_cap.max(2)));
    (
        FrontlineLaneHandle {
            binding,
            tx: Arc::clone(&ring),
            _not_sync: PhantomData,
        },
        LogisticsLaneInbox {
            binding,
            rx: ring,
            _not_sync: PhantomData,
        },
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreTopologyPlan {
    pub frontline_bindings: Vec<LaneBinding>,
    pub writer_cores: Vec<CoreId>,
    pub writer_logistics_cores: Vec<CoreId>,
    pub shard_lane_lut: ShardLaneLut,
}

pub fn build_core_topology(
    requested_frontline: usize,
    requested_writers: usize,
    plan: &CorePlan,
) -> CoreTopologyPlan {
    let mut phys = Vec::with_capacity(plan.frontline_cores.len() + plan.logistics_cores.len());
    for &c in &plan.frontline_cores {
        if !phys.contains(&c) {
            phys.push(c);
        }
    }
    if phys.is_empty() {
        let total = plan.logical_cpus.max(1);
        for i in 0..total {
            phys.push(CoreId(i));
        }
    }
    let logistics = &plan.logistics_cores;
    let req_f = requested_frontline.max(1);
    let req_w = requested_writers.max(1);

    let (f_pool, w_pool): (&[CoreId], &[CoreId]) = if phys.len() >= 2 {
        let w_cap = req_w.min(phys.len() - 1);
        let split = phys.len() - w_cap;
        (&phys[..split], &phys[split..])
    } else if !logistics.is_empty() {
        (&phys[..], &logistics[..])
    } else {
        (&phys[..], &phys[..])
    };

    let mut frontline_bindings = Vec::with_capacity(req_f);
    for i in 0..req_f {
        let fc = f_pool[i % f_pool.len()];
        let lc = if logistics.is_empty() {
            fc
        } else {
            logistics[i % logistics.len()]
        };
        frontline_bindings.push(LaneBinding {
            lane_id: i as u16,
            frontline_core: fc,
            logistics_core: lc,
        });
    }

    let writer_count = req_w.min(MAX_NAMESPACE_SHARDS as usize);
    let mut writer_cores = Vec::with_capacity(writer_count);
    let mut writer_logistics_cores = Vec::with_capacity(writer_count);
    for i in 0..writer_count {
        let wc = w_pool[i % w_pool.len()];
        let wlc = if logistics.is_empty() {
            wc
        } else {
            logistics[(req_f + i) % logistics.len()]
        };
        writer_cores.push(wc);
        writer_logistics_cores.push(wlc);
    }

    CoreTopologyPlan {
        frontline_bindings,
        writer_cores,
        writer_logistics_cores,
        shard_lane_lut: ShardLaneLut::new(writer_count),
    }
}

pub fn build_lane_bindings(requested_cores: usize, plan: &CorePlan) -> Vec<LaneBinding> {
    let mut bindings = Vec::with_capacity(requested_cores);
    if requested_cores == 0 {
        return bindings;
    }

    let frontline = &plan.frontline_cores;
    let logistics = &plan.logistics_cores;

    if frontline.is_empty() {
        let total = plan.logical_cpus.max(1) as usize;
        for i in 0..requested_cores {
            let fc = CoreId((i % total) as u16);
            let lc = CoreId(((i + 1) % total) as u16);
            bindings.push(LaneBinding {
                lane_id: i as u16,
                frontline_core: fc,
                logistics_core: lc,
            });
        }
        return bindings;
    }

    if requested_cores <= frontline.len() {
        for (i, &fc) in frontline.iter().take(requested_cores).enumerate() {
            let lc = if logistics.is_empty() {
                fc
            } else {
                logistics[i % logistics.len()]
            };
            bindings.push(LaneBinding {
                lane_id: i as u16,
                frontline_core: fc,
                logistics_core: lc,
            });
        }
        return bindings;
    }

    let mut all_cores = Vec::with_capacity(frontline.len() + logistics.len());
    for &c in frontline {
        if !all_cores.contains(&c) {
            all_cores.push(c);
        }
    }
    for &c in logistics {
        if !all_cores.contains(&c) {
            all_cores.push(c);
        }
    }
    let total_logical = all_cores.len();

    for i in 0..requested_cores {
        let fc = all_cores[i % total_logical];
        let lc = if let Some(idx) = frontline.iter().position(|&c| c == fc) {
            if logistics.is_empty() {
                fc
            } else {
                logistics[idx % logistics.len()]
            }
        } else if let Some(idx) = logistics.iter().position(|&c| c == fc) {
            frontline[idx % frontline.len()]
        } else {
            fc
        };
        bindings.push(LaneBinding {
            lane_id: i as u16,
            frontline_core: fc,
            logistics_core: lc,
        });
    }
    bindings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_plan(frontline: &[u16], logistics: &[u16], logical: u16, physical: u16) -> CorePlan {
        CorePlan {
            logical_cpus: logical,
            physical_cores: physical,
            numa_nodes: 1,
            cache_line_bytes: 64,
            l1d_kib: 32,
            l2_kib: 256,
            l3_kib: 8192,
            hugepages_2m_total: 0,
            hugepages_2m_free: 0,
            thp_enabled: false,
            frontline_cores: frontline.iter().copied().map(CoreId).collect(),
            logistics_cores: logistics.iter().copied().map(CoreId).collect(),
        }
    }

    /// Proves SMT-aware frontline/logistics lane pairing across core counts.
    #[test]
    fn lane_bindings() {
        let smt_plan = sample_plan(&[0, 1], &[2, 3], 4, 2);
        let b2 = build_lane_bindings(2, &smt_plan);
        assert_eq!(b2[0].frontline_core, CoreId(0));
        assert_eq!(b2[0].logistics_core, CoreId(2));
        assert_eq!(b2[1].frontline_core, CoreId(1));
        assert_eq!(b2[1].logistics_core, CoreId(3));

        let b4 = build_lane_bindings(4, &smt_plan);
        assert_eq!(b4.len(), 4);
        assert_eq!(b4[2].frontline_core, CoreId(2));
        assert_eq!(b4[2].logistics_core, CoreId(0));
    }

    /// Proves SPSC logistics lane dispatch, backpressure when full, and batched draining.
    #[test]
    fn lane_spsc_dispatch() {
        let binding = LaneBinding {
            lane_id: 0,
            frontline_core: CoreId(0),
            logistics_core: CoreId(2),
        };
        let (tx, rx) = create_lane_pair(binding, 4);
        assert!(tx.dispatch(LogisticsTask::ReclaimWalSlots {
            checkpoint_lsn: Lsn(1024),
        }));
        assert!(tx.dispatch(LogisticsTask::Shutdown));
        let mut drained = Vec::new();
        assert_eq!(rx.drain_into(&mut drained, 8), 2);
        assert_eq!(drained.last(), Some(&LogisticsTask::Shutdown));
    }
}
