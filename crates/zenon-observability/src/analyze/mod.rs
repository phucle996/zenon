mod pmu;

use zenon_core::CoreClock;

pub use pmu::{PmuCounters, PmuMode, PmuSession};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnalyzeMode {
    Off,
    Shallow,
    Perf,
}

#[derive(Debug, Clone, Default)]
pub struct OpTiming {
    pub op_name: &'static str,
    pub batches: u64,
    pub rows_in: u64,
    pub rows_out: u64,
    pub elapsed_ns: u64,
}

#[derive(Debug, Clone)]
pub struct WorkerAnalyzeStats {
    pub worker_id: u16,
    pub batches: u64,
    pub rows_scanned: u64,
    pub elapsed_ns: u64,
    pub op_stats: Vec<OpTiming>,
    pub pmu: Option<PmuCounters>,
}

pub trait TapeProbe {
    fn on_scan_batch(&mut self, rows: usize);
    fn on_op_start(&mut self, op_idx: usize) -> u64;
    fn on_op_end(
        &mut self,
        op_idx: usize,
        op_name: &'static str,
        rows_in: usize,
        rows_out: usize,
        t0: u64,
    );
}

#[derive(Default)]
pub struct NoopProbe;

impl TapeProbe for NoopProbe {
    #[inline(always)]
    fn on_scan_batch(&mut self, _rows: usize) {}

    #[inline(always)]
    fn on_op_start(&mut self, _op_idx: usize) -> u64 {
        0
    }

    #[inline(always)]
    fn on_op_end(
        &mut self,
        _op_idx: usize,
        _op_name: &'static str,
        _rows_in: usize,
        _rows_out: usize,
        _t0: u64,
    ) {
    }
}

pub struct ActiveTapeProbe {
    worker_id: u16,
    start_ns: u64,
    batches: u64,
    rows_scanned: u64,
    op_stats: Vec<OpTiming>,
    pmu: Option<PmuSession>,
}

impl ActiveTapeProbe {
    pub fn start(worker_id: u16, op_count: usize, mode: AnalyzeMode) -> Self {
        let pmu = if mode == AnalyzeMode::Perf {
            Some(PmuSession::start(true))
        } else {
            None
        };
        Self {
            worker_id,
            start_ns: CoreClock::now_ns(),
            batches: 0,
            rows_scanned: 0,
            op_stats: vec![OpTiming::default(); op_count],
            pmu,
        }
    }

    pub fn finish(self) -> WorkerAnalyzeStats {
        let elapsed_ns = CoreClock::now_ns().saturating_sub(self.start_ns);
        let pmu = self.pmu.map(PmuSession::finish);
        WorkerAnalyzeStats {
            worker_id: self.worker_id,
            batches: self.batches,
            rows_scanned: self.rows_scanned,
            elapsed_ns,
            op_stats: self.op_stats,
            pmu,
        }
    }
}

impl TapeProbe for ActiveTapeProbe {
    #[inline]
    fn on_scan_batch(&mut self, rows: usize) {
        self.batches += 1;
        self.rows_scanned += rows as u64;
    }

    #[inline]
    fn on_op_start(&mut self, _op_idx: usize) -> u64 {
        CoreClock::now_ns()
    }

    #[inline]
    fn on_op_end(
        &mut self,
        op_idx: usize,
        op_name: &'static str,
        rows_in: usize,
        rows_out: usize,
        t0: u64,
    ) {
        let dt = CoreClock::now_ns().saturating_sub(t0);
        if let Some(st) = self.op_stats.get_mut(op_idx) {
            st.op_name = op_name;
            st.batches += 1;
            st.rows_in += rows_in as u64;
            st.rows_out += rows_out as u64;
            st.elapsed_ns += dt;
        }
    }
}

#[derive(Debug, Clone)]
pub struct QueryAnalyzeReport {
    pub mode: AnalyzeMode,
    pub total_us: u64,
    pub build_arena_us: u64,
    pub worker_exec_us: u64,
    pub finalize_us: u64,
    pub dop: usize,
    pub arena_bytes: usize,
    pub rows_returned: usize,
    pub batches_yielded: u64,
    pub workers: Vec<WorkerAnalyzeStats>,
    pub coordinator_pmu: Option<PmuCounters>,
}

impl QueryAnalyzeReport {
    pub fn format_lines(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(8 + self.workers.len() * 2);
        let mode_str = match self.mode {
            AnalyzeMode::Off => "off",
            AnalyzeMode::Shallow => "shallow",
            AnalyzeMode::Perf => "perf",
        };
        out.push(format!(
            "Execution: mode={mode_str}, rows={}, batches_yielded={}, dop={}, arena_bytes={}, total={}us (build={}us, worker={}us, finalize={}us)",
            self.rows_returned,
            self.batches_yielded,
            self.dop,
            self.arena_bytes,
            self.total_us,
            self.build_arena_us,
            self.worker_exec_us,
            self.finalize_us
        ));

        if !self.workers.is_empty() {
            let op_count = self.workers[0].op_stats.len();
            for oi in 0..op_count {
                let mut name = "";
                let mut batches = 0u64;
                let mut rows_in = 0u64;
                let mut rows_out = 0u64;
                let mut elapsed_ns = 0u64;
                for w in &self.workers {
                    if let Some(st) = w.op_stats.get(oi) {
                        if !st.op_name.is_empty() {
                            name = st.op_name;
                        }
                        batches += st.batches;
                        rows_in += st.rows_in;
                        rows_out += st.rows_out;
                        elapsed_ns += st.elapsed_ns;
                    }
                }
                if !name.is_empty() {
                    out.push(format!(
                        "  Op[{oi}] {name}: batches={batches}, rows_in={rows_in}, rows_out={rows_out}, time={}us",
                        elapsed_ns / 1000
                    ));
                }
            }
        }

        if self.mode == AnalyzeMode::Perf {
            let mut total_pmu = PmuCounters::default();
            if let Some(c) = &self.coordinator_pmu {
                total_pmu.merge_from(c);
            }
            for w in &self.workers {
                if let Some(p) = &w.pmu {
                    total_pmu.merge_from(p);
                }
            }
            out.push(total_pmu.format_line("  Perf [total]: "));
            for w in &self.workers {
                if let Some(p) = &w.pmu {
                    out.push(p.format_line(&format!(
                        "  Perf [worker={} scanned={} time={}us]: ",
                        w.worker_id,
                        w.rows_scanned,
                        w.elapsed_ns / 1000
                    )));
                }
            }
        }

        out
    }
}
