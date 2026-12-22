use zenon_core::CoreClock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnalyzeMode {
    Off,
    Shallow,
    Perf,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PmuMode {
    HardwarePmu,
    RusageFallback,
    #[default]
    Disabled,
}

impl PmuMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HardwarePmu => "hardware_pmu",
            Self::RusageFallback => "rusage_fallback",
            Self::Disabled => "disabled",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PmuCounters {
    pub mode: PmuMode,
    pub cycles: u64,
    pub instructions: u64,
    pub branches: u64,
    pub branch_misses: u64,
    pub cache_refs: u64,
    pub cache_misses: u64,
    pub l1d_load_misses: u64,
    pub dtlb_load_misses: u64,
    pub ctx_switches: u64,
    pub page_faults: u64,
    pub user_us: u64,
    pub sys_us: u64,
}

impl PmuCounters {
    pub fn merge_from(&mut self, other: &Self) {
        if self.mode == PmuMode::Disabled {
            self.mode = other.mode;
        }
        self.cycles = self.cycles.saturating_add(other.cycles);
        self.instructions = self.instructions.saturating_add(other.instructions);
        self.branches = self.branches.saturating_add(other.branches);
        self.branch_misses = self.branch_misses.saturating_add(other.branch_misses);
        self.cache_refs = self.cache_refs.saturating_add(other.cache_refs);
        self.cache_misses = self.cache_misses.saturating_add(other.cache_misses);
        self.l1d_load_misses = self.l1d_load_misses.saturating_add(other.l1d_load_misses);
        self.dtlb_load_misses = self.dtlb_load_misses.saturating_add(other.dtlb_load_misses);
        self.ctx_switches = self.ctx_switches.saturating_add(other.ctx_switches);
        self.page_faults = self.page_faults.saturating_add(other.page_faults);
        self.user_us = self.user_us.saturating_add(other.user_us);
        self.sys_us = self.sys_us.saturating_add(other.sys_us);
    }

    pub fn format_line(&self, prefix: &str) -> String {
        match self.mode {
            PmuMode::HardwarePmu => {
                let ipc = if self.cycles > 0 {
                    self.instructions as f64 / self.cycles as f64
                } else {
                    0.0
                };
                let br_pct = if self.branches > 0 {
                    (self.branch_misses as f64 * 100.0) / self.branches as f64
                } else {
                    0.0
                };
                let cache_pct = if self.cache_refs > 0 {
                    (self.cache_misses as f64 * 100.0) / self.cache_refs as f64
                } else {
                    0.0
                };
                format!(
                    "{prefix}pmu=hardware_pmu cycles={} insns={} ipc={ipc:.2} branch_miss={br_pct:.2}% cache_miss={cache_pct:.2}% l1d_miss={} dtlb_miss={} ctx_sw={} page_faults={} user_us={} sys_us={}",
                    self.cycles,
                    self.instructions,
                    self.l1d_load_misses,
                    self.dtlb_load_misses,
                    self.ctx_switches,
                    self.page_faults,
                    self.user_us,
                    self.sys_us
                )
            }
            PmuMode::RusageFallback => {
                format!(
                    "{prefix}pmu=rusage_fallback user_us={} sys_us={} ctx_sw={} page_faults={}",
                    self.user_us, self.sys_us, self.ctx_switches, self.page_faults
                )
            }
            PmuMode::Disabled => format!("{prefix}pmu=disabled"),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PerfEventAttr {
    type_: u32,
    size: u32,
    config: u64,
    sample_period_or_freq: u64,
    sample_type: u64,
    read_format: u64,
    flags: u64,
    wakeup_events: u32,
    bp_type: u32,
    config1: u64,
    config2: u64,
    branch_sample_type: u64,
    sample_regs_user: u64,
    sample_stack_user: u32,
    clockid: i32,
    sample_regs_intr: u64,
    aux_watermark: u32,
    sample_max_stack: u16,
    __reserved_2: u16,
    aux_sample_size: u32,
    __reserved_3: u32,
}

impl PerfEventAttr {
    fn new(type_: u32, config: u64, disabled: bool) -> Self {
        // QUIRK: Bit 0 = disabled, bit 5 = exclude_kernel, bit 6 = exclude_hv.
        let flags = (if disabled { 1u64 } else { 0u64 }) | (1u64 << 5) | (1u64 << 6);
        Self {
            type_,
            size: std::mem::size_of::<Self>() as u32,
            config,
            sample_period_or_freq: 0,
            sample_type: 0,
            read_format: 0,
            flags,
            wakeup_events: 0,
            bp_type: 0,
            config1: 0,
            config2: 0,
            branch_sample_type: 0,
            sample_regs_user: 0,
            sample_stack_user: 0,
            clockid: 0,
            sample_regs_intr: 0,
            aux_watermark: 0,
            sample_max_stack: 0,
            __reserved_2: 0,
            aux_sample_size: 0,
            __reserved_3: 0,
        }
    }
}

const PERF_TYPE_HARDWARE: u32 = 0;
const PERF_TYPE_SOFTWARE: u32 = 1;
const PERF_TYPE_HW_CACHE: u32 = 3;

const PERF_COUNT_HW_CPU_CYCLES: u64 = 0;
const PERF_COUNT_HW_INSTRUCTIONS: u64 = 1;
const PERF_COUNT_HW_CACHE_REFERENCES: u64 = 2;
const PERF_COUNT_HW_CACHE_MISSES: u64 = 3;
const PERF_COUNT_HW_BRANCH_INSTRUCTIONS: u64 = 4;
const PERF_COUNT_HW_BRANCH_MISSES: u64 = 5;

const PERF_COUNT_SW_PAGE_FAULTS: u64 = 2;
const PERF_COUNT_SW_CONTEXT_SWITCHES: u64 = 3;

const fn hw_cache_config(cache: u64, op: u64, result: u64) -> u64 {
    cache | (op << 8) | (result << 16)
}

const PERF_HW_CACHE_L1D_READ_MISS: u64 = hw_cache_config(0, 0, 1);
const PERF_HW_CACHE_DTLB_READ_MISS: u64 = hw_cache_config(3, 0, 1);

const PERF_EVENT_IOC_ENABLE: libc::c_ulong = 0x2400;
const PERF_EVENT_IOC_DISABLE: libc::c_ulong = 0x2401;
const PERF_EVENT_IOC_RESET: libc::c_ulong = 0x2403;
const PERF_IOC_FLAG_GROUP: libc::c_ulong = 1;

fn open_perf_fd(type_: u32, config: u64, group_fd: i32, disabled: bool) -> i32 {
    let mut attr = PerfEventAttr::new(type_, config, disabled);
    // SAFETY: Linux perf_event_open syscall with valid attr struct, pid=0 (current thread), cpu=-1.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &mut attr as *mut PerfEventAttr,
            0 as libc::pid_t,
            -1 as libc::c_int,
            group_fd as libc::c_int,
            0 as libc::c_ulong,
        )
    };
    if fd < 0 { -1 } else { fd as i32 }
}

fn read_perf_fd(fd: i32) -> u64 {
    if fd < 0 {
        return 0;
    }
    let mut val = 0u64;
    // SAFETY: Reading 8 bytes from a valid perf_event_open file descriptor.
    let rc = unsafe { libc::read(fd, (&mut val as *mut u64).cast::<libc::c_void>(), 8) };
    if rc == 8 { val } else { 0 }
}

fn thread_rusage() -> libc::rusage {
    // SAFETY: Zero-initialized rusage struct passed to Linux getrusage(RUSAGE_THREAD).
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: ru points to valid writable libc::rusage.
    let _ = unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut ru) };
    ru
}

#[inline]
fn timeval_us(tv: libc::timeval) -> u64 {
    (tv.tv_sec.max(0) as u64)
        .saturating_mul(1_000_000)
        .saturating_add(tv.tv_usec.max(0) as u64)
}

pub struct PmuSession {
    mode: PmuMode,
    leader_fd: i32,
    fds: [i32; 9],
    start_ru: libc::rusage,
}

impl PmuSession {
    pub fn start(enabled: bool) -> Self {
        let start_ru = thread_rusage();
        if !enabled {
            return Self {
                mode: PmuMode::Disabled,
                leader_fd: -1,
                fds: [-1; 9],
                start_ru,
            };
        }

        let leader_fd = open_perf_fd(PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES, -1, true);
        if leader_fd < 0 {
            return Self {
                mode: PmuMode::RusageFallback,
                leader_fd: -1,
                fds: [-1; 9],
                start_ru,
            };
        }

        let fds = [
            open_perf_fd(
                PERF_TYPE_HARDWARE,
                PERF_COUNT_HW_INSTRUCTIONS,
                leader_fd,
                false,
            ),
            open_perf_fd(
                PERF_TYPE_HARDWARE,
                PERF_COUNT_HW_BRANCH_INSTRUCTIONS,
                leader_fd,
                false,
            ),
            open_perf_fd(
                PERF_TYPE_HARDWARE,
                PERF_COUNT_HW_BRANCH_MISSES,
                leader_fd,
                false,
            ),
            open_perf_fd(
                PERF_TYPE_HARDWARE,
                PERF_COUNT_HW_CACHE_REFERENCES,
                leader_fd,
                false,
            ),
            open_perf_fd(
                PERF_TYPE_HARDWARE,
                PERF_COUNT_HW_CACHE_MISSES,
                leader_fd,
                false,
            ),
            open_perf_fd(PERF_TYPE_HW_CACHE, PERF_HW_CACHE_L1D_READ_MISS, -1, false),
            open_perf_fd(PERF_TYPE_HW_CACHE, PERF_HW_CACHE_DTLB_READ_MISS, -1, false),
            open_perf_fd(
                PERF_TYPE_SOFTWARE,
                PERF_COUNT_SW_CONTEXT_SWITCHES,
                -1,
                false,
            ),
            open_perf_fd(PERF_TYPE_SOFTWARE, PERF_COUNT_SW_PAGE_FAULTS, -1, false),
        ];

        // SAFETY: leader_fd is a valid perf group leader FD.
        unsafe {
            libc::ioctl(leader_fd, PERF_EVENT_IOC_RESET, PERF_IOC_FLAG_GROUP);
            libc::ioctl(leader_fd, PERF_EVENT_IOC_ENABLE, PERF_IOC_FLAG_GROUP);
        }
        for &fd in &fds[5..] {
            if fd >= 0 {
                // SAFETY: fd is a valid standalone perf_event_open FD.
                unsafe {
                    libc::ioctl(fd, PERF_EVENT_IOC_RESET, 0 as libc::c_ulong);
                    libc::ioctl(fd, PERF_EVENT_IOC_ENABLE, 0 as libc::c_ulong);
                }
            }
        }

        Self {
            mode: PmuMode::HardwarePmu,
            leader_fd,
            fds,
            start_ru,
        }
    }

    pub fn finish(self) -> PmuCounters {
        let end_ru = thread_rusage();
        let user_us =
            timeval_us(end_ru.ru_utime).saturating_sub(timeval_us(self.start_ru.ru_utime));
        let sys_us = timeval_us(end_ru.ru_stime).saturating_sub(timeval_us(self.start_ru.ru_stime));
        let ru_ctx = (end_ru.ru_nvcsw + end_ru.ru_nivcsw)
            .saturating_sub(self.start_ru.ru_nvcsw + self.start_ru.ru_nivcsw)
            .max(0) as u64;
        let ru_faults = (end_ru.ru_minflt + end_ru.ru_majflt)
            .saturating_sub(self.start_ru.ru_minflt + self.start_ru.ru_majflt)
            .max(0) as u64;

        if self.mode != PmuMode::HardwarePmu {
            return PmuCounters {
                mode: self.mode,
                ctx_switches: ru_ctx,
                page_faults: ru_faults,
                user_us,
                sys_us,
                ..PmuCounters::default()
            };
        }

        // SAFETY: leader_fd is valid when mode == HardwarePmu.
        unsafe {
            libc::ioctl(self.leader_fd, PERF_EVENT_IOC_DISABLE, PERF_IOC_FLAG_GROUP);
        }
        for &fd in &self.fds[5..] {
            if fd >= 0 {
                // SAFETY: fd is a valid standalone perf_event_open FD.
                unsafe {
                    libc::ioctl(fd, PERF_EVENT_IOC_DISABLE, 0 as libc::c_ulong);
                }
            }
        }

        let sw_ctx = if self.fds[7] >= 0 {
            read_perf_fd(self.fds[7])
        } else {
            ru_ctx
        };
        let sw_faults = if self.fds[8] >= 0 {
            read_perf_fd(self.fds[8])
        } else {
            ru_faults
        };

        PmuCounters {
            mode: PmuMode::HardwarePmu,
            cycles: read_perf_fd(self.leader_fd),
            instructions: read_perf_fd(self.fds[0]),
            branches: read_perf_fd(self.fds[1]),
            branch_misses: read_perf_fd(self.fds[2]),
            cache_refs: read_perf_fd(self.fds[3]),
            cache_misses: read_perf_fd(self.fds[4]),
            l1d_load_misses: read_perf_fd(self.fds[5]),
            dtlb_load_misses: read_perf_fd(self.fds[6]),
            ctx_switches: sw_ctx,
            page_faults: sw_faults,
            user_us,
            sys_us,
        }
    }
}

impl Drop for PmuSession {
    fn drop(&mut self) {
        for &fd in &self.fds {
            if fd >= 0 {
                // SAFETY: Closing owned perf_event_open FD exactly once on drop.
                unsafe {
                    libc::close(fd);
                }
            }
        }
        if self.leader_fd >= 0 {
            // SAFETY: Closing owned perf group leader FD exactly once on drop.
            unsafe {
                libc::close(self.leader_fd);
            }
        }
    }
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
