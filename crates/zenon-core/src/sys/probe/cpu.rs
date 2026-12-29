use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::CoreId;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CpuArch {
    Unknown = 0,
    X86_64 = 1,
    Aarch64 = 2,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CpuIsaLevel {
    Generic = 0,
    X86_64V1 = 1,
    X86_64V2 = 2,
    X86_64V3 = 3,
    X86_64V4 = 4,
    Arm64V8 = 10,
    Arm64V82 = 11,
}

impl CpuIsaLevel {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::X86_64V1 => "x86_64-v1",
            Self::X86_64V2 => "x86_64-v2",
            Self::X86_64V3 => "x86_64-v3",
            Self::X86_64V4 => "x86_64-v4",
            Self::Arm64V8 => "arm64-v8",
            Self::Arm64V82 => "arm64-v8.2",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuIsa {
    pub arch: CpuArch,
    pub level: CpuIsaLevel,
    pub sse42_crc32c: bool,
    pub avx2: bool,
    pub avx512f: bool,
    pub vaes: bool,
    pub rdtscp: bool,
    pub nonstop_tsc: bool,
}

static CACHED_CPU_ISA: OnceLock<CpuIsa> = OnceLock::new();

#[inline]
pub fn cached_cpu_isa() -> CpuIsa {
    *CACHED_CPU_ISA.get_or_init(probe_isa)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorePlan {
    pub logical_cpus: u16,
    pub physical_cores: u16,
    pub numa_nodes: u16,
    pub cache_line_bytes: u16,
    pub l1d_kib: u32,
    pub l2_kib: u32,
    pub l3_kib: u32,
    pub hugepages_2m_total: u64,
    pub hugepages_2m_free: u64,
    pub thp_enabled: bool,
    pub frontline_cores: Vec<CoreId>,
    pub logistics_cores: Vec<CoreId>,
}

pub fn probe_isa() -> CpuIsa {
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let flags_line = cpuinfo
        .lines()
        .find(|line| line.starts_with("flags") || line.starts_with("Features"))
        .and_then(|line| line.split_once(':'))
        .map(|(_, rhs)| rhs)
        .unwrap_or("");
    let has_flag = |name: &str| flags_line.split_whitespace().any(|tok| tok == name);

    #[cfg(target_arch = "x86_64")]
    let (arch, level, sse42_crc32c, avx2, avx512f, vaes) = {
        let sse42 = std::is_x86_feature_detected!("sse4.2");
        let popcnt = std::is_x86_feature_detected!("popcnt");
        let cx16 = std::is_x86_feature_detected!("cmpxchg16b");
        let avx2 = std::is_x86_feature_detected!("avx2");
        let bmi1 = std::is_x86_feature_detected!("bmi1");
        let bmi2 = std::is_x86_feature_detected!("bmi2");
        let fma = std::is_x86_feature_detected!("fma");
        let avx512f = std::is_x86_feature_detected!("avx512f");
        let avx512bw = std::is_x86_feature_detected!("avx512bw");
        let avx512dq = std::is_x86_feature_detected!("avx512dq");
        let avx512vl = std::is_x86_feature_detected!("avx512vl");
        let vaes = std::is_x86_feature_detected!("vaes");
        let v2 = sse42 && popcnt && cx16;
        let v3 = v2 && avx2 && bmi1 && bmi2 && fma;
        let v4 = v3 && avx512f && avx512bw && avx512dq && avx512vl;
        let level = if v4 {
            CpuIsaLevel::X86_64V4
        } else if v3 {
            CpuIsaLevel::X86_64V3
        } else if v2 {
            CpuIsaLevel::X86_64V2
        } else {
            CpuIsaLevel::X86_64V1
        };
        (CpuArch::X86_64, level, sse42, avx2, avx512f, vaes)
    };

    #[cfg(target_arch = "aarch64")]
    let (arch, level, sse42_crc32c, avx2, avx512f, vaes) = {
        let has_v82 = cfg!(target_os = "macos")
            || (has_flag("atomics") && has_flag("crc32"));
        let level = if has_v82 {
            CpuIsaLevel::Arm64V82
        } else {
            CpuIsaLevel::Arm64V8
        };
        (CpuArch::Aarch64, level, false, false, false, false)
    };

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let (arch, level, sse42_crc32c, avx2, avx512f, vaes) =
        (CpuArch::Unknown, CpuIsaLevel::Generic, false, false, false, false);

    CpuIsa {
        arch,
        level,
        sse42_crc32c,
        avx2,
        avx512f,
        vaes,
        rdtscp: has_flag("rdtscp"),
        nonstop_tsc: has_flag("nonstop_tsc"),
    }
}

fn parse_cpu_list(raw: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for part in raw.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) = (start_s.parse::<u16>(), end_s.parse::<u16>()) {
                for id in start..=end {
                    out.push(id);
                }
            }
        } else if let Ok(id) = part.parse::<u16>() {
            out.push(id);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn parse_cache_size_kib(raw: &str) -> u32 {
    let s = raw.trim();
    if let Some(v) = s.strip_suffix('K') {
        v.parse::<u32>().unwrap_or(0)
    } else if let Some(v) = s.strip_suffix('M') {
        v.parse::<u32>().unwrap_or(0).saturating_mul(1024)
    } else if let Some(v) = s.strip_suffix('G') {
        v.parse::<u32>().unwrap_or(0).saturating_mul(1024 * 1024)
    } else {
        s.parse::<u32>().unwrap_or(0) / 1024
    }
}

pub fn probe_cpu() -> CorePlan {
    let mut online_cpus = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/devices/system/cpu") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            let Some(num_s) = s.strip_prefix("cpu") else {
                continue;
            };
            let Ok(id) = num_s.parse::<u16>() else {
                continue;
            };
            let online_path = entry.path().join("online");
            if let Ok(status) = fs::read_to_string(&online_path)
                && status.trim() == "0"
            {
                continue;
            }
            online_cpus.push(id);
        }
    }
    online_cpus.sort_unstable();
    if online_cpus.is_empty() {
        let count = std::thread::available_parallelism()
            .map(|n| n.get() as u16)
            .unwrap_or(1);
        online_cpus.extend(0..count);
    }

    let mut visited = Vec::with_capacity(online_cpus.len());
    let mut physical_groups = 0u16;

    for &cpu in &online_cpus {
        if visited.contains(&cpu) {
            continue;
        }
        let siblings_path =
            format!("/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list");
        let mut siblings = fs::read_to_string(&siblings_path)
            .map(|s| parse_cpu_list(&s))
            .unwrap_or_default();
        siblings.retain(|id| online_cpus.contains(id));
        if siblings.is_empty() {
            siblings.push(cpu);
        }
        physical_groups = physical_groups.saturating_add(1);
        visited.extend(siblings);
    }

    let frontline_cores: Vec<CoreId> = online_cpus.iter().map(|&id| CoreId(id)).collect();
    let logistics_cores = frontline_cores.clone();

    let mut numa_nodes = 0u16;
    if let Ok(entries) = fs::read_dir("/sys/devices/system/node") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            if let Some(num_s) = s.strip_prefix("node")
                && num_s.parse::<u16>().is_ok()
            {
                numa_nodes = numa_nodes.saturating_add(1);
            }
        }
    }
    let numa_nodes = numa_nodes.max(1);

    let first_cpu = online_cpus[0];
    let mut cache_line_bytes = 64u16;
    let mut l1d_kib = 0u32;
    let mut l2_kib = 0u32;
    let mut l3_kib = 0u32;
    let cache_dir = format!("/sys/devices/system/cpu/cpu{first_cpu}/cache");
    if let Ok(entries) = fs::read_dir(&cache_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(line_s) = fs::read_to_string(p.join("coherency_line_size"))
                && let Ok(val) = line_s.trim().parse::<u16>()
                && val > 0
            {
                cache_line_bytes = val;
            }
            let level = fs::read_to_string(p.join("level"))
                .ok()
                .and_then(|s| s.trim().parse::<u8>().ok())
                .unwrap_or(0);
            let kind = fs::read_to_string(p.join("type")).unwrap_or_default();
            let size_kib = fs::read_to_string(p.join("size"))
                .map(|s| parse_cache_size_kib(&s))
                .unwrap_or(0);
            match (level, kind.trim()) {
                (1, "Data") => l1d_kib = size_kib,
                (2, _) => l2_kib = size_kib,
                (3, _) => l3_kib = size_kib,
                _ => {}
            }
        }
    }

    let mut hugepages_2m_total = 0u64;
    let mut hugepages_2m_free = 0u64;
    let mut hugepage_size_kib = 2048u64;
    if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("HugePages_Total:") {
                hugepages_2m_total = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("HugePages_Free:") {
                hugepages_2m_free = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("Hugepagesize:") {
                hugepage_size_kib = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(2048);
            }
        }
    }
    if hugepage_size_kib != 2048 {
        let hp2m = Path::new("/sys/kernel/mm/hugepages/hugepages-2048kB");
        hugepages_2m_total = fs::read_to_string(hp2m.join("nr_hugepages"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        hugepages_2m_free = fs::read_to_string(hp2m.join("free_hugepages"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
    }

    let thp_enabled = fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled")
        .map(|s| s.contains("[always]") || s.contains("[madvise]"))
        .unwrap_or(false);

    CorePlan {
        logical_cpus: online_cpus.len() as u16,
        physical_cores: physical_groups.max(1),
        numa_nodes,
        cache_line_bytes,
        l1d_kib,
        l2_kib,
        l3_kib,
        hugepages_2m_total,
        hugepages_2m_free,
        thp_enabled,
        frontline_cores,
        logistics_cores,
    }
}
