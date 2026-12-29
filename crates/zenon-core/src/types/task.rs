use crate::{Result, ZenonError};

pub const TASK_FLAG_HIGH_PRIORITY: u8 = 1 << 0;
pub const TASK_FLAG_READ_ONLY: u8 = 1 << 1;
pub const TASK_FLAG_REUSED_SKIP: u8 = 1 << 2;
pub const TASK_FLAG_NEEDS_IO_LANE: u8 = 1 << 3;

pub const TARGET_CORE_ANY: u16 = u16::MAX;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubTaskKind {
    SqlPointLookup = 1,
    SqlIndexScan = 2,
    SqlTableScan = 3,
    SqlDml = 4,
    SqlBatchPipeline = 5,
    BackupChunk = 16,
    BackupCommitManifest = 17,
    MaintenanceSeal = 32,
    MaintenanceRepack = 33,
    MaintenancePitr = 34,
}

impl SubTaskKind {
    #[inline(always)]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::SqlPointLookup),
            2 => Some(Self::SqlIndexScan),
            3 => Some(Self::SqlTableScan),
            4 => Some(Self::SqlDml),
            5 => Some(Self::SqlBatchPipeline),
            16 => Some(Self::BackupChunk),
            17 => Some(Self::BackupCommitManifest),
            32 => Some(Self::MaintenanceSeal),
            33 => Some(Self::MaintenanceRepack),
            34 => Some(Self::MaintenancePitr),
            _ => None,
        }
    }
}

#[repr(C, align(64))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubTaskDesc {
    pub task_id: u64,
    pub offset: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub sub_id: u32,
    pub ns_id: u32,
    pub fuel_cost: u32,
    pub payload_len: u32,
    pub source_idx: u32,
    pub part_index: u32,
    pub part_count: u32,
    pub kind: u8,
    pub flags: u8,
    pub target_core: u16,
}

const _: () = assert!(std::mem::size_of::<SubTaskDesc>() == 64);
const _: () = assert!(std::mem::align_of::<SubTaskDesc>() == 64);

impl SubTaskDesc {
    #[inline(always)]
    pub const fn is_high_priority(&self) -> bool {
        (self.flags & TASK_FLAG_HIGH_PRIORITY) != 0
    }

    #[inline(always)]
    pub const fn priority_bit(&self) -> usize {
        (self.flags & TASK_FLAG_HIGH_PRIORITY) as usize
    }

    #[inline(always)]
    pub const fn is_reused_skip(&self) -> bool {
        (self.flags & TASK_FLAG_REUSED_SKIP) != 0
    }

    #[inline(always)]
    pub const fn needs_io_lane(&self) -> bool {
        (self.flags & TASK_FLAG_NEEDS_IO_LANE) != 0
    }

    #[inline(always)]
    pub const fn kind_enum(&self) -> Option<SubTaskKind> {
        SubTaskKind::from_u8(self.kind)
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CronSpec {
    pub minutes: u64,
    pub hours: u32,
    pub days_of_month: u32,
    pub months: u16,
    pub days_of_week: u8,
    _pad: u8,
}

const _: () = assert!(std::mem::size_of::<CronSpec>() == 24);

impl CronSpec {
    pub fn parse(expr: &str) -> Result<Self> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(ZenonError::InvalidArg(format!(
                "cron expression must have 5 fields (min hour dom mon dow), got {}",
                fields.len()
            )));
        }
        let minutes = parse_cron_field(fields[0], 0, 59)?;
        let hours = parse_cron_field(fields[1], 0, 23)? as u32;
        let days_of_month = parse_cron_field(fields[2], 1, 31)? as u32;
        let months = parse_cron_field(fields[3], 1, 12)? as u16;
        let raw_dow = parse_cron_field(fields[4], 0, 7)?;
        let mut days_of_week = (raw_dow & 0x7F) as u8;
        if (raw_dow & (1u64 << 7)) != 0 {
            days_of_week |= 1 << 0;
        }
        Ok(Self {
            minutes,
            hours,
            days_of_month,
            months,
            days_of_week,
            _pad: 0,
        })
    }

    #[inline]
    pub const fn matches_unix_secs(&self, unix_secs: u64) -> bool {
        let days = (unix_secs / 86_400) as i64;
        let rem = unix_secs % 86_400;
        let hour = (rem / 3_600) as u32;
        let minute = ((rem % 3_600) / 60) as u32;
        let (_, month, dom) = civil_from_days(days);
        let dow = ((days + 4).rem_euclid(7)) as u32;
        ((self.minutes >> minute) & 1) != 0
            && ((self.hours >> hour) & 1) != 0
            && ((self.days_of_month >> dom) & 1) != 0
            && ((self.months >> month) & 1) != 0
            && ((self.days_of_week >> dow) & 1) != 0
    }
}

#[inline]
pub const fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

fn parse_cron_field(field: &str, min: u32, max: u32) -> Result<u64> {
    if field.is_empty() {
        return Err(ZenonError::InvalidArg("empty cron field".into()));
    }
    let mut mask = 0u64;
    for part in field.split(',') {
        let (range_part, step) = match part.split_once('/') {
            Some((lhs, rhs)) => {
                let s = rhs
                    .parse::<u32>()
                    .map_err(|_| ZenonError::InvalidArg(format!("invalid cron step: {part}")))?;
                if s == 0 {
                    return Err(ZenonError::InvalidArg("cron step must be > 0".into()));
                }
                (lhs, s)
            }
            None => (part, 1u32),
        };
        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a, b)) = range_part.split_once('-') {
            let lo = a
                .parse::<u32>()
                .map_err(|_| ZenonError::InvalidArg(format!("invalid cron bound: {part}")))?;
            let hi = b
                .parse::<u32>()
                .map_err(|_| ZenonError::InvalidArg(format!("invalid cron bound: {part}")))?;
            if lo < min || hi > max || lo > hi {
                return Err(ZenonError::InvalidArg(format!(
                    "cron range {lo}-{hi} out of bounds {min}..={max}"
                )));
            }
            (lo, hi)
        } else {
            let val = range_part
                .parse::<u32>()
                .map_err(|_| ZenonError::InvalidArg(format!("invalid cron value: {part}")))?;
            if val < min || val > max {
                return Err(ZenonError::InvalidArg(format!(
                    "cron value {val} out of bounds {min}..={max}"
                )));
            }
            (val, val)
        };
        let mut cur = start;
        while cur <= end {
            mask |= 1u64 << cur;
            cur = cur.saturating_add(step);
        }
    }
    if mask == 0 {
        return Err(ZenonError::InvalidArg(format!(
            "cron field matched no values: {field}"
        )));
    }
    Ok(mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies 5-field cron bitmask parsing (wildcards, steps, ranges, Sunday=0/7) and O(1) matching.
    #[test]
    fn cron_parse_and_match() {
        let c = CronSpec::parse("*/15 2 * * 0,7").unwrap();
        assert!(c.matches_unix_secs(1_767_493_800));
        assert!(!c.matches_unix_secs(1_767_493_860));
        assert!(!c.matches_unix_secs(1_767_497_400));
        assert!(CronSpec::parse("*/0 * * * *").is_err());
        assert!(CronSpec::parse("60 * * * *").is_err());
    }
}
