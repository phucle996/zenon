#[cfg(all(target_arch = "aarch64", any(target_os = "linux", target_os = "macos")))]
mod aarch64;
#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
mod x86_64;

use std::fmt;
use std::sync::Arc;

use zenon_core::{ColType, CpuArch, CpuIsa, CpuIsaLevel, Value, cached_cpu_isa};

use crate::sql::ast::{BinOpAst, UnaryOpAst};
use crate::plan::ir::{BoundExpr, PhysicalPlan};

pub const MAX_JIT_COLS: usize = 16;
pub const MAX_JIT_PARAMS: usize = 16;
pub const MAX_JIT_DEPTH: u8 = 14;
pub const MAX_JIT_IN_LIST: usize = 16;

pub type JitFilterFn = unsafe extern "C" fn(
    col_ptrs: *const *const i64,
    null_ptrs: *const *const u64,
    row_count: usize,
    in_sel: *const u16,
    out_sel: *mut u16,
    params: *const i64,
) -> usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JitPlanMeta {
    pub col_indices: [u16; MAX_JIT_COLS],
    pub col_count: u8,
    pub param_indices: [u16; MAX_JIT_PARAMS],
    pub param_count: u8,
    pub requires_non_null_for_tribool: bool,
}

impl JitPlanMeta {
    fn new() -> Self {
        Self {
            col_indices: [0; MAX_JIT_COLS],
            col_count: 0,
            param_indices: [0; MAX_JIT_PARAMS],
            param_count: 0,
            requires_non_null_for_tribool: false,
        }
    }

    fn intern_col(&mut self, col_idx: u16) -> Option<u8> {
        for i in 0..self.col_count as usize {
            if self.col_indices[i] == col_idx {
                return Some(i as u8);
            }
        }
        let slot = self.col_count as usize;
        if slot >= MAX_JIT_COLS {
            return None;
        }
        self.col_indices[slot] = col_idx;
        self.col_count += 1;
        Some(slot as u8)
    }

    fn intern_param(&mut self, param_idx: u16) -> Option<u8> {
        for i in 0..self.param_count as usize {
            if self.param_indices[i] == param_idx {
                return Some(i as u8);
            }
        }
        let slot = self.param_count as usize;
        if slot >= MAX_JIT_PARAMS {
            return None;
        }
        self.param_indices[slot] = param_idx;
        self.param_count += 1;
        Some(slot as u8)
    }

    #[inline]
    pub fn find_col_slot(&self, col_idx: u16) -> Option<u8> {
        for i in 0..self.col_count as usize {
            if self.col_indices[i] == col_idx {
                return Some(i as u8);
            }
        }
        None
    }

    #[inline]
    pub fn find_param_slot(&self, param_idx: u16) -> Option<u8> {
        for i in 0..self.param_count as usize {
            if self.param_indices[i] == param_idx {
                return Some(i as u8);
            }
        }
        None
    }
}

pub struct CompiledFilterJit {
    pub meta: JitPlanMeta,
    pub isa_level: CpuIsaLevel,
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    page: x86_64::JitCodePage,
    #[cfg(all(target_arch = "aarch64", any(target_os = "linux", target_os = "macos")))]
    page: aarch64::JitCodePage,
}

impl fmt::Debug for CompiledFilterJit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledFilterJit")
            .field("isa_level", &self.isa_level)
            .field("col_count", &self.meta.col_count)
            .field("param_count", &self.meta.param_count)
            .field(
                "requires_non_null_for_tribool",
                &self.meta.requires_non_null_for_tribool,
            )
            .finish()
    }
}

impl PartialEq for CompiledFilterJit {
    fn eq(&self, other: &Self) -> bool {
        self.meta == other.meta && self.isa_level == other.isa_level
    }
}

impl Eq for CompiledFilterJit {}

impl CompiledFilterJit {
    #[inline(always)]
    pub fn col_indices(&self) -> &[u16] {
        &self.meta.col_indices[..self.meta.col_count as usize]
    }

    #[inline(always)]
    pub fn param_indices(&self) -> &[u16] {
        &self.meta.param_indices[..self.meta.param_count as usize]
    }

    #[inline(always)]
    pub fn requires_non_null_for_tribool(&self) -> bool {
        self.meta.requires_non_null_for_tribool
    }

    #[cfg(any(
        all(target_arch = "x86_64", target_os = "linux"),
        all(target_arch = "aarch64", any(target_os = "linux", target_os = "macos"))
    ))]
    #[inline(always)]
    pub fn entry(&self) -> JitFilterFn {
        self.page.entry()
    }

    #[cfg(not(any(
        all(target_arch = "x86_64", target_os = "linux"),
        all(target_arch = "aarch64", any(target_os = "linux", target_os = "macos"))
    )))]
    pub fn entry(&self) -> JitFilterFn {
        unreachable!("CompiledFilterJit is only constructed on supported JIT architectures")
    }

    #[cfg(any(
        all(target_arch = "x86_64", target_os = "linux"),
        all(target_arch = "aarch64", any(target_os = "linux", target_os = "macos"))
    ))]
    pub fn code_bytes(&self) -> &[u8] {
        self.page.code_bytes()
    }

    #[cfg(not(any(
        all(target_arch = "x86_64", target_os = "linux"),
        all(target_arch = "aarch64", any(target_os = "linux", target_os = "macos"))
    )))]
    pub fn code_bytes(&self) -> &[u8] {
        &[]
    }
}

pub fn compile_filter_jit(expr: &BoundExpr) -> Option<Arc<CompiledFilterJit>> {
    compile_filter_jit_for_isa(expr, cached_cpu_isa())
}

pub fn compile_filter_jit_for_isa(
    expr: &BoundExpr,
    isa: CpuIsa,
) -> Option<Arc<CompiledFilterJit>> {
    match isa.arch {
        #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
        CpuArch::X86_64 => {
            let mut meta = JitPlanMeta::new();
            if !analyze_bool(expr, &mut meta, 0) || meta.col_count == 0 {
                return None;
            }
            let page = x86_64::compile_x86_64_filter(expr, &meta, isa.level)?;
            Some(Arc::new(CompiledFilterJit {
                meta,
                isa_level: isa.level,
                page,
            }))
        }
        #[cfg(all(target_arch = "aarch64", any(target_os = "linux", target_os = "macos")))]
        CpuArch::Aarch64 => {
            let mut meta = JitPlanMeta::new();
            if !analyze_bool(expr, &mut meta, 0) || meta.col_count == 0 {
                return None;
            }
            let page = aarch64::compile_aarch64_filter(expr, &meta, isa.level)?;
            Some(Arc::new(CompiledFilterJit {
                meta,
                isa_level: isa.level,
                page,
            }))
        }
        _ => {
            let _ = expr;
            None
        }
    }
}

pub fn compile_plan_filter_jit(plan: &PhysicalPlan) -> Option<Arc<CompiledFilterJit>> {
    extract_scan_filter(plan).and_then(compile_filter_jit)
}

fn extract_scan_filter(plan: &PhysicalPlan) -> Option<&BoundExpr> {
    match plan {
        PhysicalPlan::ParallelTableScan { filter, .. } => filter.as_ref(),
        PhysicalPlan::Filter { predicate, .. } => Some(predicate),
        PhysicalPlan::Project { input, .. }
        | PhysicalPlan::Distinct { input }
        | PhysicalPlan::Sort { input, .. }
        | PhysicalPlan::Limit { input, .. }
        | PhysicalPlan::RowLock { input, .. } => extract_scan_filter(input),
        _ => None,
    }
}

#[cfg(any(
    all(target_arch = "x86_64", target_os = "linux"),
    all(target_arch = "aarch64", any(target_os = "linux", target_os = "macos"))
))]
fn analyze_bool(expr: &BoundExpr, meta: &mut JitPlanMeta, depth: u8) -> bool {
    if depth >= MAX_JIT_DEPTH {
        return false;
    }
    match expr {
        BoundExpr::Binary {
            op: BinOpAst::And,
            left,
            right,
        } => analyze_bool(left, meta, depth) && analyze_bool(right, meta, depth),
        BoundExpr::Binary {
            op: BinOpAst::Or,
            left,
            right,
        } => {
            meta.requires_non_null_for_tribool = true;
            analyze_bool(left, meta, depth) && analyze_bool(right, meta, depth)
        }
        BoundExpr::Unary {
            op: UnaryOpAst::Not,
            expr,
        } => {
            meta.requires_non_null_for_tribool = true;
            analyze_bool(expr, meta, depth)
        }
        BoundExpr::Binary {
            op:
                BinOpAst::Eq
                | BinOpAst::Neq
                | BinOpAst::Lt
                | BinOpAst::Le
                | BinOpAst::Gt
                | BinOpAst::Ge,
            left,
            right,
        } => analyze_i64(left, meta, depth) && analyze_i64(right, meta, depth + 1),
        BoundExpr::Between {
            expr,
            lo,
            hi,
            negated,
        } => {
            if depth + 2 >= MAX_JIT_DEPTH {
                return false;
            }
            if *negated {
                meta.requires_non_null_for_tribool = true;
            }
            analyze_i64(expr, meta, depth)
                && analyze_i64(lo, meta, depth + 1)
                && analyze_i64(hi, meta, depth + 2)
        }
        BoundExpr::InList {
            expr,
            list,
            negated,
        } => {
            if list.is_empty() || list.len() > MAX_JIT_IN_LIST {
                return false;
            }
            if *negated {
                meta.requires_non_null_for_tribool = true;
            }
            analyze_i64(expr, meta, depth)
                && list.iter().all(|item| analyze_i64(item, meta, depth + 1))
        }
        _ => false,
    }
}

#[cfg(any(
    all(target_arch = "x86_64", target_os = "linux"),
    all(target_arch = "aarch64", any(target_os = "linux", target_os = "macos"))
))]
fn analyze_i64(expr: &BoundExpr, meta: &mut JitPlanMeta, depth: u8) -> bool {
    if depth >= MAX_JIT_DEPTH {
        return false;
    }
    match expr {
        BoundExpr::Col {
            idx,
            col_type: ColType::Int64 | ColType::Timestamp,
        } => meta.intern_col(*idx).is_some(),
        BoundExpr::Literal(Value::Int64(_) | Value::Int32(_) | Value::Timestamp(_)) => true,
        BoundExpr::Param {
            idx,
            expected_type: None | Some(ColType::Int64 | ColType::Timestamp),
        } => meta.intern_param(idx.0).is_some(),
        BoundExpr::Unary {
            op: UnaryOpAst::Neg,
            expr,
        } => analyze_i64(expr, meta, depth),
        BoundExpr::Binary {
            op: BinOpAst::Add | BinOpAst::Sub | BinOpAst::Mul,
            left,
            right,
        } => analyze_i64(left, meta, depth) && analyze_i64(right, meta, depth + 1),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies native x86_64 Micro-JIT compiles compound arithmetic, IN/BETWEEN, NULL rejection, and signed overflow bailout accurately.
    #[test]
    fn jit_x86_64_filter_contract() {
        let expr = BoundExpr::Binary {
            op: BinOpAst::And,
            left: Box::new(BoundExpr::Binary {
                op: BinOpAst::Gt,
                left: Box::new(BoundExpr::Binary {
                    op: BinOpAst::Add,
                    left: Box::new(BoundExpr::Col {
                        idx: 0,
                        col_type: ColType::Int64,
                    }),
                    right: Box::new(BoundExpr::Binary {
                        op: BinOpAst::Mul,
                        left: Box::new(BoundExpr::Col {
                            idx: 1,
                            col_type: ColType::Int64,
                        }),
                        right: Box::new(BoundExpr::Literal(Value::Int64(2))),
                    }),
                }),
                right: Box::new(BoundExpr::Param {
                    idx: crate::plan::ir::ParamIdx(0),
                    expected_type: Some(ColType::Int64),
                }),
            }),
            right: Box::new(BoundExpr::Between {
                expr: Box::new(BoundExpr::Col {
                    idx: 0,
                    col_type: ColType::Int64,
                }),
                lo: Box::new(BoundExpr::Literal(Value::Int64(10))),
                hi: Box::new(BoundExpr::Literal(Value::Int64(50))),
                negated: false,
            }),
        };

        let jit = compile_filter_jit(&expr).expect("x86_64 JIT must compile");
        assert!(!jit.requires_non_null_for_tribool());
        assert_eq!(jit.col_indices(), &[0, 1]);
        assert_eq!(jit.param_indices(), &[0]);

        let c0 = [5i64, 10, 20, 30, 60, 25];
        let c1 = [100i64, 5, 10, 15, 10, 50];
        let null_c1: [u64; 1] = [1u64 << 5];
        let col_ptrs = [c0.as_ptr(), c1.as_ptr()];
        let null_ptrs = [std::ptr::null::<u64>(), null_c1.as_ptr()];
        let params = [25i64];
        let mut out = [0u16; 6];

        // SAFETY: All pointers cover 6 rows and match `jit.meta` column/param layout.
        let n = unsafe {
            (jit.entry())(
                col_ptrs.as_ptr(),
                null_ptrs.as_ptr(),
                6,
                std::ptr::null(),
                out.as_mut_ptr(),
                params.as_ptr(),
            )
        };
        assert_eq!(n, 2);
        assert_eq!(&out[..n], &[2, 3]);

        let ov_c0 = [i64::MAX, 20];
        let ov_c1 = [1i64, 10];
        let ov_ptrs = [ov_c0.as_ptr(), ov_c1.as_ptr()];
        let no_nulls = [std::ptr::null::<u64>(); 2];
        let in_sel = [0u16, 1];
        // SAFETY: Pointers cover 2 rows and `in_sel` indices are within `0..2`.
        let ov_n = unsafe {
            (jit.entry())(
                ov_ptrs.as_ptr(),
                no_nulls.as_ptr(),
                2,
                in_sel.as_ptr(),
                out.as_mut_ptr(),
                params.as_ptr(),
            )
        };
        assert_eq!(ov_n, usize::MAX);

        let v1_isa = CpuIsa {
            arch: CpuArch::X86_64,
            level: CpuIsaLevel::X86_64V1,
            sse42_crc32c: false,
            avx2: false,
            avx512f: false,
            vaes: false,
            rdtscp: false,
            nonstop_tsc: false,
        };
        let v1_jit = compile_filter_jit_for_isa(&expr, v1_isa).expect("v1 fallback must compile");
        assert_eq!(v1_jit.isa_level, CpuIsaLevel::X86_64V1);

        let foreign = CpuIsa {
            arch: CpuArch::Unknown,
            level: CpuIsaLevel::Generic,
            sse42_crc32c: false,
            avx2: false,
            avx512f: false,
            vaes: false,
            rdtscp: false,
            nonstop_tsc: false,
        };
        assert!(compile_filter_jit_for_isa(&expr, foreign).is_none());
    }
}
