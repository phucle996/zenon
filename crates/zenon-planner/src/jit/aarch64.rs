use std::ptr::NonNull;

use zenon_core::CpuIsaLevel;

use crate::sql::ast::{BinOpAst, UnaryOpAst};
use crate::plan::ir::BoundExpr;

use super::{JitFilterFn, JitPlanMeta, MAX_JIT_COLS, MAX_JIT_DEPTH, MAX_JIT_IN_LIST, MAX_JIT_PARAMS};

const JIT_PAGE_BYTES: usize = 16384;

pub(super) struct JitCodePage {
    ptr: NonNull<u8>,
    len: usize,
    code_len: usize,
}

// SAFETY: JitCodePage points to an immutable RX executable mapping after construction.
unsafe impl Send for JitCodePage {}
// SAFETY: Immutable executable machine code is safe to invoke concurrently across threads.
unsafe impl Sync for JitCodePage {}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn pthread_jit_write_protect_np(enabled: libc::c_int);
    fn sys_icache_invalidate(start: *mut libc::c_void, len: libc::size_t);
}

impl JitCodePage {
    pub(super) fn from_code(words: &[u32]) -> Option<Self> {
        let code_len = words.len().checked_mul(4)?;
        if code_len == 0 || code_len > JIT_PAGE_BYTES {
            return None;
        }
        #[cfg(target_os = "macos")]
        let raw = {
            // SAFETY: macOS Apple Silicon requires MAP_JIT with RWX and pthread_jit_write_protect_np toggling.
            unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    JIT_PAGE_BYTES,
                    libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_JIT,
                    -1,
                    0,
                )
            }
        };
        #[cfg(target_os = "linux")]
        let raw = {
            // SAFETY: Anonymous private RW mapping of fixed 16 KiB page; checked against MAP_FAILED.
            unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    JIT_PAGE_BYTES,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            }
        };
        if raw == libc::MAP_FAILED || raw.is_null() {
            return None;
        }

        #[cfg(target_os = "macos")]
        // SAFETY: `raw` is a fresh MAP_JIT mapping and `code_len <= JIT_PAGE_BYTES`.
        unsafe {
            pthread_jit_write_protect_np(0);
            std::ptr::copy_nonoverlapping(words.as_ptr().cast::<u8>(), raw.cast::<u8>(), code_len);
            pthread_jit_write_protect_np(1);
            sys_icache_invalidate(raw, code_len);
        }

        #[cfg(target_os = "linux")]
        // SAFETY: `raw` is a fresh writable mapping and `code_len <= JIT_PAGE_BYTES`; icache flushed after RX transition.
        unsafe {
            std::ptr::copy_nonoverlapping(words.as_ptr().cast::<u8>(), raw.cast::<u8>(), code_len);
            if libc::mprotect(raw, JIT_PAGE_BYTES, libc::PROT_READ | libc::PROT_EXEC) != 0 {
                let _ = libc::munmap(raw, JIT_PAGE_BYTES);
                return None;
            }
            let base = raw as usize;
            let end = base + code_len;
            let mut cur = base & !63usize;
            while cur < end {
                core::arch::asm!("dc cvau, {p}", p = in(reg) cur, options(nostack, preserves_flags));
                cur += 64;
            }
            core::arch::asm!("dsb ish", options(nostack, preserves_flags));
            let mut ic = base & !63usize;
            while ic < end {
                core::arch::asm!("ic ivau, {p}", p = in(reg) ic, options(nostack, preserves_flags));
                ic += 64;
            }
            core::arch::asm!("dsb ish; isb", options(nostack, preserves_flags));
        }

        let ptr = NonNull::new(raw.cast::<u8>())?;
        Some(Self {
            ptr,
            len: JIT_PAGE_BYTES,
            code_len,
        })
    }

    #[inline(always)]
    pub(super) fn entry(&self) -> JitFilterFn {
        // SAFETY: Page is executable RX and contains valid AAPCS64 machine code matching `JitFilterFn`.
        unsafe { std::mem::transmute::<*const u8, JitFilterFn>(self.ptr.as_ptr()) }
    }

    #[inline]
    pub(super) fn code_bytes(&self) -> &[u8] {
        // SAFETY: Page is readable and `code_len <= len`.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.code_len) }
    }
}

impl Drop for JitCodePage {
    fn drop(&mut self) {
        // SAFETY: `ptr` and `len` originate from `libc::mmap` in `JitCodePage::from_code`.
        unsafe {
            let _ = libc::munmap(self.ptr.as_ptr().cast(), self.len);
        }
    }
}

#[derive(Clone, Copy)]
struct Label(usize);

#[derive(Clone, Copy)]
enum BranchKind {
    B,
    BCond(u32),
    Cbz(u32),
    Tbnz { reg: u32, bit: u32 },
}

struct Patch {
    word_idx: usize,
    target: Label,
    kind: BranchKind,
}

const COND_EQ: u32 = 0x0;
const COND_NE: u32 = 0x1;
const COND_LO: u32 = 0x3;
const COND_VS: u32 = 0x6;
const COND_GE: u32 = 0xA;
const COND_LT: u32 = 0xB;
const COND_GT: u32 = 0xC;
const COND_LE: u32 = 0xD;

struct A64Asm {
    words: Vec<u32>,
    labels: Vec<Option<usize>>,
    patches: Vec<Patch>,
    overflow: bool,
}

impl A64Asm {
    fn new() -> Self {
        Self {
            words: Vec::with_capacity(128),
            labels: Vec::with_capacity(32),
            patches: Vec::with_capacity(64),
            overflow: false,
        }
    }

    fn new_label(&mut self) -> Label {
        let id = self.labels.len();
        self.labels.push(None);
        Label(id)
    }

    fn bind(&mut self, label: Label) {
        self.labels[label.0] = Some(self.words.len());
    }

    #[inline]
    fn emit(&mut self, word: u32) {
        if (self.words.len() + 1) * 4 > JIT_PAGE_BYTES {
            self.overflow = true;
            return;
        }
        self.words.push(word);
    }

    fn emit_b(&mut self, target: Label) {
        let idx = self.words.len();
        self.emit(0);
        self.patches.push(Patch {
            word_idx: idx,
            target,
            kind: BranchKind::B,
        });
    }

    fn emit_bcond(&mut self, cond: u32, target: Label) {
        let idx = self.words.len();
        self.emit(0);
        self.patches.push(Patch {
            word_idx: idx,
            target,
            kind: BranchKind::BCond(cond),
        });
    }

    fn emit_cbz(&mut self, reg: u32, target: Label) {
        let idx = self.words.len();
        self.emit(0);
        self.patches.push(Patch {
            word_idx: idx,
            target,
            kind: BranchKind::Cbz(reg),
        });
    }

    fn emit_tbnz(&mut self, reg: u32, bit: u32, target: Label) {
        let idx = self.words.len();
        self.emit(0);
        self.patches.push(Patch {
            word_idx: idx,
            target,
            kind: BranchKind::Tbnz { reg, bit },
        });
    }

    fn emit_mov_reg(&mut self, rd: u32, rm: u32) {
        self.emit(0xAA00_03E0 | (rm << 16) | rd);
    }

    fn emit_mov_imm64(&mut self, rd: u32, imm: i64) {
        let bits = imm as u64;
        if bits == 0 {
            self.emit(0xD280_0000 | rd);
            return;
        }
        let mut first = true;
        for shift in 0u32..4 {
            let chunk = ((bits >> (shift * 16)) & 0xFFFF) as u32;
            if chunk != 0 || (shift == 3 && first) {
                let op = if first { 0xD280_0000 } else { 0xF280_0000 };
                self.emit(op | (shift << 21) | (chunk << 5) | rd);
                first = false;
            }
        }
    }

    fn emit_ldr_uimm(&mut self, rt: u32, rn: u32, slot: u32) {
        self.emit(0xF940_0000 | (slot << 10) | (rn << 5) | rt);
    }

    fn emit_str_uimm(&mut self, rt: u32, rn: u32, slot: u32) {
        self.emit(0xF900_0000 | (slot << 10) | (rn << 5) | rt);
    }

    fn finalize(mut self) -> Option<Vec<u32>> {
        if self.overflow || self.words.len() * 4 > JIT_PAGE_BYTES {
            return None;
        }
        for p in &self.patches {
            let target = self.labels[p.target.0]?;
            let delta = (target as isize) - (p.word_idx as isize);
            let word = match p.kind {
                BranchKind::B => {
                    let imm26 = (delta as i32 as u32) & 0x03FF_FFFF;
                    0x1400_0000 | imm26
                }
                BranchKind::BCond(cond) => {
                    if !(-(1 << 18)..(1 << 18)).contains(&delta) {
                        return None;
                    }
                    let imm19 = (delta as i32 as u32) & 0x0007_FFFF;
                    0x5400_0000 | (imm19 << 5) | (cond & 0xF)
                }
                BranchKind::Cbz(reg) => {
                    if !(-(1 << 18)..(1 << 18)).contains(&delta) {
                        return None;
                    }
                    let imm19 = (delta as i32 as u32) & 0x0007_FFFF;
                    0xB400_0000 | (imm19 << 5) | (reg & 0x1F)
                }
                BranchKind::Tbnz { reg, bit } => {
                    if !(-(1 << 13)..(1 << 13)).contains(&delta) {
                        return None;
                    }
                    let imm14 = (delta as i32 as u32) & 0x3FFF;
                    let b5 = (bit >> 5) & 1;
                    let b40 = bit & 0x1F;
                    0x3700_0000 | (b5 << 31) | (b40 << 19) | (imm14 << 5) | (reg & 0x1F)
                }
            };
            self.words[p.word_idx] = word;
        }
        Some(self.words)
    }
}

pub(super) fn compile_aarch64_filter(
    expr: &BoundExpr,
    meta: &JitPlanMeta,
    isa_level: CpuIsaLevel,
) -> Option<JitCodePage> {
    if isa_level < CpuIsaLevel::Arm64V8 {
        return None;
    }
    let mut a = A64Asm::new();

    let lbl_loop = a.new_label();
    let lbl_dense = a.new_label();
    let lbl_pass = a.new_label();
    let lbl_next = a.new_label();
    let lbl_done = a.new_label();
    let lbl_overflow = a.new_label();

    a.emit(0xD103_83FF);
    a.emit(0xA908_53F3);
    a.emit(0xA909_5BF5);
    a.emit(0xA90A_63F7);
    a.emit(0xA90B_6BF9);
    a.emit(0xA90C_73FB);
    a.emit(0xA90D_7BFD);

    a.emit_mov_reg(19, 0);
    a.emit_mov_reg(20, 1);
    a.emit_mov_reg(21, 2);
    a.emit_mov_reg(22, 3);
    a.emit_mov_reg(23, 4);
    a.emit_mov_reg(24, 5);
    a.emit_mov_imm64(25, 0);
    a.emit_mov_imm64(26, 0);
    a.emit_cbz(21, lbl_done);

    a.bind(lbl_loop);
    a.emit_mov_reg(27, 25);
    a.emit_cbz(22, lbl_dense);
    a.emit(0x7879_7ADB);
    a.bind(lbl_dense);

    if !meta.requires_non_null_for_tribool {
        for slot in 0..meta.col_count {
            let lbl_not_null = a.new_label();
            a.emit_ldr_uimm(9, 20, slot as u32);
            a.emit_cbz(9, lbl_not_null);
            a.emit(0xD346_FF6A);
            a.emit(0xF86A_7929);
            a.emit(0x9240_176A);
            a.emit(0x9ACA_2529);
            a.emit_tbnz(9, 0, lbl_next);
            a.bind(lbl_not_null);
        }
    }

    emit_bool(&mut a, expr, meta, lbl_pass, lbl_next, lbl_overflow, 0)?;

    a.bind(lbl_pass);
    a.emit(0x783A_7AFB);
    a.emit(0x9100_075A);

    a.bind(lbl_next);
    a.emit(0x9100_0739);
    a.emit(0xEB15_033F);
    a.emit_bcond(COND_LO, lbl_loop);

    a.bind(lbl_done);
    a.emit_mov_reg(0, 26);
    emit_epilogue(&mut a);

    a.bind(lbl_overflow);
    a.emit(0x9280_0000);
    emit_epilogue(&mut a);

    let words = a.finalize()?;
    JitCodePage::from_code(&words)
}

fn emit_epilogue(a: &mut A64Asm) {
    a.emit(0xA948_53F3);
    a.emit(0xA949_5BF5);
    a.emit(0xA94A_63F7);
    a.emit(0xA94B_6BF9);
    a.emit(0xA94C_73FB);
    a.emit(0xA94D_7BFD);
    a.emit(0x9103_83FF);
    a.emit(0xD65F_03C0);
}

fn emit_bool(
    a: &mut A64Asm,
    expr: &BoundExpr,
    meta: &JitPlanMeta,
    on_true: Label,
    on_false: Label,
    on_overflow: Label,
    depth: u8,
) -> Option<()> {
    if depth >= MAX_JIT_DEPTH {
        return None;
    }
    match expr {
        BoundExpr::Binary {
            op: BinOpAst::And,
            left,
            right,
        } => {
            let lbl_rhs = a.new_label();
            emit_bool(a, left, meta, lbl_rhs, on_false, on_overflow, depth)?;
            a.bind(lbl_rhs);
            emit_bool(a, right, meta, on_true, on_false, on_overflow, depth)
        }
        BoundExpr::Binary {
            op: BinOpAst::Or,
            left,
            right,
        } => {
            let lbl_rhs = a.new_label();
            emit_bool(a, left, meta, on_true, lbl_rhs, on_overflow, depth)?;
            a.bind(lbl_rhs);
            emit_bool(a, right, meta, on_true, on_false, on_overflow, depth)
        }
        BoundExpr::Unary {
            op: UnaryOpAst::Not,
            expr,
        } => emit_bool(a, expr, meta, on_false, on_true, on_overflow, depth),
        BoundExpr::Binary { op, left, right } => {
            let cond = match op {
                BinOpAst::Eq => COND_EQ,
                BinOpAst::Neq => COND_NE,
                BinOpAst::Lt => COND_LT,
                BinOpAst::Le => COND_LE,
                BinOpAst::Gt => COND_GT,
                BinOpAst::Ge => COND_GE,
                _ => return None,
            };
            emit_i64(a, left, meta, on_overflow, depth)?;
            a.emit_str_uimm(0, 31, depth as u32);
            emit_i64(a, right, meta, on_overflow, depth + 1)?;
            a.emit_ldr_uimm(9, 31, depth as u32);
            a.emit(0xEB00_013F);
            a.emit_bcond(cond, on_true);
            a.emit_b(on_false);
            Some(())
        }
        BoundExpr::Between {
            expr,
            lo,
            hi,
            negated,
        } => {
            if depth + 2 >= MAX_JIT_DEPTH {
                return None;
            }
            emit_i64(a, expr, meta, on_overflow, depth)?;
            a.emit_str_uimm(0, 31, depth as u32);
            emit_i64(a, lo, meta, on_overflow, depth + 1)?;
            a.emit_str_uimm(0, 31, (depth + 1) as u32);
            emit_i64(a, hi, meta, on_overflow, depth + 2)?;
            a.emit_ldr_uimm(9, 31, depth as u32);
            a.emit_ldr_uimm(10, 31, (depth + 1) as u32);
            let (hit, miss) = if *negated {
                (on_false, on_true)
            } else {
                (on_true, on_false)
            };
            a.emit(0xEB0A_013F);
            a.emit_bcond(COND_LT, miss);
            a.emit(0xEB00_013F);
            a.emit_bcond(COND_LE, hit);
            a.emit_b(miss);
            Some(())
        }
        BoundExpr::InList {
            expr,
            list,
            negated,
        } => {
            if list.is_empty() || list.len() > MAX_JIT_IN_LIST {
                return None;
            }
            emit_i64(a, expr, meta, on_overflow, depth)?;
            a.emit_str_uimm(0, 31, depth as u32);
            let (hit, miss) = if *negated {
                (on_false, on_true)
            } else {
                (on_true, on_false)
            };
            for item in list {
                emit_i64(a, item, meta, on_overflow, depth + 1)?;
                a.emit_ldr_uimm(9, 31, depth as u32);
                a.emit(0xEB00_013F);
                a.emit_bcond(COND_EQ, hit);
            }
            a.emit_b(miss);
            Some(())
        }
        _ => None,
    }
}

fn emit_i64(
    a: &mut A64Asm,
    expr: &BoundExpr,
    meta: &JitPlanMeta,
    on_overflow: Label,
    depth: u8,
) -> Option<()> {
    if depth >= MAX_JIT_DEPTH {
        return None;
    }
    match expr {
        BoundExpr::Col { idx, .. } => {
            let slot = meta.find_col_slot(*idx)?;
            if slot as usize >= MAX_JIT_COLS {
                return None;
            }
            a.emit_ldr_uimm(9, 19, slot as u32);
            a.emit(0xF87B_7920);
            Some(())
        }
        BoundExpr::Literal(v) => {
            let imm = v.as_i64()?;
            a.emit_mov_imm64(0, imm);
            Some(())
        }
        BoundExpr::Param { idx, .. } => {
            let slot = meta.find_param_slot(idx.0)?;
            if slot as usize >= MAX_JIT_PARAMS {
                return None;
            }
            a.emit_ldr_uimm(0, 24, slot as u32);
            Some(())
        }
        BoundExpr::Unary {
            op: UnaryOpAst::Neg,
            expr,
        } => {
            emit_i64(a, expr, meta, on_overflow, depth)?;
            a.emit(0xEB00_03E0);
            a.emit_bcond(COND_VS, on_overflow);
            Some(())
        }
        BoundExpr::Binary { op, left, right } => {
            emit_i64(a, left, meta, on_overflow, depth)?;
            a.emit_str_uimm(0, 31, depth as u32);
            emit_i64(a, right, meta, on_overflow, depth + 1)?;
            a.emit_mov_reg(9, 0);
            a.emit_ldr_uimm(0, 31, depth as u32);
            match op {
                BinOpAst::Add => {
                    a.emit(0xAB09_0000);
                    a.emit_bcond(COND_VS, on_overflow);
                }
                BinOpAst::Sub => {
                    a.emit(0xEB09_0000);
                    a.emit_bcond(COND_VS, on_overflow);
                }
                BinOpAst::Mul => {
                    a.emit(0x9B09_7C0B);
                    a.emit(0x9B49_7C0C);
                    a.emit(0xEB8B_FD9F);
                    a.emit_bcond(COND_NE, on_overflow);
                    a.emit_mov_reg(0, 11);
                }
                _ => return None,
            }
            Some(())
        }
        _ => None,
    }
}
