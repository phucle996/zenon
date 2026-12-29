use std::ptr::NonNull;

use zenon_core::CpuIsaLevel;

use crate::sql::ast::{BinOpAst, UnaryOpAst};
use crate::plan::ir::BoundExpr;

use super::{JitFilterFn, JitPlanMeta, MAX_JIT_COLS, MAX_JIT_DEPTH, MAX_JIT_IN_LIST, MAX_JIT_PARAMS};

const JIT_PAGE_BYTES: usize = 4096;

pub(super) struct JitCodePage {
    ptr: NonNull<u8>,
    len: usize,
    code_len: usize,
}

// SAFETY: JitCodePage points to an immutable PROT_READ | PROT_EXEC mmap region after construction.
unsafe impl Send for JitCodePage {}
// SAFETY: Immutable executable machine code is safe to invoke concurrently across threads.
unsafe impl Sync for JitCodePage {}

impl JitCodePage {
    pub(super) fn from_code(code: &[u8]) -> Option<Self> {
        if code.is_empty() || code.len() > JIT_PAGE_BYTES {
            return None;
        }
        // SAFETY: Anonymous private RW mapping of fixed 4 KiB page; checked against MAP_FAILED.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                JIT_PAGE_BYTES,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED || raw.is_null() {
            return None;
        }
        // SAFETY: `raw` is a fresh writable 4 KiB mapping and `code.len() <= JIT_PAGE_BYTES`.
        unsafe {
            std::ptr::copy_nonoverlapping(code.as_ptr(), raw.cast::<u8>(), code.len());
            if libc::mprotect(raw, JIT_PAGE_BYTES, libc::PROT_READ | libc::PROT_EXEC) != 0 {
                let _ = libc::munmap(raw, JIT_PAGE_BYTES);
                return None;
            }
        }
        let ptr = NonNull::new(raw.cast::<u8>())?;
        Some(Self {
            ptr,
            len: JIT_PAGE_BYTES,
            code_len: code.len(),
        })
    }

    #[inline(always)]
    pub(super) fn entry(&self) -> JitFilterFn {
        // SAFETY: Page is PROT_READ | PROT_EXEC and contains valid System V AMD64 machine code matching `JitFilterFn`.
        unsafe { std::mem::transmute::<*const u8, JitFilterFn>(self.ptr.as_ptr()) }
    }

    #[inline]
    pub(super) fn code_bytes(&self) -> &[u8] {
        // SAFETY: Page is PROT_READ | PROT_EXEC and `code_len <= len`.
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

struct Patch {
    disp_offset: usize,
    target: Label,
}

struct X64Asm {
    buf: Vec<u8>,
    labels: Vec<Option<usize>>,
    patches: Vec<Patch>,
    overflow: bool,
}

impl X64Asm {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(512),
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
        self.labels[label.0] = Some(self.buf.len());
    }

    #[inline]
    fn emit(&mut self, bytes: &[u8]) {
        if self.buf.len() + bytes.len() > JIT_PAGE_BYTES {
            self.overflow = true;
            return;
        }
        self.buf.extend_from_slice(bytes);
    }

    #[inline]
    fn emit_u32(&mut self, v: u32) {
        self.emit(&v.to_le_bytes());
    }

    #[inline]
    fn emit_u64(&mut self, v: u64) {
        self.emit(&v.to_le_bytes());
    }

    fn emit_jmp(&mut self, target: Label) {
        self.emit(&[0xE9]);
        let disp_offset = self.buf.len();
        self.emit_u32(0);
        self.patches.push(Patch {
            disp_offset,
            target,
        });
    }

    fn emit_jcc(&mut self, cc: u8, target: Label) {
        self.emit(&[0x0F, cc]);
        let disp_offset = self.buf.len();
        self.emit_u32(0);
        self.patches.push(Patch {
            disp_offset,
            target,
        });
    }

    fn emit_mov_imm64_rax(&mut self, imm: i64) {
        if imm == 0 {
            self.emit(&[0x31, 0xC0]);
        } else if let Ok(imm32) = i32::try_from(imm) {
            self.emit(&[0x48, 0xC7, 0xC0]);
            self.emit_u32(imm32 as u32);
        } else {
            self.emit(&[0x48, 0xB8]);
            self.emit_u64(imm as u64);
        }
    }

    fn emit_store_temp(&mut self, depth: u8) {
        let disp = (depth as usize) * 8;
        self.emit(&[0x48, 0x89, 0x44, 0x24, disp as u8]);
    }

    fn emit_load_temp_rax(&mut self, depth: u8) {
        let disp = (depth as usize) * 8;
        self.emit(&[0x48, 0x8B, 0x44, 0x24, disp as u8]);
    }

    fn emit_load_temp_r10(&mut self, depth: u8) {
        let disp = (depth as usize) * 8;
        self.emit(&[0x4C, 0x8B, 0x54, 0x24, disp as u8]);
    }

    fn emit_load_temp_r11(&mut self, depth: u8) {
        let disp = (depth as usize) * 8;
        self.emit(&[0x4C, 0x8B, 0x5C, 0x24, disp as u8]);
    }

    fn finalize(mut self) -> Option<Vec<u8>> {
        if self.overflow || self.buf.len() > JIT_PAGE_BYTES {
            return None;
        }
        for p in &self.patches {
            let target_off = self.labels[p.target.0]?;
            let next_rip = p.disp_offset + 4;
            let rel = (target_off as isize) - (next_rip as isize);
            let rel32 = i32::try_from(rel).ok()?;
            self.buf[p.disp_offset..p.disp_offset + 4].copy_from_slice(&rel32.to_le_bytes());
        }
        Some(self.buf)
    }
}

const CC_O: u8 = 0x80;
const CC_B: u8 = 0x82;
const CC_E: u8 = 0x84;
const CC_NE: u8 = 0x85;
const CC_L: u8 = 0x8C;
const CC_GE: u8 = 0x8D;
const CC_LE: u8 = 0x8E;
const CC_G: u8 = 0x8F;

pub(super) fn compile_x86_64_filter(
    expr: &BoundExpr,
    meta: &JitPlanMeta,
    isa_level: CpuIsaLevel,
) -> Option<JitCodePage> {
    if !(CpuIsaLevel::X86_64V1..=CpuIsaLevel::X86_64V4).contains(&isa_level) {
        return None;
    }
    let mut a = X64Asm::new();

    let lbl_loop = a.new_label();
    let lbl_dense = a.new_label();
    let lbl_pass = a.new_label();
    let lbl_next = a.new_label();
    let lbl_done = a.new_label();
    let lbl_overflow = a.new_label();

    a.emit(&[0x53, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57]);
    a.emit(&[0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00]);
    a.emit(&[0x49, 0x89, 0xFC]);
    a.emit(&[0x49, 0x89, 0xF5]);
    a.emit(&[0x49, 0x89, 0xD6]);
    a.emit(&[0x49, 0x89, 0xCF]);
    a.emit(&[0x4C, 0x89, 0xC3]);
    a.emit(&[0x4C, 0x89, 0xCD]);
    a.emit(&[0x45, 0x31, 0xC0]);
    a.emit(&[0x45, 0x31, 0xC9]);
    a.emit(&[0x4D, 0x85, 0xF6]);
    a.emit_jcc(CC_E, lbl_done);

    a.bind(lbl_loop);
    a.emit(&[0x4C, 0x89, 0xC7]);
    a.emit(&[0x4D, 0x85, 0xFF]);
    a.emit_jcc(CC_E, lbl_dense);
    a.emit(&[0x43, 0x0F, 0xB7, 0x3C, 0x47]);
    a.bind(lbl_dense);

    if !meta.requires_non_null_for_tribool {
        for slot in 0..meta.col_count {
            let lbl_not_null = a.new_label();
            let disp = slot * 8;
            a.emit(&[0x49, 0x8B, 0x45, disp]);
            a.emit(&[0x48, 0x85, 0xC0]);
            a.emit_jcc(CC_E, lbl_not_null);
            a.emit(&[0x48, 0x89, 0xF9]);
            a.emit(&[0x48, 0xC1, 0xE9, 0x06]);
            a.emit(&[0x48, 0x8B, 0x04, 0xC8]);
            a.emit(&[0x48, 0x0F, 0xA3, 0xF8]);
            a.emit_jcc(CC_B, lbl_next);
            a.bind(lbl_not_null);
        }
    }

    emit_bool(&mut a, expr, meta, lbl_pass, lbl_next, lbl_overflow, 0)?;

    a.bind(lbl_pass);
    a.emit(&[0x66, 0x42, 0x89, 0x3C, 0x4B]);
    a.emit(&[0x49, 0xFF, 0xC1]);

    a.bind(lbl_next);
    a.emit(&[0x49, 0xFF, 0xC0]);
    a.emit(&[0x4D, 0x39, 0xF0]);
    a.emit_jcc(CC_B, lbl_loop);

    a.bind(lbl_done);
    a.emit(&[0x4C, 0x89, 0xC8]);
    a.emit(&[0x48, 0x81, 0xC4, 0x80, 0x00, 0x00, 0x00]);
    a.emit(&[0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5D, 0x5B, 0xC3]);

    a.bind(lbl_overflow);
    a.emit(&[0x48, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF]);
    a.emit(&[0x48, 0x81, 0xC4, 0x80, 0x00, 0x00, 0x00]);
    a.emit(&[0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5D, 0x5B, 0xC3]);

    let code = a.finalize()?;
    JitCodePage::from_code(&code)
}

fn emit_bool(
    a: &mut X64Asm,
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
            let cc = match op {
                BinOpAst::Eq => CC_E,
                BinOpAst::Neq => CC_NE,
                BinOpAst::Lt => CC_L,
                BinOpAst::Le => CC_LE,
                BinOpAst::Gt => CC_G,
                BinOpAst::Ge => CC_GE,
                _ => return None,
            };
            emit_i64(a, left, meta, on_overflow, depth)?;
            a.emit_store_temp(depth);
            emit_i64(a, right, meta, on_overflow, depth + 1)?;
            a.emit_load_temp_r10(depth);
            a.emit(&[0x49, 0x39, 0xC2]);
            a.emit_jcc(cc, on_true);
            a.emit_jmp(on_false);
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
            a.emit_store_temp(depth);
            emit_i64(a, lo, meta, on_overflow, depth + 1)?;
            a.emit_store_temp(depth + 1);
            emit_i64(a, hi, meta, on_overflow, depth + 2)?;
            a.emit_load_temp_r10(depth);
            a.emit_load_temp_r11(depth + 1);
            let (hit, miss) = if *negated {
                (on_false, on_true)
            } else {
                (on_true, on_false)
            };
            a.emit(&[0x4D, 0x39, 0xDA]);
            a.emit_jcc(CC_L, miss);
            a.emit(&[0x49, 0x39, 0xC2]);
            a.emit_jcc(CC_LE, hit);
            a.emit_jmp(miss);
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
            a.emit_store_temp(depth);
            let (hit, miss) = if *negated {
                (on_false, on_true)
            } else {
                (on_true, on_false)
            };
            for item in list {
                emit_i64(a, item, meta, on_overflow, depth + 1)?;
                a.emit_load_temp_r10(depth);
                a.emit(&[0x49, 0x39, 0xC2]);
                a.emit_jcc(CC_E, hit);
            }
            a.emit_jmp(miss);
            Some(())
        }
        _ => None,
    }
}

fn emit_i64(
    a: &mut X64Asm,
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
            let disp = slot * 8;
            a.emit(&[0x4D, 0x8B, 0x5C, 0x24, disp]);
            a.emit(&[0x49, 0x8B, 0x04, 0xFB]);
            Some(())
        }
        BoundExpr::Literal(v) => {
            let imm = v.as_i64()?;
            a.emit_mov_imm64_rax(imm);
            Some(())
        }
        BoundExpr::Param { idx, .. } => {
            let slot = meta.find_param_slot(idx.0)?;
            if slot as usize >= MAX_JIT_PARAMS {
                return None;
            }
            let disp = slot * 8;
            a.emit(&[0x48, 0x8B, 0x45, disp]);
            Some(())
        }
        BoundExpr::Unary {
            op: UnaryOpAst::Neg,
            expr,
        } => {
            emit_i64(a, expr, meta, on_overflow, depth)?;
            a.emit(&[0x48, 0xF7, 0xD8]);
            a.emit_jcc(CC_O, on_overflow);
            Some(())
        }
        BoundExpr::Binary { op, left, right } => {
            emit_i64(a, left, meta, on_overflow, depth)?;
            a.emit_store_temp(depth);
            emit_i64(a, right, meta, on_overflow, depth + 1)?;
            a.emit(&[0x49, 0x89, 0xC2]);
            a.emit_load_temp_rax(depth);
            match op {
                BinOpAst::Add => {
                    a.emit(&[0x4C, 0x01, 0xD0]);
                    a.emit_jcc(CC_O, on_overflow);
                }
                BinOpAst::Sub => {
                    a.emit(&[0x4C, 0x29, 0xD0]);
                    a.emit_jcc(CC_O, on_overflow);
                }
                BinOpAst::Mul => {
                    a.emit(&[0x49, 0x0F, 0xAF, 0xC2]);
                    a.emit_jcc(CC_O, on_overflow);
                }
                _ => return None,
            }
            Some(())
        }
        _ => None,
    }
}
