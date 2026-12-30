use std::ffi::{CStr, c_char, c_int, c_void};
use std::mem::{align_of, offset_of, size_of};
use std::ptr;

use zenon_core::{Result, ZenonError};

pub(super) const IBV_ACCESS_LOCAL_WRITE: c_int = 1;
pub(super) const IBV_ACCESS_REMOTE_WRITE: c_int = 2;
pub(super) const IBV_ACCESS_REMOTE_READ: c_int = 4;

pub(super) const IBV_QPT_RC: u32 = 2;

pub(super) const IBV_QPS_INIT: u32 = 1;
pub(super) const IBV_QPS_RTR: u32 = 2;
pub(super) const IBV_QPS_RTS: u32 = 3;

pub(super) const IBV_QP_STATE: c_int = 1;
pub(super) const IBV_QP_ACCESS_FLAGS: c_int = 8;
pub(super) const IBV_QP_PKEY_INDEX: c_int = 16;
pub(super) const IBV_QP_PORT: c_int = 32;
pub(super) const IBV_QP_AV: c_int = 128;
pub(super) const IBV_QP_PATH_MTU: c_int = 256;
pub(super) const IBV_QP_TIMEOUT: c_int = 512;
pub(super) const IBV_QP_RETRY_CNT: c_int = 1024;
pub(super) const IBV_QP_RNR_RETRY: c_int = 2048;
pub(super) const IBV_QP_RQ_PSN: c_int = 4096;
pub(super) const IBV_QP_MAX_QP_RD_ATOMIC: c_int = 8192;
pub(super) const IBV_QP_MIN_RNR_TIMER: c_int = 32768;
pub(super) const IBV_QP_SQ_PSN: c_int = 65536;
pub(super) const IBV_QP_MAX_DEST_RD_ATOMIC: c_int = 131072;
pub(super) const IBV_QP_DEST_QPN: c_int = 1048576;

pub(super) const IBV_WR_RDMA_WRITE_WITH_IMM: u32 = 1;
pub(super) const IBV_SEND_SIGNALED: u32 = 2;

pub(super) const IBV_WC_SUCCESS: u32 = 0;
pub(super) const IBV_WC_RECV_RDMA_WITH_IMM: u32 = 129;
pub(super) const IBV_WC_WITH_IMM: u32 = 2;

pub(super) const IBV_PORT_ACTIVE: u32 = 4;
pub(super) const IBV_MTU_1024: u32 = 3;

#[repr(C)]
pub(super) struct IbvDevice {
    _opaque: [u8; 0],
}

#[repr(C)]
pub(super) struct IbvPd {
    _opaque: [u8; 0],
}

pub(super) type PollCqFn = unsafe extern "C" fn(*mut IbvCq, c_int, *mut IbvWc) -> c_int;
pub(super) type PostSendFn =
    unsafe extern "C" fn(*mut IbvQp, *mut IbvSendWr, *mut *mut IbvSendWr) -> c_int;
pub(super) type PostRecvFn =
    unsafe extern "C" fn(*mut IbvQp, *mut IbvRecvWr, *mut *mut IbvRecvWr) -> c_int;

#[repr(C)]
pub(super) struct IbvContextOps {
    _pad0: [u8; 88],
    pub(super) poll_cq: PollCqFn,
    _pad1: [u8; 104],
    pub(super) post_send: PostSendFn,
    pub(super) post_recv: PostRecvFn,
    _pad2: [u8; 40],
}

const _: () = assert!(size_of::<IbvContextOps>() == 256);
const _: () = assert!(offset_of!(IbvContextOps, poll_cq) == 88);
const _: () = assert!(offset_of!(IbvContextOps, post_send) == 200);
const _: () = assert!(offset_of!(IbvContextOps, post_recv) == 208);

#[repr(C)]
pub(super) struct IbvContext {
    pub(super) device: *mut IbvDevice,
    pub(super) ops: IbvContextOps,
    _tail: [u8; 64],
}

const _: () = assert!(size_of::<IbvContext>() == 328);
const _: () = assert!(offset_of!(IbvContext, ops) == 8);

#[repr(C)]
pub(super) struct IbvMr {
    pub(super) context: *mut IbvContext,
    pub(super) pd: *mut IbvPd,
    pub(super) addr: *mut c_void,
    pub(super) length: usize,
    pub(super) handle: u32,
    pub(super) lkey: u32,
    pub(super) rkey: u32,
    _pad: u32,
}

const _: () = assert!(size_of::<IbvMr>() == 48);
const _: () = assert!(offset_of!(IbvMr, addr) == 16);
const _: () = assert!(offset_of!(IbvMr, length) == 24);
const _: () = assert!(offset_of!(IbvMr, lkey) == 36);
const _: () = assert!(offset_of!(IbvMr, rkey) == 40);

#[repr(C)]
pub(super) struct IbvCq {
    pub(super) context: *mut IbvContext,
    _tail: [u8; 120],
}

const _: () = assert!(size_of::<IbvCq>() == 128);
const _: () = assert!(offset_of!(IbvCq, context) == 0);

#[repr(C)]
pub(super) struct IbvQp {
    pub(super) context: *mut IbvContext,
    _pad0: [u8; 44],
    pub(super) qp_num: u32,
    _tail: [u8; 104],
}

const _: () = assert!(size_of::<IbvQp>() == 160);
const _: () = assert!(offset_of!(IbvQp, context) == 0);
const _: () = assert!(offset_of!(IbvQp, qp_num) == 52);

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct IbvPortAttr {
    pub(super) state: u32,
    pub(super) max_mtu: u32,
    pub(super) active_mtu: u32,
    pub(super) gid_tbl_len: c_int,
    _pad0: [u8; 18],
    pub(super) lid: u16,
    _tail: [u8; 20],
}

const _: () = assert!(size_of::<IbvPortAttr>() == 56);
const _: () = assert!(offset_of!(IbvPortAttr, state) == 0);
const _: () = assert!(offset_of!(IbvPortAttr, active_mtu) == 8);
const _: () = assert!(offset_of!(IbvPortAttr, gid_tbl_len) == 12);
const _: () = assert!(offset_of!(IbvPortAttr, lid) == 34);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct IbvQpCap {
    pub(super) max_send_wr: u32,
    pub(super) max_recv_wr: u32,
    pub(super) max_send_sge: u32,
    pub(super) max_recv_sge: u32,
    pub(super) max_inline_data: u32,
}

const _: () = assert!(size_of::<IbvQpCap>() == 20);

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct IbvQpInitAttr {
    pub(super) qp_context: *mut c_void,
    pub(super) send_cq: *mut IbvCq,
    pub(super) recv_cq: *mut IbvCq,
    pub(super) srq: *mut c_void,
    pub(super) cap: IbvQpCap,
    pub(super) qp_type: u32,
    pub(super) sq_sig_all: c_int,
    pub(super) _pad: u32,
}

const _: () = assert!(size_of::<IbvQpInitAttr>() == 64);
const _: () = assert!(offset_of!(IbvQpInitAttr, cap) == 32);
const _: () = assert!(offset_of!(IbvQpInitAttr, qp_type) == 52);
const _: () = assert!(offset_of!(IbvQpInitAttr, sq_sig_all) == 56);

#[repr(C, align(8))]
#[derive(Clone, Copy, Default)]
pub(super) struct IbvGlobalRoute {
    pub(super) dgid: [u8; 16],
    pub(super) flow_label: u32,
    pub(super) sgid_index: u8,
    pub(super) hop_limit: u8,
    pub(super) traffic_class: u8,
    pub(super) _pad: u8,
}

const _: () = assert!(size_of::<IbvGlobalRoute>() == 24);
const _: () = assert!(offset_of!(IbvGlobalRoute, sgid_index) == 20);

#[repr(C, align(8))]
#[derive(Clone, Copy, Default)]
pub(super) struct IbvAhAttr {
    pub(super) grh: IbvGlobalRoute,
    pub(super) dlid: u16,
    pub(super) sl: u8,
    pub(super) src_path_bits: u8,
    pub(super) static_rate: u8,
    pub(super) is_global: u8,
    pub(super) port_num: u8,
    pub(super) _pad: u8,
}

const _: () = assert!(size_of::<IbvAhAttr>() == 32);
const _: () = assert!(offset_of!(IbvAhAttr, dlid) == 24);
const _: () = assert!(offset_of!(IbvAhAttr, is_global) == 29);
const _: () = assert!(offset_of!(IbvAhAttr, port_num) == 30);

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub(super) struct IbvQpAttr {
    pub(super) qp_state: u32,
    pub(super) cur_qp_state: u32,
    pub(super) path_mtu: u32,
    pub(super) path_mig_state: u32,
    pub(super) qkey: u32,
    pub(super) rq_psn: u32,
    pub(super) sq_psn: u32,
    pub(super) dest_qp_num: u32,
    pub(super) qp_access_flags: c_int,
    pub(super) cap: IbvQpCap,
    pub(super) ah_attr: IbvAhAttr,
    pub(super) alt_ah_attr: IbvAhAttr,
    pub(super) pkey_index: u16,
    pub(super) alt_pkey_index: u16,
    pub(super) en_sqd_async_notify: u8,
    pub(super) sq_draining: u8,
    pub(super) max_rd_atomic: u8,
    pub(super) max_dest_rd_atomic: u8,
    pub(super) min_rnr_timer: u8,
    pub(super) port_num: u8,
    pub(super) timeout: u8,
    pub(super) retry_cnt: u8,
    pub(super) rnr_retry: u8,
    pub(super) alt_port_num: u8,
    pub(super) alt_timeout: u8,
    _pad0: u8,
    pub(super) rate_limit: u32,
    _pad1: u32,
}

const _: () = assert!(size_of::<IbvQpAttr>() == 144);
const _: () = assert!(offset_of!(IbvQpAttr, path_mtu) == 8);
const _: () = assert!(offset_of!(IbvQpAttr, rq_psn) == 20);
const _: () = assert!(offset_of!(IbvQpAttr, sq_psn) == 24);
const _: () = assert!(offset_of!(IbvQpAttr, dest_qp_num) == 28);
const _: () = assert!(offset_of!(IbvQpAttr, qp_access_flags) == 32);
const _: () = assert!(offset_of!(IbvQpAttr, ah_attr) == 56);
const _: () = assert!(offset_of!(IbvQpAttr, pkey_index) == 120);
const _: () = assert!(offset_of!(IbvQpAttr, max_rd_atomic) == 126);
const _: () = assert!(offset_of!(IbvQpAttr, max_dest_rd_atomic) == 127);
const _: () = assert!(offset_of!(IbvQpAttr, min_rnr_timer) == 128);
const _: () = assert!(offset_of!(IbvQpAttr, port_num) == 129);
const _: () = assert!(offset_of!(IbvQpAttr, timeout) == 130);
const _: () = assert!(offset_of!(IbvQpAttr, retry_cnt) == 131);
const _: () = assert!(offset_of!(IbvQpAttr, rnr_retry) == 132);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct IbvSge {
    pub(super) addr: u64,
    pub(super) length: u32,
    pub(super) lkey: u32,
}

const _: () = assert!(size_of::<IbvSge>() == 16);

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub(super) struct IbvSendWr {
    pub(super) wr_id: u64,
    pub(super) next: *mut IbvSendWr,
    pub(super) sg_list: *mut IbvSge,
    pub(super) num_sge: c_int,
    pub(super) opcode: u32,
    pub(super) send_flags: u32,
    pub(super) imm_data: u32,
    pub(super) remote_addr: u64,
    pub(super) rkey: u32,
    _tail: [u8; 76],
}

const _: () = assert!(size_of::<IbvSendWr>() == 128);
const _: () = assert!(align_of::<IbvSendWr>() == 8);
const _: () = assert!(offset_of!(IbvSendWr, opcode) == 28);
const _: () = assert!(offset_of!(IbvSendWr, send_flags) == 32);
const _: () = assert!(offset_of!(IbvSendWr, imm_data) == 36);
const _: () = assert!(offset_of!(IbvSendWr, remote_addr) == 40);
const _: () = assert!(offset_of!(IbvSendWr, rkey) == 48);

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct IbvRecvWr {
    pub(super) wr_id: u64,
    pub(super) next: *mut IbvRecvWr,
    pub(super) sg_list: *mut IbvSge,
    pub(super) num_sge: c_int,
    pub(super) _pad: u32,
}

const _: () = assert!(size_of::<IbvRecvWr>() == 32);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(super) struct IbvWc {
    pub(super) wr_id: u64,
    pub(super) status: u32,
    pub(super) opcode: u32,
    pub(super) vendor_err: u32,
    pub(super) byte_len: u32,
    pub(super) imm_data: u32,
    pub(super) qp_num: u32,
    pub(super) src_qp: u32,
    pub(super) wc_flags: u32,
    pub(super) pkey_index: u16,
    pub(super) slid: u16,
    pub(super) sl: u8,
    pub(super) dlid_path_bits: u8,
    _pad: [u8; 2],
}

const _: () = assert!(size_of::<IbvWc>() == 48);
const _: () = assert!(offset_of!(IbvWc, status) == 8);
const _: () = assert!(offset_of!(IbvWc, opcode) == 12);
const _: () = assert!(offset_of!(IbvWc, byte_len) == 20);
const _: () = assert!(offset_of!(IbvWc, imm_data) == 24);
const _: () = assert!(offset_of!(IbvWc, qp_num) == 28);
const _: () = assert!(offset_of!(IbvWc, wc_flags) == 36);

type GetDeviceListFn = unsafe extern "C" fn(*mut c_int) -> *mut *mut IbvDevice;
type FreeDeviceListFn = unsafe extern "C" fn(*mut *mut IbvDevice);
type GetDeviceNameFn = unsafe extern "C" fn(*mut IbvDevice) -> *const c_char;
type OpenDeviceFn = unsafe extern "C" fn(*mut IbvDevice) -> *mut IbvContext;
type CloseDeviceFn = unsafe extern "C" fn(*mut IbvContext) -> c_int;
type AllocPdFn = unsafe extern "C" fn(*mut IbvContext) -> *mut IbvPd;
type DeallocPdFn = unsafe extern "C" fn(*mut IbvPd) -> c_int;
type RegMrFn = unsafe extern "C" fn(*mut IbvPd, *mut c_void, usize, c_int) -> *mut IbvMr;
type DeregMrFn = unsafe extern "C" fn(*mut IbvMr) -> c_int;
type CreateCqFn =
    unsafe extern "C" fn(*mut IbvContext, c_int, *mut c_void, *mut c_void, c_int) -> *mut IbvCq;
type DestroyCqFn = unsafe extern "C" fn(*mut IbvCq) -> c_int;
type CreateQpFn = unsafe extern "C" fn(*mut IbvPd, *mut IbvQpInitAttr) -> *mut IbvQp;
type DestroyQpFn = unsafe extern "C" fn(*mut IbvQp) -> c_int;
type ModifyQpFn = unsafe extern "C" fn(*mut IbvQp, *mut IbvQpAttr, c_int) -> c_int;
type QueryPortFn = unsafe extern "C" fn(*mut IbvContext, u8, *mut IbvPortAttr) -> c_int;
type QueryGidFn = unsafe extern "C" fn(*mut IbvContext, u8, c_int, *mut [u8; 16]) -> c_int;

pub(super) struct IbvLib {
    handle: *mut c_void,
    pub(super) get_device_list: GetDeviceListFn,
    pub(super) free_device_list: FreeDeviceListFn,
    pub(super) get_device_name: GetDeviceNameFn,
    pub(super) open_device: OpenDeviceFn,
    pub(super) close_device: CloseDeviceFn,
    pub(super) alloc_pd: AllocPdFn,
    pub(super) dealloc_pd: DeallocPdFn,
    pub(super) reg_mr: RegMrFn,
    pub(super) dereg_mr: DeregMrFn,
    pub(super) create_cq: CreateCqFn,
    pub(super) destroy_cq: DestroyCqFn,
    pub(super) create_qp: CreateQpFn,
    pub(super) destroy_qp: DestroyQpFn,
    pub(super) modify_qp: ModifyQpFn,
    pub(super) query_port: QueryPortFn,
    pub(super) query_gid: QueryGidFn,
}

// SAFETY: `IbvLib` stores immutable function pointers loaded from `libibverbs.so.1` and
// the dlopen handle is only closed in Drop after all device objects using it have been destroyed.
unsafe impl Send for IbvLib {}
// SAFETY: All loaded libibverbs entrypoints are thread-safe C functions.
unsafe impl Sync for IbvLib {}

impl Drop for IbvLib {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was returned by `libc::dlopen` in `IbvLib::load`.
            unsafe {
                libc::dlclose(self.handle);
            }
        }
    }
}

#[cold]
#[inline(never)]
unsafe fn load_sym<T: Copy>(handle: *mut c_void, name: &'static CStr) -> Result<T> {
    const {
        assert!(size_of::<T>() == size_of::<*mut c_void>());
        assert!(align_of::<T>() <= align_of::<*mut c_void>());
    }
    // SAFETY: Caller passes valid dlopen handle and NUL-terminated static symbol name.
    let ptr = unsafe { libc::dlsym(handle, name.as_ptr()) };
    if ptr.is_null() {
        return Err(ZenonError::KernelUnsupported(format!(
            "missing libibverbs symbol: {}",
            name.to_string_lossy()
        )));
    }
    // SAFETY: `T` is a C function pointer matching `*mut c_void` size/alignment and the named symbol's ABI.
    Ok(unsafe { std::mem::transmute_copy(&ptr) })
}

impl IbvLib {
    #[cold]
    #[inline(never)]
    pub(super) fn load() -> Result<Self> {
        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            return Err(ZenonError::KernelUnsupported(
                "libibverbs ABI requires Linux x86_64".into(),
            ));
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            // SAFETY: Static C string passed to `dlopen` with RTLD_NOW | RTLD_LOCAL.
            let handle = unsafe {
                libc::dlopen(
                    c"libibverbs.so.1".as_ptr(),
                    libc::RTLD_NOW | libc::RTLD_LOCAL,
                )
            };
            if handle.is_null() {
                return Err(ZenonError::KernelUnsupported(
                    "libibverbs.so.1 not available".into(),
                ));
            }
            // SAFETY: `handle` is non-null; if any symbol lookup fails we close `handle` before returning.
            let loaded = unsafe {
                (|| -> Result<Self> {
                    Ok(Self {
                        handle,
                        get_device_list: load_sym(handle, c"ibv_get_device_list")?,
                        free_device_list: load_sym(handle, c"ibv_free_device_list")?,
                        get_device_name: load_sym(handle, c"ibv_get_device_name")?,
                        open_device: load_sym(handle, c"ibv_open_device")?,
                        close_device: load_sym(handle, c"ibv_close_device")?,
                        alloc_pd: load_sym(handle, c"ibv_alloc_pd")?,
                        dealloc_pd: load_sym(handle, c"ibv_dealloc_pd")?,
                        reg_mr: load_sym(handle, c"ibv_reg_mr")?,
                        dereg_mr: load_sym(handle, c"ibv_dereg_mr")?,
                        create_cq: load_sym(handle, c"ibv_create_cq")?,
                        destroy_cq: load_sym(handle, c"ibv_destroy_cq")?,
                        create_qp: load_sym(handle, c"ibv_create_qp")?,
                        destroy_qp: load_sym(handle, c"ibv_destroy_qp")?,
                        modify_qp: load_sym(handle, c"ibv_modify_qp")?,
                        query_port: load_sym(handle, c"ibv_query_port")?,
                        query_gid: load_sym(handle, c"ibv_query_gid")?,
                    })
                })()
            };
            if loaded.is_err() {
                // SAFETY: `handle` is non-null and not owned by any returned `IbvLib`.
                unsafe {
                    libc::dlclose(handle);
                }
            }
            loaded
        }
    }
}

#[inline(always)]
pub(super) unsafe fn ibv_post_send(qp: *mut IbvQp, wr: *mut IbvSendWr) -> c_int {
    let mut bad_wr: *mut IbvSendWr = ptr::null_mut();
    // SAFETY: Caller guarantees `qp` and `wr` are valid; null-check `(*qp).context` before dispatch.
    unsafe {
        let ctx = (*qp).context;
        if ctx.is_null() {
            return -1;
        }
        ((*ctx).ops.post_send)(qp, wr, &raw mut bad_wr)
    }
}

#[inline(always)]
pub(super) unsafe fn ibv_post_recv(qp: *mut IbvQp, wr: *mut IbvRecvWr) -> c_int {
    let mut bad_wr: *mut IbvRecvWr = ptr::null_mut();
    // SAFETY: Caller guarantees `qp` and `wr` are valid; null-check `(*qp).context` before dispatch.
    unsafe {
        let ctx = (*qp).context;
        if ctx.is_null() {
            return -1;
        }
        ((*ctx).ops.post_recv)(qp, wr, &raw mut bad_wr)
    }
}

#[inline(always)]
pub(super) unsafe fn ibv_poll_cq(cq: *mut IbvCq, num_entries: c_int, wc: *mut IbvWc) -> c_int {
    // SAFETY: Caller guarantees `cq` is valid and `wc` points to at least `num_entries` elements.
    unsafe {
        let ctx = (*cq).context;
        if ctx.is_null() {
            return -1;
        }
        ((*ctx).ops.poll_cq)(cq, num_entries, wc)
    }
}
