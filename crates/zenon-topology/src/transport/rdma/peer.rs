use std::ffi::c_void;
use std::mem::{align_of, size_of};
use std::ptr;

use zenon_core::{AlignedBuf, Result, ZenonError};

use super::verbs::{
    IBV_ACCESS_LOCAL_WRITE, IBV_ACCESS_REMOTE_READ, IBV_ACCESS_REMOTE_WRITE, IBV_QP_ACCESS_FLAGS,
    IBV_QP_AV, IBV_QP_DEST_QPN, IBV_QP_MAX_DEST_RD_ATOMIC, IBV_QP_MAX_QP_RD_ATOMIC,
    IBV_QP_MIN_RNR_TIMER, IBV_QP_PATH_MTU, IBV_QP_PKEY_INDEX, IBV_QP_PORT, IBV_QP_RETRY_CNT,
    IBV_QP_RNR_RETRY, IBV_QP_RQ_PSN, IBV_QP_SQ_PSN, IBV_QP_STATE, IBV_QP_TIMEOUT, IBV_QPS_INIT,
    IBV_QPS_RTR, IBV_QPS_RTS, IBV_QPT_RC, IBV_SEND_SIGNALED, IBV_WC_RECV_RDMA_WITH_IMM,
    IBV_WC_SUCCESS, IBV_WC_WITH_IMM, IBV_WR_RDMA_WRITE_WITH_IMM, IbvAhAttr, IbvCq, IbvGlobalRoute,
    IbvLib, IbvMr, IbvPd, IbvQp, IbvQpAttr, IbvQpCap, IbvQpInitAttr, IbvRecvWr, IbvSendWr, IbvSge,
    IbvWc, ibv_poll_cq, ibv_post_recv, ibv_post_send,
};

pub const RDMA_RING_SLOTS: usize = 16;
pub const RDMA_SLOT_BYTES: usize = 256 * 1024;
pub const RDMA_HANDSHAKE_SIZE: usize = 48;

pub const RDMA_IMM_FLAG_CREDIT_RETURN: u8 = 1 << 0;

pub const RDMA_PEER_STATE_INIT: u8 = 0;
pub const RDMA_PEER_STATE_RTS: u8 = 1;
pub const RDMA_PEER_STATE_FAILED: u8 = 2;

const RDMA_CQ_DEPTH: i32 = 64;
const RDMA_RQ_DEPTH: usize = RDMA_RING_SLOTS * 2;
const RDMA_SQ_DEPTH: u32 = (RDMA_RING_SLOTS * 2) as u32;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdmaHandshake {
    pub rx_ring_addr: u64,
    pub rx_rkey: u32,
    pub qpn: u32,
    pub psn: u32,
    pub slot_bytes: u32,
    pub gid: [u8; 16],
    pub lid: u16,
    pub slot_count: u16,
    pub mtu: u8,
    pub gid_index: u8,
    pub flags: u16,
}

const _: () = assert!(size_of::<RdmaHandshake>() == RDMA_HANDSHAKE_SIZE);
const _: () = assert!(align_of::<RdmaHandshake>() == 8);

impl RdmaHandshake {
    #[inline]
    pub fn encode(&self, out: &mut [u8; RDMA_HANDSHAKE_SIZE]) {
        out[0..8].copy_from_slice(&self.rx_ring_addr.to_le_bytes());
        out[8..12].copy_from_slice(&self.rx_rkey.to_le_bytes());
        out[12..16].copy_from_slice(&self.qpn.to_le_bytes());
        out[16..20].copy_from_slice(&self.psn.to_le_bytes());
        out[20..24].copy_from_slice(&self.slot_bytes.to_le_bytes());
        out[24..40].copy_from_slice(&self.gid);
        out[40..42].copy_from_slice(&self.lid.to_le_bytes());
        out[42..44].copy_from_slice(&self.slot_count.to_le_bytes());
        out[44] = self.mtu;
        out[45] = self.gid_index;
        out[46..48].copy_from_slice(&self.flags.to_le_bytes());
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != RDMA_HANDSHAKE_SIZE {
            return Err(ZenonError::Corruption(
                "invalid RDMA handshake length".into(),
            ));
        }
        let mut gid = [0u8; 16];
        gid.copy_from_slice(&buf[24..40]);
        Ok(Self {
            rx_ring_addr: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            rx_rkey: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            qpn: u32::from_le_bytes(buf[12..16].try_into().unwrap()),
            psn: u32::from_le_bytes(buf[16..20].try_into().unwrap()),
            slot_bytes: u32::from_le_bytes(buf[20..24].try_into().unwrap()),
            gid,
            lid: u16::from_le_bytes(buf[40..42].try_into().unwrap()),
            slot_count: u16::from_le_bytes(buf[42..44].try_into().unwrap()),
            mtu: buf[44],
            gid_index: buf[45],
            flags: u16::from_le_bytes(buf[46..48].try_into().unwrap()),
        })
    }
}

#[inline(always)]
pub const fn pack_rdma_imm(slot_idx: u8, msg_type: u8, flags: u8, payload_len: u32) -> u32 {
    (((slot_idx as u32) & 0x0F) << 28)
        | (((msg_type as u32) & 0x0F) << 24)
        | (((flags as u32) & 0x0F) << 20)
        | (payload_len & 0x000F_FFFF)
}

#[inline(always)]
pub const fn unpack_rdma_imm(raw: u32) -> (u8, u8, u8, u32) {
    let slot_idx = ((raw >> 28) & 0x0F) as u8;
    let msg_type = ((raw >> 24) & 0x0F) as u8;
    let flags = ((raw >> 20) & 0x0F) as u8;
    let payload_len = raw & 0x000F_FFFF;
    (slot_idx, msg_type, flags, payload_len)
}

#[inline(never)]
pub fn pack_rdma_imm_asm(slot_idx: u8, msg_type: u8, flags: u8, payload_len: u32) -> u32 {
    pack_rdma_imm(slot_idx, msg_type, flags, payload_len)
}

#[inline(never)]
pub fn unpack_rdma_imm_asm(raw: u32) -> (u8, u8, u8, u32) {
    unpack_rdma_imm(raw)
}

#[repr(C, align(64))]
pub(super) struct RdmaPeerHot {
    pub(super) qp: *mut IbvQp,
    pub(super) send_cq: *mut IbvCq,
    pub(super) recv_cq: *mut IbvCq,
    pub(super) remote_rx_addr: u64,
    pub(super) remote_rkey: u32,
    pub(super) tx_lkey: u32,
    pub(super) remote_credits: u16,
    pub(super) send_in_flight: u16,
    pub(super) tx_slot: u16,
    pub(super) slot_mask: u16,
    pub(super) pending_credit_returns: u16,
    pub(super) state: u8,
    pub(super) _pad: [u8; 13],
}

const _: () = assert!(size_of::<RdmaPeerHot>() == 64);
const _: () = assert!(align_of::<RdmaPeerHot>() == 64);

pub(super) struct RdmaPeerEndpoint {
    pub(super) hot: RdmaPeerHot,
    pub(super) local_handshake: RdmaHandshake,
    pub(super) handshake_sent: bool,
    pub(super) remote_qpn: u32,
    tx_buf: AlignedBuf,
    rx_buf: AlignedBuf,
    tx_mr: *mut IbvMr,
    rx_mr: *mut IbvMr,
    next_wr_id: u64,
    next_recv_wr_id: u64,
}

// SAFETY: `RdmaPeerEndpoint` is owned exclusively by the single-threaded `LinuxPeerMesh`
// inside the Raft runtime thread; raw `libibverbs` pointers are destroyed before the parent PD/context.
unsafe impl Send for RdmaPeerEndpoint {}

pub(super) struct RdmaPortSpec {
    pub(super) port_num: u8,
    pub(super) lid: u16,
    pub(super) gid: [u8; 16],
    pub(super) gid_index: u8,
    pub(super) mtu: u8,
    pub(super) psn: u32,
}

impl RdmaPeerEndpoint {
    #[cold]
    #[inline(never)]
    pub(super) fn create(
        lib: &IbvLib,
        ctx: *mut super::verbs::IbvContext,
        pd: *mut IbvPd,
        port: RdmaPortSpec,
    ) -> Result<Self> {
        let ring_bytes = RDMA_RING_SLOTS * RDMA_SLOT_BYTES;
        let tx_buf = AlignedBuf::new_zeroed(ring_bytes, 4096);
        let rx_buf = AlignedBuf::new_zeroed(ring_bytes, 4096);

        // SAFETY: `pd` and `ctx` are live libibverbs objects; `tx_buf`/`rx_buf` remain pinned for MR lifetime.
        unsafe {
            let tx_mr = (lib.reg_mr)(
                pd,
                tx_buf.as_ptr() as *mut c_void,
                tx_buf.len(),
                IBV_ACCESS_LOCAL_WRITE,
            );
            if tx_mr.is_null() {
                return Err(ZenonError::Io(std::io::Error::last_os_error()));
            }
            let rx_mr = (lib.reg_mr)(
                pd,
                rx_buf.as_ptr() as *mut c_void,
                rx_buf.len(),
                IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ,
            );
            if rx_mr.is_null() {
                let err = std::io::Error::last_os_error();
                (lib.dereg_mr)(tx_mr);
                return Err(ZenonError::Io(err));
            }
            let send_cq = (lib.create_cq)(ctx, RDMA_CQ_DEPTH, ptr::null_mut(), ptr::null_mut(), 0);
            if send_cq.is_null() {
                let err = std::io::Error::last_os_error();
                (lib.dereg_mr)(rx_mr);
                (lib.dereg_mr)(tx_mr);
                return Err(ZenonError::Io(err));
            }
            let recv_cq = (lib.create_cq)(ctx, RDMA_CQ_DEPTH, ptr::null_mut(), ptr::null_mut(), 0);
            if recv_cq.is_null() {
                let err = std::io::Error::last_os_error();
                (lib.destroy_cq)(send_cq);
                (lib.dereg_mr)(rx_mr);
                (lib.dereg_mr)(tx_mr);
                return Err(ZenonError::Io(err));
            }

            let mut init_attr = IbvQpInitAttr {
                qp_context: ptr::null_mut(),
                send_cq,
                recv_cq,
                srq: ptr::null_mut(),
                cap: IbvQpCap {
                    max_send_wr: RDMA_SQ_DEPTH,
                    max_recv_wr: RDMA_RQ_DEPTH as u32,
                    max_send_sge: 1,
                    max_recv_sge: 1,
                    max_inline_data: 0,
                },
                qp_type: IBV_QPT_RC,
                sq_sig_all: 0,
                _pad: 0,
            };
            let qp = (lib.create_qp)(pd, &raw mut init_attr);
            if qp.is_null() {
                let err = std::io::Error::last_os_error();
                (lib.destroy_cq)(recv_cq);
                (lib.destroy_cq)(send_cq);
                (lib.dereg_mr)(rx_mr);
                (lib.dereg_mr)(tx_mr);
                return Err(ZenonError::Io(err));
            }

            let mut attr: IbvQpAttr = std::mem::zeroed();
            attr.qp_state = IBV_QPS_INIT;
            attr.pkey_index = 0;
            attr.port_num = port.port_num;
            attr.qp_access_flags =
                IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ;
            let mask = IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS;
            if (lib.modify_qp)(qp, &raw mut attr, mask) != 0 {
                let err = std::io::Error::last_os_error();
                (lib.destroy_qp)(qp);
                (lib.destroy_cq)(recv_cq);
                (lib.destroy_cq)(send_cq);
                (lib.dereg_mr)(rx_mr);
                (lib.dereg_mr)(tx_mr);
                return Err(ZenonError::Io(err));
            }

            let mut ep = Self {
                hot: RdmaPeerHot {
                    qp,
                    send_cq,
                    recv_cq,
                    remote_rx_addr: 0,
                    remote_rkey: 0,
                    tx_lkey: (*tx_mr).lkey,
                    remote_credits: RDMA_RING_SLOTS as u16,
                    send_in_flight: 0,
                    tx_slot: 0,
                    slot_mask: (RDMA_RING_SLOTS - 1) as u16,
                    pending_credit_returns: 0,
                    state: RDMA_PEER_STATE_INIT,
                    _pad: [0; 13],
                },
                local_handshake: RdmaHandshake {
                    rx_ring_addr: rx_buf.as_ptr() as u64,
                    rx_rkey: (*rx_mr).rkey,
                    qpn: (*qp).qp_num,
                    psn: port.psn & 0x00FF_FFFF,
                    slot_bytes: RDMA_SLOT_BYTES as u32,
                    gid: port.gid,
                    lid: port.lid,
                    slot_count: RDMA_RING_SLOTS as u16,
                    mtu: port.mtu,
                    gid_index: port.gid_index,
                    flags: 0,
                },
                handshake_sent: false,
                remote_qpn: 0,
                tx_buf,
                rx_buf,
                tx_mr,
                rx_mr,
                next_wr_id: 1,
                next_recv_wr_id: 1,
            };
            for _ in 0..RDMA_RQ_DEPTH {
                if !ep.post_empty_recv() {
                    ep.destroy(lib);
                    return Err(ZenonError::Io(std::io::Error::other(
                        "failed to pre-post RDMA recv WRs",
                    )));
                }
            }
            Ok(ep)
        }
    }

    #[cold]
    #[inline(never)]
    pub(super) fn connect_rtr_rts(
        &mut self,
        lib: &IbvLib,
        port_num: u8,
        local_gid_index: u8,
        remote: &RdmaHandshake,
    ) -> Result<()> {
        if remote.slot_count as usize != RDMA_RING_SLOTS
            || remote.slot_bytes as usize != RDMA_SLOT_BYTES
        {
            return Err(ZenonError::InvalidArg(
                "remote RDMA ring geometry mismatch".into(),
            ));
        }
        let path_mtu = (self.local_handshake.mtu.min(remote.mtu)).max(1) as u32;
        // SAFETY: `self.hot.qp` is a live QP currently in INIT state.
        unsafe {
            let mut rtr: IbvQpAttr = std::mem::zeroed();
            rtr.qp_state = IBV_QPS_RTR;
            rtr.path_mtu = path_mtu;
            rtr.dest_qp_num = remote.qpn;
            rtr.rq_psn = remote.psn & 0x00FF_FFFF;
            rtr.max_dest_rd_atomic = 1;
            rtr.min_rnr_timer = 12;
            rtr.ah_attr = IbvAhAttr {
                grh: IbvGlobalRoute {
                    dgid: remote.gid,
                    flow_label: 0,
                    sgid_index: local_gid_index,
                    hop_limit: 64,
                    traffic_class: 0,
                    _pad: 0,
                },
                dlid: remote.lid,
                sl: 0,
                src_path_bits: 0,
                static_rate: 0,
                is_global: 1,
                port_num,
                _pad: 0,
            };
            let rtr_mask = IBV_QP_STATE
                | IBV_QP_AV
                | IBV_QP_PATH_MTU
                | IBV_QP_DEST_QPN
                | IBV_QP_RQ_PSN
                | IBV_QP_MAX_DEST_RD_ATOMIC
                | IBV_QP_MIN_RNR_TIMER;
            if (lib.modify_qp)(self.hot.qp, &raw mut rtr, rtr_mask) != 0 {
                self.hot.state = RDMA_PEER_STATE_FAILED;
                return Err(ZenonError::Io(std::io::Error::last_os_error()));
            }

            let mut rts: IbvQpAttr = std::mem::zeroed();
            rts.qp_state = IBV_QPS_RTS;
            rts.timeout = 11;
            rts.retry_cnt = 3;
            rts.rnr_retry = 3;
            rts.sq_psn = self.local_handshake.psn & 0x00FF_FFFF;
            rts.max_rd_atomic = 1;
            let rts_mask = IBV_QP_STATE
                | IBV_QP_TIMEOUT
                | IBV_QP_RETRY_CNT
                | IBV_QP_RNR_RETRY
                | IBV_QP_SQ_PSN
                | IBV_QP_MAX_QP_RD_ATOMIC;
            if (lib.modify_qp)(self.hot.qp, &raw mut rts, rts_mask) != 0 {
                self.hot.state = RDMA_PEER_STATE_FAILED;
                return Err(ZenonError::Io(std::io::Error::last_os_error()));
            }
        }
        self.hot.remote_rx_addr = remote.rx_ring_addr;
        self.hot.remote_rkey = remote.rx_rkey;
        self.remote_qpn = remote.qpn;
        self.hot.remote_credits = RDMA_RING_SLOTS as u16;
        self.hot.send_in_flight = 0;
        self.hot.tx_slot = 0;
        self.hot.pending_credit_returns = 0;
        self.hot.state = RDMA_PEER_STATE_RTS;
        Ok(())
    }

    #[inline(always)]
    pub(super) fn is_rts(&self) -> bool {
        self.hot.state == RDMA_PEER_STATE_RTS
    }

    #[inline(always)]
    fn post_empty_recv(&mut self) -> bool {
        let wr_id = self.next_recv_wr_id;
        self.next_recv_wr_id = wr_id.wrapping_add(1).max(1);
        let mut wr = IbvRecvWr {
            wr_id,
            next: ptr::null_mut(),
            sg_list: ptr::null_mut(),
            num_sge: 0,
            _pad: 0,
        };
        // SAFETY: `self.hot.qp` is valid and `wr` has `num_sge = 0` so no scatter buffer is accessed.
        unsafe { ibv_post_recv(self.hot.qp, &raw mut wr) == 0 }
    }

    #[inline]
    pub(super) fn drain_send_cq(&mut self) {
        if self.hot.send_in_flight == 0 {
            return;
        }
        let mut wcs = [IbvWc::default(); 16];
        // SAFETY: `self.hot.send_cq` is valid and `wcs` holds 16 elements.
        let n = unsafe { ibv_poll_cq(self.hot.send_cq, 16, wcs.as_mut_ptr()) };
        if n < 0 {
            self.hot.state = RDMA_PEER_STATE_FAILED;
            return;
        }
        let count = (n as usize).min(wcs.len());
        for wc in &wcs[..count] {
            if wc.status != IBV_WC_SUCCESS {
                self.hot.state = RDMA_PEER_STATE_FAILED;
                return;
            }
            self.hot.send_in_flight = self.hot.send_in_flight.saturating_sub(1);
        }
    }

    #[inline]
    pub(super) fn try_write_imm(&mut self, msg_type: u8, frame: &[u8]) -> bool {
        if self.hot.state != RDMA_PEER_STATE_RTS
            || frame.is_empty()
            || frame.len() > RDMA_SLOT_BYTES
        {
            return false;
        }
        self.drain_send_cq();
        if self.hot.state != RDMA_PEER_STATE_RTS
            || self.hot.remote_credits == 0
            || self.hot.send_in_flight as u32 >= RDMA_SQ_DEPTH - 2
        {
            return false;
        }

        let slot_idx = (self.hot.tx_slot & self.hot.slot_mask) as usize;
        let offset = slot_idx * RDMA_SLOT_BYTES;
        let Some(dst_slice) = self.tx_buf.get_mut(offset..offset + frame.len()) else {
            return false;
        };
        dst_slice.copy_from_slice(frame);

        let local_addr = (self.tx_buf.as_ptr() as u64) + (offset as u64);
        let remote_addr = self.hot.remote_rx_addr + (offset as u64);
        let imm_host = pack_rdma_imm(slot_idx as u8, msg_type, 0, frame.len() as u32);
        let wr_id = self.next_wr_id;
        self.next_wr_id = wr_id.wrapping_add(1).max(1);

        let mut sge = IbvSge {
            addr: local_addr,
            length: frame.len() as u32,
            lkey: self.hot.tx_lkey,
        };
        // SAFETY: `IbvSendWr` is POD and all active fields for RDMA_WRITE_WITH_IMM are set below.
        let mut wr: IbvSendWr = unsafe { std::mem::zeroed() };
        wr.wr_id = wr_id;
        wr.sg_list = &raw mut sge;
        wr.num_sge = 1;
        wr.opcode = IBV_WR_RDMA_WRITE_WITH_IMM;
        wr.send_flags = IBV_SEND_SIGNALED;
        // QUIRK: `libibverbs` stores `imm_data` in network byte order (`__be32`).
        wr.imm_data = imm_host.to_be();
        wr.remote_addr = remote_addr;
        wr.rkey = self.hot.remote_rkey;

        // SAFETY: `self.hot.qp` is RTS; `sge` points inside registered `tx_buf`; `remote_addr`/`rkey` verified in handshake.
        let rc = unsafe { ibv_post_send(self.hot.qp, &raw mut wr) };
        if rc != 0 {
            self.hot.state = RDMA_PEER_STATE_FAILED;
            return false;
        }
        self.hot.tx_slot = (self.hot.tx_slot.wrapping_add(1)) & self.hot.slot_mask;
        self.hot.remote_credits -= 1;
        self.hot.send_in_flight += 1;
        true
    }

    #[inline]
    fn send_credit_return(&mut self, credits: u16) -> bool {
        if self.hot.state != RDMA_PEER_STATE_RTS || credits == 0 {
            return false;
        }
        self.drain_send_cq();
        if self.hot.state != RDMA_PEER_STATE_RTS
            || self.hot.send_in_flight as u32 >= RDMA_SQ_DEPTH - 1
        {
            return false;
        }
        let imm_host = pack_rdma_imm(0, 0, RDMA_IMM_FLAG_CREDIT_RETURN, credits as u32);
        let wr_id = self.next_wr_id;
        self.next_wr_id = wr_id.wrapping_add(1).max(1);

        // SAFETY: `IbvSendWr` is POD; 0-byte RDMA_WRITE_WITH_IMM uses `num_sge = 0`.
        let mut wr: IbvSendWr = unsafe { std::mem::zeroed() };
        wr.wr_id = wr_id;
        wr.num_sge = 0;
        wr.opcode = IBV_WR_RDMA_WRITE_WITH_IMM;
        wr.send_flags = IBV_SEND_SIGNALED;
        wr.imm_data = imm_host.to_be();
        wr.remote_addr = self.hot.remote_rx_addr;
        wr.rkey = self.hot.remote_rkey;

        // SAFETY: `self.hot.qp` is RTS and 0-byte write accesses no local/remote memory.
        let rc = unsafe { ibv_post_send(self.hot.qp, &raw mut wr) };
        if rc != 0 {
            self.hot.state = RDMA_PEER_STATE_FAILED;
            return false;
        }
        self.hot.send_in_flight += 1;
        true
    }

    pub(super) fn poll_recv(&mut self, out_frames: &mut Vec<Vec<u8>>) -> usize {
        if self.hot.state != RDMA_PEER_STATE_RTS {
            return 0;
        }
        self.drain_send_cq();
        let mut wcs = [IbvWc::default(); 16];
        let mut delivered = 0usize;
        loop {
            // SAFETY: `self.hot.recv_cq` is valid and `wcs` holds 16 elements.
            let n = unsafe { ibv_poll_cq(self.hot.recv_cq, 16, wcs.as_mut_ptr()) };
            if n < 0 {
                self.hot.state = RDMA_PEER_STATE_FAILED;
                break;
            }
            if n == 0 {
                break;
            }
            let count = (n as usize).min(wcs.len());
        for wc in &wcs[..count] {
                if !self.post_empty_recv() {
                    self.hot.state = RDMA_PEER_STATE_FAILED;
                    break;
                }
                if wc.status != IBV_WC_SUCCESS {
                    self.hot.state = RDMA_PEER_STATE_FAILED;
                    break;
                }
                if wc.opcode != IBV_WC_RECV_RDMA_WITH_IMM || (wc.wc_flags & IBV_WC_WITH_IMM) == 0 {
                    continue;
                }
                let (slot_idx, _msg_type, flags, payload_len) =
                    unpack_rdma_imm(u32::from_be(wc.imm_data));
                if (flags & RDMA_IMM_FLAG_CREDIT_RETURN) != 0 {
                    let returned = (payload_len as u16).min(RDMA_RING_SLOTS as u16);
                    self.hot.remote_credits = self
                        .hot
                        .remote_credits
                        .saturating_add(returned)
                        .min(RDMA_RING_SLOTS as u16);
                    continue;
                }
                let len = payload_len as usize;
                let sidx = (slot_idx as usize) & (self.hot.slot_mask as usize);
                if len == 0 || len > RDMA_SLOT_BYTES {
                    continue;
                }
                let start = sidx * RDMA_SLOT_BYTES;
                let Some(frame_slice) = self.rx_buf.get(start..start + len) else {
                    continue;
                };
                out_frames.push(frame_slice.to_vec());
                delivered += 1;
                self.hot.pending_credit_returns = self.hot.pending_credit_returns.saturating_add(1);
                if self.hot.pending_credit_returns >= 4 {
                    let c = self.hot.pending_credit_returns;
                    if self.send_credit_return(c) {
                        self.hot.pending_credit_returns = 0;
                    }
                }
            }
            if (n as usize) < 16 || self.hot.state != RDMA_PEER_STATE_RTS {
                break;
            }
        }
        if self.hot.pending_credit_returns > 0 {
            let c = self.hot.pending_credit_returns;
            if self.send_credit_return(c) {
                self.hot.pending_credit_returns = 0;
            }
        }
        delivered
    }

    #[cold]
    #[inline(never)]
    pub(super) fn destroy(&mut self, lib: &IbvLib) {
        // SAFETY: Destroying libibverbs resources in reverse creation order (QP -> CQ -> MR) while PD/ctx are alive.
        unsafe {
            if !self.hot.qp.is_null() {
                (lib.destroy_qp)(self.hot.qp);
                self.hot.qp = ptr::null_mut();
            }
            if !self.hot.recv_cq.is_null() {
                (lib.destroy_cq)(self.hot.recv_cq);
                self.hot.recv_cq = ptr::null_mut();
            }
            if !self.hot.send_cq.is_null() {
                (lib.destroy_cq)(self.hot.send_cq);
                self.hot.send_cq = ptr::null_mut();
            }
            if !self.rx_mr.is_null() {
                (lib.dereg_mr)(self.rx_mr);
                self.rx_mr = ptr::null_mut();
            }
            if !self.tx_mr.is_null() {
                (lib.dereg_mr)(self.tx_mr);
                self.tx_mr = ptr::null_mut();
            }
        }
        self.hot.state = RDMA_PEER_STATE_FAILED;
    }
}
