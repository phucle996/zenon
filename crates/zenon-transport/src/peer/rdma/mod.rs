mod peer;
mod verbs;
mod wire;

use std::ffi::CStr;
use std::ptr;
use std::sync::Arc;

use zenon_core::{CoreClock, NodeId, Result, SelectedTransport, ZenonError, bootstrap_probe};

pub use wire::{
    RDMA_HANDSHAKE_SIZE, RDMA_IMM_FLAG_CREDIT_RETURN, RDMA_PEER_STATE_FAILED, RDMA_PEER_STATE_INIT,
    RDMA_PEER_STATE_RTS, RDMA_RING_SLOTS, RDMA_SLOT_BYTES, RdmaHandshake, pack_rdma_imm,
    pack_rdma_imm_asm, unpack_rdma_imm, unpack_rdma_imm_asm,
};

use peer::{RdmaPeerEndpoint, RdmaPortSpec};
use verbs::{IBV_MTU_1024, IBV_PORT_ACTIVE, IbvContext, IbvLib, IbvPd, IbvPortAttr};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RdmaMeshStats {
    pub enabled: bool,
    pub device_name: String,
    pub active_peers: usize,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

struct RdmaDeviceCold {
    lib: Arc<IbvLib>,
    ctx: *mut IbvContext,
    pd: *mut IbvPd,
    device_name: String,
    port_num: u8,
    lid: u16,
    gid: [u8; 16],
    gid_index: u8,
    active_mtu: u8,
}

pub struct RdmaEngine {
    cold: Box<RdmaDeviceCold>,
    peers: Vec<(NodeId, RdmaPeerEndpoint)>,
    next_psn_seed: u32,
    tx_frames: u64,
    rx_frames: u64,
    tx_bytes: u64,
    rx_bytes: u64,
    rx_scratch: Vec<Vec<u8>>,
}

// SAFETY: `RdmaEngine` is owned by a single `CorePeerMesh` on its pinned core;
// `Drop` drops all peer endpoints (destroying QPs/CQs/MRs) before deallocating `pd` and closing `ctx`.
unsafe impl Send for RdmaEngine {}

impl Drop for RdmaEngine {
    fn drop(&mut self) {
        self.peers.clear();
        // SAFETY: All peer endpoints (QPs/CQs/MRs) are dropped above; deallocate PD then close device context.
        unsafe {
            if !self.cold.pd.is_null() {
                (self.cold.lib.dealloc_pd)(self.cold.pd);
                self.cold.pd = ptr::null_mut();
            }
            if !self.cold.ctx.is_null() {
                (self.cold.lib.close_device)(self.cold.ctx);
                self.cold.ctx = ptr::null_mut();
            }
        }
    }
}

fn select_roce_gid(
    lib: &IbvLib,
    ctx: *mut IbvContext,
    port_num: u8,
    gid_tbl_len: i32,
) -> Option<(u8, [u8; 16])> {
    let cap = gid_tbl_len.clamp(0, 64);
    let mut fallback: Option<(u8, [u8; 16])> = None;
    for idx in 0..cap {
        let mut gid = [0u8; 16];
        // SAFETY: `ctx` is a valid opened ibv_context and `gid` is a valid 16-byte buffer.
        if unsafe { (lib.query_gid)(ctx, port_num, idx, &raw mut gid) } != 0 {
            continue;
        }
        if gid == [0u8; 16] {
            continue;
        }
        let is_ipv4_mapped = gid[0..10] == [0u8; 10] && gid[10] == 0xFF && gid[11] == 0xFF;
        if is_ipv4_mapped {
            return Some((idx as u8, gid));
        }
        if fallback.is_none() {
            fallback = Some((idx as u8, gid));
        }
    }
    fallback
}

impl RdmaEngine {
    #[inline]
    fn find_peer(&self, peer: NodeId) -> Option<&RdmaPeerEndpoint> {
        self.peers
            .iter()
            .find(|(id, _)| *id == peer)
            .map(|(_, ep)| ep)
    }

    #[inline]
    fn find_peer_mut(&mut self, peer: NodeId) -> Option<&mut RdmaPeerEndpoint> {
        self.peers
            .iter_mut()
            .find(|(id, _)| *id == peer)
            .map(|(_, ep)| ep)
    }

    #[cold]
    #[inline(never)]
    pub fn try_open() -> Option<Self> {
        if std::env::var("ZENON_RDMA").ok().as_deref() == Some("0") {
            return None;
        }
        let hw = bootstrap_probe().ok()?;
        if hw.net.preferred_peer_transport != SelectedTransport::RdmaRoce {
            return None;
        }
        Self::open_first_active().ok()
    }

    #[cold]
    #[inline(never)]
    pub fn open_first_active() -> Result<Self> {
        let lib = Arc::new(IbvLib::load()?);
        let mut num_devices: i32 = 0;
        // SAFETY: `num_devices` is a valid out-pointer.
        let dev_list = unsafe { (lib.get_device_list)(&raw mut num_devices) };
        if dev_list.is_null() || num_devices <= 0 {
            if !dev_list.is_null() {
                // SAFETY: `dev_list` was returned by `ibv_get_device_list`.
                unsafe {
                    (lib.free_device_list)(dev_list);
                }
            }
            return Err(ZenonError::KernelUnsupported(
                "no active RDMA devices found".into(),
            ));
        }

        let free_device_list = lib.free_device_list;
        let mut opened: Option<RdmaDeviceCold> = None;
        for i in 0..num_devices as usize {
            // SAFETY: `i < num_devices` within `dev_list`.
            let dev = unsafe { *dev_list.add(i) };
            if dev.is_null() {
                continue;
            }
            // SAFETY: `dev` is a valid `ibv_device` from `dev_list`.
            let ctx = unsafe { (lib.open_device)(dev) };
            if ctx.is_null() {
                continue;
            }
            // SAFETY: `IbvPortAttr` is POD.
            let mut port_attr: IbvPortAttr = unsafe { std::mem::zeroed() };
            // SAFETY: `ctx` is valid; port 1 is standard HCA port.
            let qrc = unsafe { (lib.query_port)(ctx, 1, &raw mut port_attr) };
            if qrc != 0 || port_attr.state != IBV_PORT_ACTIVE {
                // SAFETY: `ctx` was opened above and not kept.
                unsafe {
                    (lib.close_device)(ctx);
                }
                continue;
            }
            let Some((gid_index, gid)) = select_roce_gid(&lib, ctx, 1, port_attr.gid_tbl_len)
            else {
                // SAFETY: `ctx` was opened above and not kept.
                unsafe {
                    (lib.close_device)(ctx);
                }
                continue;
            };
            // SAFETY: `ctx` is valid.
            let pd = unsafe { (lib.alloc_pd)(ctx) };
            if pd.is_null() {
                // SAFETY: `ctx` was opened above and not kept.
                unsafe {
                    (lib.close_device)(ctx);
                }
                continue;
            }
            // SAFETY: `ibv_get_device_name` returns a NUL-terminated C string valid while `dev_list` is alive.
            let name_ptr = unsafe { (lib.get_device_name)(dev) };
            let device_name = if name_ptr.is_null() {
                String::from("rdma0")
            } else {
                // SAFETY: `name_ptr` is non-null and NUL-terminated.
                unsafe { CStr::from_ptr(name_ptr) }
                    .to_string_lossy()
                    .into_owned()
            };
            let active_mtu = if port_attr.active_mtu == 0 {
                IBV_MTU_1024 as u8
            } else {
                port_attr.active_mtu as u8
            };
            opened = Some(RdmaDeviceCold {
                lib: Arc::clone(&lib),
                ctx,
                pd,
                device_name,
                port_num: 1,
                lid: port_attr.lid,
                gid,
                gid_index,
                active_mtu,
            });
            break;
        }
        // SAFETY: `dev_list` was returned by `ibv_get_device_list`; `ctx` holds its own reference.
        unsafe {
            (free_device_list)(dev_list);
        }
        let Some(cold) = opened else {
            return Err(ZenonError::KernelUnsupported("no active RDMA port".into()));
        };
        let psn_seed = ((CoreClock::now_ns() as u32) ^ std::process::id()) & 0x00FF_FFFF;
        Ok(Self {
            cold: Box::new(cold),
            peers: Vec::with_capacity(8),
            next_psn_seed: psn_seed,
            tx_frames: 0,
            rx_frames: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            rx_scratch: Vec::with_capacity(32),
        })
    }

    pub fn ensure_peer_handshake(&mut self, peer: NodeId) -> Result<(RdmaHandshake, bool)> {
        if let Some(ep) = self.find_peer(peer)
            && ep.hot.state != RDMA_PEER_STATE_FAILED
        {
            return Ok((ep.local_handshake, !ep.handshake_sent));
        }
        self.reset_peer(peer);
        self.next_psn_seed = self.next_psn_seed.wrapping_add(131) & 0x00FF_FFFF;
        let ep = RdmaPeerEndpoint::create(
            Arc::clone(&self.cold.lib),
            self.cold.ctx,
            self.cold.pd,
            RdmaPortSpec {
                port_num: self.cold.port_num,
                lid: self.cold.lid,
                gid: self.cold.gid,
                gid_index: self.cold.gid_index,
                mtu: self.cold.active_mtu,
                psn: self.next_psn_seed,
            },
        )?;
        let hs = ep.local_handshake;
        self.peers.push((peer, ep));
        Ok((hs, true))
    }

    #[inline]
    pub fn mark_handshake_sent(&mut self, peer: NodeId) {
        if let Some(ep) = self.find_peer_mut(peer) {
            ep.handshake_sent = true;
        }
    }

    pub fn on_remote_handshake(
        &mut self,
        peer: NodeId,
        remote: &RdmaHandshake,
    ) -> Result<(Option<RdmaHandshake>, bool)> {
        let needs_recreate = self.find_peer(peer).is_some_and(|ep| {
            ep.is_rts()
                && (ep.remote_qpn != remote.qpn || ep.hot.remote_rx_addr != remote.rx_ring_addr)
        });
        if needs_recreate {
            self.reset_peer(peer);
        }
        let (local_hs, need_reply) = self.ensure_peer_handshake(peer)?;
        let port_num = self.cold.port_num;
        let gid_index = self.cold.gid_index;
        let Some(ep) = self.find_peer_mut(peer) else {
            return Ok((None, needs_recreate));
        };
        if ep.is_rts() {
            return Ok((None, false));
        }
        ep.connect_rtr_rts(port_num, gid_index, remote)?;
        Ok((need_reply.then_some(local_hs), needs_recreate))
    }

    pub fn reset_peer(&mut self, peer: NodeId) {
        if let Some(pos) = self.peers.iter().position(|(id, _)| *id == peer) {
            let _ = self.peers.swap_remove(pos);
        }
    }

    #[inline]
    pub fn try_send(&mut self, peer: NodeId, msg_type: u8, frame: &[u8]) -> bool {
        let Some(ep) = self.find_peer_mut(peer) else {
            return false;
        };
        if ep.try_write_imm(msg_type, frame) {
            self.tx_frames = self.tx_frames.wrapping_add(1);
            self.tx_bytes = self.tx_bytes.wrapping_add(frame.len() as u64);
            return true;
        }
        false
    }

    pub fn poll_incoming(&mut self, out: &mut Vec<(NodeId, Vec<u8>)>) -> usize {
        let mut total = 0usize;
        let mut idx = 0usize;
        while idx < self.peers.len() {
            let peer = self.peers[idx].0;
            self.rx_scratch.clear();
            let got = self.peers[idx].1.poll_recv(&mut self.rx_scratch);
            if got > 0 {
                for frame in self.rx_scratch.drain(..) {
                    self.rx_bytes = self.rx_bytes.wrapping_add(frame.len() as u64);
                    out.push((peer, frame));
                }
                self.rx_frames = self.rx_frames.wrapping_add(got as u64);
                total += got;
            }
            if self.peers[idx].1.hot.state == RDMA_PEER_STATE_FAILED {
                self.peers.swap_remove(idx);
            } else {
                idx += 1;
            }
        }
        total
    }

    #[inline]
    pub fn is_peer_rts(&self, peer: NodeId) -> bool {
        self.find_peer(peer).is_some_and(RdmaPeerEndpoint::is_rts)
    }

    pub fn stats(&self) -> RdmaMeshStats {
        RdmaMeshStats {
            enabled: true,
            device_name: self.cold.device_name.clone(),
            active_peers: self.peers.iter().filter(|(_, p)| p.is_rts()).count(),
            tx_frames: self.tx_frames,
            rx_frames: self.rx_frames,
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
        }
    }
}
