use std::mem::{align_of, size_of};

use zenon_core::{Result, ZenonError};

pub const RDMA_RING_SLOTS: usize = 16;
pub const RDMA_SLOT_BYTES: usize = 256 * 1024;
pub const RDMA_HANDSHAKE_SIZE: usize = 48;

pub const RDMA_IMM_FLAG_CREDIT_RETURN: u8 = 1 << 0;

pub const RDMA_PEER_STATE_INIT: u8 = 0;
pub const RDMA_PEER_STATE_RTS: u8 = 1;
pub const RDMA_PEER_STATE_FAILED: u8 = 2;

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
            rx_ring_addr: u64::from_le_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ]),
            rx_rkey: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            qpn: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            psn: u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
            slot_bytes: u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]),
            gid,
            lid: u16::from_le_bytes([buf[40], buf[41]]),
            slot_count: u16::from_le_bytes([buf[42], buf[43]]),
            mtu: buf[44],
            gid_index: buf[45],
            flags: u16::from_le_bytes([buf[46], buf[47]]),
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
