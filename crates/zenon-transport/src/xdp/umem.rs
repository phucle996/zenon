use std::ffi::CString;
use std::os::fd::{FromRawFd, OwnedFd};

use zenon_core::{HugeSlab, Result, SpscRing, ZenonError, bootstrap_probe};
use zenon_worker::CHUNK_SLOT_BYTES;

pub const XDP_FRAME_SIZE: usize = 4096;
pub const XDP_FRAMES_PER_CHUNK: usize = 8;

const _: () = assert!(CHUNK_SLOT_BYTES == XDP_FRAME_SIZE * XDP_FRAMES_PER_CHUNK);
const _: () = assert!(std::mem::size_of::<XdpDesc>() == 16);

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XdpDesc {
    pub addr: u64,
    pub len: u32,
    pub options: u32,
}

pub struct XdpUmemArena {
    slab: HugeSlab,
    chunk_slot_count: u16,
    frame_count: usize,
    fill_ring: SpscRing<XdpDesc>,
    comp_ring: SpscRing<XdpDesc>,
    rx_ring: SpscRing<XdpDesc>,
    tx_ring: SpscRing<XdpDesc>,
}

impl XdpUmemArena {
    pub fn new(chunk_slot_count: u16) -> Result<Self> {
        if chunk_slot_count == 0 {
            return Err(ZenonError::InvalidArg(
                "XDP UMEM requires at least 1 chunk slot".into(),
            ));
        }
        let total_bytes = (chunk_slot_count as usize)
            .checked_mul(CHUNK_SLOT_BYTES)
            .ok_or_else(|| ZenonError::InvalidArg("XDP UMEM size overflow".into()))?;
        let slab = HugeSlab::allocate(total_bytes)?;
        let frame_count = (chunk_slot_count as usize) * XDP_FRAMES_PER_CHUNK;

        Ok(Self {
            slab,
            chunk_slot_count,
            frame_count,
            fill_ring: SpscRing::with_capacity(frame_count),
            comp_ring: SpscRing::with_capacity(frame_count),
            rx_ring: SpscRing::with_capacity(frame_count),
            tx_ring: SpscRing::with_capacity(frame_count),
        })
    }

    #[inline(always)]
    pub fn base_ptr(&self) -> *const u8 {
        self.slab.as_ptr()
    }

    #[inline(always)]
    pub fn mapped_bytes(&self) -> usize {
        self.slab.len()
    }

    #[inline(always)]
    pub fn chunk_slot_count(&self) -> u16 {
        self.chunk_slot_count
    }

    #[inline(always)]
    pub fn frame_count(&self) -> usize {
        self.frame_count
    }

    #[inline(always)]
    pub fn fill_ring(&self) -> &SpscRing<XdpDesc> {
        &self.fill_ring
    }

    #[inline(always)]
    pub fn comp_ring(&self) -> &SpscRing<XdpDesc> {
        &self.comp_ring
    }

    #[inline(always)]
    pub fn rx_ring(&self) -> &SpscRing<XdpDesc> {
        &self.rx_ring
    }

    #[inline(always)]
    pub fn tx_ring(&self) -> &SpscRing<XdpDesc> {
        &self.tx_ring
    }

    #[inline(always)]
    pub fn frame_addr(&self, chunk_slot: u16, sub_frame: u8) -> Result<u64> {
        if chunk_slot >= self.chunk_slot_count || (sub_frame as usize) >= XDP_FRAMES_PER_CHUNK {
            return Err(ZenonError::InvalidArg(format!(
                "invalid XDP frame coordinates ({chunk_slot}, {sub_frame})"
            )));
        }
        let offset =
            (chunk_slot as usize) * CHUNK_SLOT_BYTES + (sub_frame as usize) * XDP_FRAME_SIZE;
        Ok(offset as u64)
    }

    pub fn populate_fill_ring(&self) -> usize {
        let mut pushed = 0usize;
        for frame_idx in 0..self.frame_count {
            let desc = XdpDesc {
                addr: (frame_idx * XDP_FRAME_SIZE) as u64,
                len: XDP_FRAME_SIZE as u32,
                options: 0,
            };
            if self.fill_ring.try_push(desc).is_err() {
                break;
            }
            pushed += 1;
        }
        pushed
    }

    #[inline(always)]
    pub fn chunk_slot_slice(&self, chunk_slot: u16) -> Result<&[u8]> {
        if chunk_slot >= self.chunk_slot_count {
            return Err(ZenonError::InvalidArg(format!(
                "XDP chunk slot {chunk_slot} out of range (count {})",
                self.chunk_slot_count
            )));
        }
        let start = (chunk_slot as usize) * CHUNK_SLOT_BYTES;
        Ok(&self.slab[start..start + CHUNK_SLOT_BYTES])
    }

    #[inline(always)]
    pub fn chunk_slot_mut(&mut self, chunk_slot: u16) -> Result<&mut [u8]> {
        if chunk_slot >= self.chunk_slot_count {
            return Err(ZenonError::InvalidArg(format!(
                "XDP chunk slot {chunk_slot} out of range (count {})",
                self.chunk_slot_count
            )));
        }
        let start = (chunk_slot as usize) * CHUNK_SLOT_BYTES;
        Ok(&mut self.slab[start..start + CHUNK_SLOT_BYTES])
    }

    #[inline(always)]
    pub fn frame_slice(&self, desc: XdpDesc) -> Result<&[u8]> {
        let start = desc.addr as usize;
        let len = desc.len as usize;
        let end = start
            .checked_add(len)
            .ok_or_else(|| ZenonError::InvalidArg("XDP desc offset overflow".into()))?;
        let usable = self.frame_count * XDP_FRAME_SIZE;
        if len > XDP_FRAME_SIZE || end > usable {
            return Err(ZenonError::InvalidArg(format!(
                "XDP desc [{start}..{end}] out of UMEM bounds ({usable})"
            )));
        }
        Ok(&self.slab[start..end])
    }
}

pub fn open_af_xdp_socket(iface: &str, queue_id: u32) -> Result<OwnedFd> {
    let profile = bootstrap_probe()?;
    if !profile.net.af_xdp_capable {
        return Err(ZenonError::KernelUnsupported(
            "AF_XDP sockets unsupported or lacking privileges on this host".into(),
        ));
    }
    if iface.is_empty() {
        return Err(ZenonError::InvalidArg("interface name is empty".into()));
    }
    let c_iface = CString::new(iface)
        .map_err(|_| ZenonError::InvalidArg("interface name contains nul byte".into()))?;
    // SAFETY: `c_iface` is a valid NUL-terminated C string.
    let ifindex = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
    if ifindex == 0 {
        return Err(ZenonError::InvalidArg(format!(
            "unknown network interface '{iface}'"
        )));
    }
    if let Some(nic) = profile.net.nics.iter().find(|n| n.iface == iface)
        && nic.rx_queues > 0
        && queue_id >= nic.rx_queues as u32
    {
        return Err(ZenonError::InvalidArg(format!(
            "queue_id {queue_id} exceeds {iface} rx_queues ({})",
            nic.rx_queues
        )));
    }

    // SAFETY: valid AF_XDP socket creation parameters.
    let raw = unsafe { libc::socket(libc::AF_XDP, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(ZenonError::Io(std::io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a newly opened valid file descriptor uniquely owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}
