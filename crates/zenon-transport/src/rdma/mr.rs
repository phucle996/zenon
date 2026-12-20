use zenon_core::{RdmaDeviceInfo, Result, ZenonError, bootstrap_probe};
use zenon_worker::{CHUNK_SLOT_BYTES, IsolatedWorkerArena};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdmaMemoryRegion {
    pub base_addr: u64,
    pub len: usize,
    pub lkey: u32,
    pub rkey: u32,
    pub slot_count: u16,
}

impl RdmaMemoryRegion {
    pub fn from_worker_arena(arena: &IsolatedWorkerArena, lkey: u32, rkey: u32) -> Result<Self> {
        let slot_count = arena.slot_count();
        let len = arena.usable_bytes();
        let base_addr = arena.base_ptr() as u64;
        if slot_count == 0 || base_addr == 0 {
            return Err(ZenonError::InvalidArg(
                "worker arena has invalid base or zero slots".into(),
            ));
        }
        let required = (slot_count as usize)
            .checked_mul(CHUNK_SLOT_BYTES)
            .ok_or_else(|| ZenonError::InvalidArg("rdma mr slot span overflow".into()))?;
        if required > len {
            return Err(ZenonError::InvalidArg(format!(
                "rdma mr usable length {len} smaller than slots span {required}"
            )));
        }
        Ok(Self {
            base_addr,
            len,
            lkey,
            rkey,
            slot_count,
        })
    }

    #[inline(always)]
    pub fn slot_raddr(&self, slot_id: u16) -> Result<u64> {
        if slot_id >= self.slot_count {
            return Err(ZenonError::InvalidArg(format!(
                "rdma slot_id {slot_id} out of range (count {})",
                self.slot_count
            )));
        }
        Ok(self.base_addr + (slot_id as u64) * (CHUNK_SLOT_BYTES as u64))
    }
}

pub fn open_hardware_device() -> Result<RdmaDeviceInfo> {
    let profile = bootstrap_probe()?;
    if profile.net.rdma_devices.is_empty() {
        return Err(ZenonError::KernelUnsupported(
            "no RDMA/RoCEv2 hardware devices detected".into(),
        ));
    }
    let dev = profile
        .net
        .rdma_devices
        .iter()
        .find(|d| d.active_ports > 0)
        .unwrap_or(&profile.net.rdma_devices[0]);
    Ok(dev.clone())
}
