use zenon_core::{CoreId, Result, ZenonError};
use zenon_worker::{CHUNK_HEADER_SIZE, CHUNK_MAGIC};

use crate::proto::{L4_REQ_HEADER_SIZE, L4_REQ_MAGIC};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SteerAction {
    ForwardToCore(CoreId),
    DropInvalidMagic,
    DropQuotaExceeded,
    PassToKernel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XdpBucketSteerer {
    bucket_to_core: [CoreId; 256],
    tenant_drop_mask: u64,
}

impl XdpBucketSteerer {
    pub fn new(core_count: u16) -> Result<Self> {
        if core_count == 0 {
            return Err(ZenonError::InvalidArg(
                "XdpBucketSteerer requires core_count >= 1".into(),
            ));
        }
        let mut bucket_to_core = [CoreId(0); 256];
        for (bucket, slot) in bucket_to_core.iter_mut().enumerate() {
            *slot = CoreId((bucket as u16) % core_count);
        }
        Ok(Self {
            bucket_to_core,
            tenant_drop_mask: 0,
        })
    }

    pub const fn from_lut(bucket_to_core: [CoreId; 256], tenant_drop_mask: u64) -> Self {
        Self {
            bucket_to_core,
            tenant_drop_mask,
        }
    }

    #[inline(always)]
    pub fn set_bucket_core(&mut self, bucket_id: u8, core: CoreId) {
        self.bucket_to_core[bucket_id as usize] = core;
    }

    #[inline(always)]
    pub fn set_tenant_dropped(&mut self, tenant_id: u16, dropped: bool) {
        if tenant_id >= 64 {
            return;
        }
        let bit = 1u64 << tenant_id;
        if dropped {
            self.tenant_drop_mask |= bit;
        } else {
            self.tenant_drop_mask &= !bit;
        }
    }

    #[inline(always)]
    pub fn tenant_drop_mask(&self) -> u64 {
        self.tenant_drop_mask
    }

    #[inline(never)]
    pub fn classify_packet(&self, pkt: &[u8]) -> SteerAction {
        if pkt.len() < 4 {
            return SteerAction::PassToKernel;
        }
        let magic = u32::from_le_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
        match magic {
            L4_REQ_MAGIC => {
                if pkt.len() < L4_REQ_HEADER_SIZE {
                    return SteerAction::DropInvalidMagic;
                }
                let bucket_id = u16::from_le_bytes([pkt[8], pkt[9]]);
                let tenant_id = u16::from_le_bytes([pkt[10], pkt[11]]);
                if tenant_id < 64 && ((self.tenant_drop_mask >> tenant_id) & 1) != 0 {
                    return SteerAction::DropQuotaExceeded;
                }
                SteerAction::ForwardToCore(self.bucket_to_core[(bucket_id & 0xFF) as usize])
            }
            CHUNK_MAGIC => {
                if pkt.len() < CHUNK_HEADER_SIZE {
                    return SteerAction::DropInvalidMagic;
                }
                let req_id = u32::from_le_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
                SteerAction::ForwardToCore(self.bucket_to_core[(req_id & 0xFF) as usize])
            }
            _ => SteerAction::DropInvalidMagic,
        }
    }
}
