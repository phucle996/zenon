use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use zenon_core::{Result, ZenonError};
use zenon_pool::PoolableResource;
use zenon_worker::CHUNK_SLOT_BYTES;

use crate::rdma::mr::RdmaMemoryRegion;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QpState {
    Reset,
    Init,
    Rtr,
    Rts,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RdmaWorkReq {
    WriteImm {
        local_slot: u16,
        len: u32,
        remote_addr: u64,
        rkey: u32,
        imm_data: u32,
    },
    ReadSlot {
        local_slot: u16,
        len: u32,
        remote_addr: u64,
        rkey: u32,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RdmaCompletion {
    pub wr_id: u64,
    pub local_slot: u16,
    pub bytes_transferred: u32,
    pub imm_data: Option<u32>,
}

#[derive(Debug)]
pub struct RdmaQueuePair {
    qp_num: u32,
    remote_qp_num: u32,
    port_num: u8,
    state: QpState,
    mr: RdmaMemoryRegion,
    sq_depth: usize,
    next_wr_id: u64,
    completions: VecDeque<RdmaCompletion>,
    tx_clean: bool,
    created_ms: u64,
    last_used_ms: u64,
}

impl RdmaQueuePair {
    pub fn new(qp_num: u32, mr: RdmaMemoryRegion, sq_depth: usize, now_ms: u64) -> Self {
        let cap = sq_depth.max(1);
        Self {
            qp_num,
            remote_qp_num: 0,
            port_num: 0,
            state: QpState::Reset,
            mr,
            sq_depth: cap,
            next_wr_id: 1,
            completions: VecDeque::with_capacity(cap),
            tx_clean: true,
            created_ms: now_ms,
            last_used_ms: now_ms,
        }
    }

    #[inline(always)]
    pub fn state(&self) -> QpState {
        self.state
    }

    #[inline(always)]
    pub fn qp_num(&self) -> u32 {
        self.qp_num
    }

    #[inline(always)]
    pub fn remote_qp_num(&self) -> u32 {
        self.remote_qp_num
    }

    #[inline(always)]
    pub fn port_num(&self) -> u8 {
        self.port_num
    }

    #[inline(always)]
    pub fn mr(&self) -> RdmaMemoryRegion {
        self.mr
    }

    pub fn transition_to_init(&mut self, port_num: u8) -> Result<()> {
        if self.state != QpState::Reset {
            return Err(ZenonError::InvalidArg(format!(
                "cannot transition QP {} from {:?} to Init",
                self.qp_num, self.state
            )));
        }
        if port_num == 0 {
            return Err(ZenonError::InvalidArg("RDMA port_num must be >= 1".into()));
        }
        self.port_num = port_num;
        self.state = QpState::Init;
        Ok(())
    }

    pub fn transition_to_rtr(&mut self, remote_qp_num: u32) -> Result<()> {
        if self.state != QpState::Init {
            return Err(ZenonError::InvalidArg(format!(
                "cannot transition QP {} from {:?} to Rtr",
                self.qp_num, self.state
            )));
        }
        if remote_qp_num == 0 {
            return Err(ZenonError::InvalidArg(
                "RDMA remote_qp_num must be non-zero".into(),
            ));
        }
        self.remote_qp_num = remote_qp_num;
        self.state = QpState::Rtr;
        Ok(())
    }

    pub fn transition_to_rts(&mut self) -> Result<()> {
        if self.state != QpState::Rtr {
            return Err(ZenonError::InvalidArg(format!(
                "cannot transition QP {} from {:?} to Rts",
                self.qp_num, self.state
            )));
        }
        self.state = QpState::Rts;
        Ok(())
    }

    pub fn transition_to_error(&mut self) {
        self.state = QpState::Error;
        self.tx_clean = false;
    }

    pub fn post_work_req(&mut self, wr: RdmaWorkReq) -> Result<u64> {
        if self.state != QpState::Rts {
            return Err(ZenonError::InvalidArg(format!(
                "QP {} not in Rts state (current {:?})",
                self.qp_num, self.state
            )));
        }
        if self.completions.len() >= self.sq_depth {
            return Err(ZenonError::Full(format!(
                "QP {} send queue full ({})",
                self.qp_num, self.sq_depth
            )));
        }
        let (local_slot, len, remote_addr, rkey, imm_data) = match wr {
            RdmaWorkReq::WriteImm {
                local_slot,
                len,
                remote_addr,
                rkey,
                imm_data,
            } => (local_slot, len, remote_addr, rkey, Some(imm_data)),
            RdmaWorkReq::ReadSlot {
                local_slot,
                len,
                remote_addr,
                rkey,
            } => (local_slot, len, remote_addr, rkey, None),
        };
        let _ = self.mr.slot_raddr(local_slot)?;
        if (len as usize) > CHUNK_SLOT_BYTES {
            return Err(ZenonError::InvalidArg(format!(
                "RDMA WR len {len} exceeds chunk slot size {CHUNK_SLOT_BYTES}"
            )));
        }
        if remote_addr == 0 || rkey == 0 {
            return Err(ZenonError::InvalidArg(
                "RDMA WR requires non-zero remote_addr and rkey".into(),
            ));
        }

        let wr_id = self.next_wr_id;
        self.next_wr_id = self.next_wr_id.wrapping_add(1).max(1);
        self.completions.push_back(RdmaCompletion {
            wr_id,
            local_slot,
            bytes_transferred: len,
            imm_data,
        });
        Ok(wr_id)
    }

    #[inline(always)]
    pub fn poll_completion(&mut self) -> Option<RdmaCompletion> {
        self.completions.pop_front()
    }
}

impl PoolableResource for RdmaQueuePair {
    #[inline(always)]
    fn is_healthy(&self) -> bool {
        self.state == QpState::Rts
    }

    #[inline(always)]
    fn is_tx_clean(&self) -> bool {
        self.tx_clean && self.completions.is_empty()
    }

    #[inline(always)]
    fn reset_session(&mut self) -> bool {
        if self.state != QpState::Rts {
            return false;
        }
        self.completions.clear();
        self.tx_clean = true;
        true
    }

    fn close(&mut self) {
        self.state = QpState::Error;
        self.tx_clean = false;
        self.completions.clear();
    }

    #[inline(always)]
    fn created_at_ms(&self) -> u64 {
        self.created_ms
    }

    #[inline(always)]
    fn last_used_at_ms(&self) -> u64 {
        self.last_used_ms
    }

    #[inline(always)]
    fn touch_at_ms(&mut self, now_ms: u64) {
        self.last_used_ms = now_ms;
    }
}
