use std::collections::VecDeque;

use zenon_core::{Lsn, NamespaceId, Result, TabletId, ZenonError};

use crate::mode::NodeId;
use zenon_transport::peer::{PeerMsgType, encode_peer_frame};

use super::protocol::{
    SYNC_CHUNK_HEADER_SIZE, SYNC_CREDIT_PAYLOAD_SIZE, SYNC_FLAG_EOS_PHASE, SYNC_FLAG_HW_CRC,
    SyncChunkHeader, SyncCreditPayload, SyncCreditStatus, SyncPhase, decode_sync_chunk_verified,
    encode_sync_chunk_into, encode_sync_credit,
};
use super::ring::{DEFAULT_SYNC_SLOT_BYTES, DEFAULT_SYNC_WINDOW_SLOTS, SyncWindow};

pub const MAX_SYNC_CHUNK_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_SYNC_TOTAL_BYTES: usize = 512 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct LiveSyncConfig {
    pub chunk_payload_bytes: usize,
    pub window_slots: usize,
    pub cutover_max_lag_records: usize,
    pub skip_sw_crc_on_hw: bool,
}

impl Default for LiveSyncConfig {
    fn default() -> Self {
        Self {
            chunk_payload_bytes: DEFAULT_SYNC_SLOT_BYTES - SYNC_CHUNK_HEADER_SIZE - 64,
            window_slots: DEFAULT_SYNC_WINDOW_SLOTS,
            cutover_max_lag_records: 8,
            skip_sw_crc_on_hw: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveSyncDesc {
    pub sync_id: u64,
    pub ns_id: NamespaceId,
    pub tablet_id: TabletId,
    pub target_node: NodeId,
    pub base_lsn: Lsn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncDeltaRecord {
    pub lsn: Lsn,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LiveSyncStats {
    pub chunks_sent: u64,
    pub bytes_sent: u64,
    pub wal_deltas_streamed: u64,
    pub completed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SenderStage {
    ColdPax,
    HotSnapshot,
    WalDelta,
    AwaitingCutoverAck,
    Done,
}

pub struct LiveSyncSender {
    pub sync_id: u64,
    pub ns_id: NamespaceId,
    pub tablet_id: TabletId,
    pub target_node: NodeId,
    pub base_lsn: Lsn,
    cfg: LiveSyncConfig,
    window: SyncWindow,
    stage: SenderStage,
    pax_bytes: Vec<u8>,
    pax_offset: usize,
    pax_total_chunks: u32,
    hot_bytes: Vec<u8>,
    hot_offset: usize,
    hot_total_chunks: u32,
    delta_queue: VecDeque<SyncDeltaRecord>,
    delta_bytes_scratch: Vec<u8>,
    last_delta_lsn: Lsn,
    wal_deltas_streamed: u64,
    chunk_scratch: Vec<u8>,
    frame_scratch: Vec<u8>,
}

impl LiveSyncSender {
    pub fn new(
        desc: LiveSyncDesc,
        pax_bytes: Vec<u8>,
        hot_bytes: Vec<u8>,
        cfg: LiveSyncConfig,
    ) -> Result<Self> {
        if !(512..=MAX_SYNC_CHUNK_PAYLOAD_BYTES).contains(&cfg.chunk_payload_bytes) {
            return Err(ZenonError::InvalidArg(
                "chunk_payload_bytes must be in 512..=4 MiB".into(),
            ));
        }
        let window = SyncWindow::new(cfg.window_slots)?;
        let pax_total_chunks = pax_bytes.len().div_ceil(cfg.chunk_payload_bytes).max(1) as u32;
        let hot_total_chunks = hot_bytes.len().div_ceil(cfg.chunk_payload_bytes).max(1) as u32;
        Ok(Self {
            sync_id: desc.sync_id,
            ns_id: desc.ns_id,
            tablet_id: desc.tablet_id,
            target_node: desc.target_node,
            base_lsn: desc.base_lsn,
            cfg,
            window,
            stage: SenderStage::ColdPax,
            pax_bytes,
            pax_offset: 0,
            pax_total_chunks,
            hot_bytes,
            hot_offset: 0,
            hot_total_chunks,
            delta_queue: VecDeque::with_capacity(64),
            delta_bytes_scratch: Vec::with_capacity(cfg.chunk_payload_bytes),
            last_delta_lsn: desc.base_lsn,
            wal_deltas_streamed: 0,
            chunk_scratch: Vec::with_capacity(cfg.chunk_payload_bytes + SYNC_CHUNK_HEADER_SIZE),
            frame_scratch: Vec::with_capacity(
                cfg.chunk_payload_bytes + SYNC_CHUNK_HEADER_SIZE + 32,
            ),
        })
    }

    #[inline]
    pub fn feed_wal_delta(&mut self, lsn: Lsn, payload: Vec<u8>) {
        if lsn.0 <= self.base_lsn.0 || self.stage == SenderStage::Done {
            return;
        }
        self.delta_queue.push_back(SyncDeltaRecord { lsn, payload });
    }

    #[inline]
    pub fn final_lsn(&self) -> Lsn {
        self.last_delta_lsn.max(self.base_lsn)
    }

    #[inline]
    pub fn is_done(&self) -> bool {
        self.stage == SenderStage::Done
    }

    #[inline]
    pub fn stats(&self) -> LiveSyncStats {
        LiveSyncStats {
            chunks_sent: self.window.chunks_sent,
            bytes_sent: self.window.bytes_sent,
            wal_deltas_streamed: self.wal_deltas_streamed,
            completed: self.stage == SenderStage::Done,
        }
    }

    #[inline]
    pub fn on_credit(&mut self, credit: SyncCreditPayload) -> Result<()> {
        if credit.sync_id != self.sync_id || credit.tablet_id != self.tablet_id.0 {
            return Ok(());
        }
        self.window.on_credit(credit.acked_seq);
        match SyncCreditStatus::from_u8(credit.status) {
            Some(SyncCreditStatus::CutoverComplete) => {
                self.stage = SenderStage::Done;
                Ok(())
            }
            Some(SyncCreditStatus::Abort) => Err(ZenonError::TxAborted(
                "live sync aborted by target node".into(),
            )),
            _ => Ok(()),
        }
    }

    pub fn step_send<F>(&mut self, from_node: NodeId, mut send_frame: F) -> Result<usize>
    where
        F: FnMut(NodeId, &[u8]) -> Result<()>,
    {
        let mut sent = 0usize;
        let hw_flag = if self.cfg.skip_sw_crc_on_hw {
            SYNC_FLAG_HW_CRC
        } else {
            0
        };
        while self.window.available_credits() > 0 {
            match self.stage {
                SenderStage::ColdPax => {
                    let end = (self.pax_offset + self.cfg.chunk_payload_bytes)
                        .min(self.pax_bytes.len());
                    let is_last = end >= self.pax_bytes.len();
                    let slice = &self.pax_bytes[self.pax_offset..end];
                    let Some((seq, _)) = self.window.peek_next_slot() else {
                        break;
                    };
                    let hdr = SyncChunkHeader {
                        sync_id: self.sync_id,
                        tablet_id: self.tablet_id.0,
                        base_lsn: self.base_lsn.0,
                        chunk_seq: seq,
                        total_chunks: self.pax_total_chunks,
                        payload_len: slice.len() as u32,
                        payload_crc32c: 0,
                        ns_id: self.ns_id.0,
                        phase: SyncPhase::ColdPax as u8,
                        flags: hw_flag | if is_last { SYNC_FLAG_EOS_PHASE } else { 0 },
                        _reserved: 0,
                    };
                    encode_sync_chunk_into(hdr, slice, &mut self.chunk_scratch)?;
                    encode_peer_frame(
                        PeerMsgType::SyncChunk,
                        from_node,
                        &self.chunk_scratch,
                        &mut self.frame_scratch,
                    )?;
                    send_frame(self.target_node, &self.frame_scratch)?;
                    self.window.commit_slot(slice.len() as u64);
                    self.pax_offset = end;
                    sent += 1;
                    if is_last {
                        self.stage = SenderStage::HotSnapshot;
                    }
                }
                SenderStage::HotSnapshot => {
                    let end = (self.hot_offset + self.cfg.chunk_payload_bytes)
                        .min(self.hot_bytes.len());
                    let is_last = end >= self.hot_bytes.len();
                    let slice = &self.hot_bytes[self.hot_offset..end];
                    let Some((seq, _)) = self.window.peek_next_slot() else {
                        break;
                    };
                    let hdr = SyncChunkHeader {
                        sync_id: self.sync_id,
                        tablet_id: self.tablet_id.0,
                        base_lsn: self.base_lsn.0,
                        chunk_seq: seq,
                        total_chunks: self.hot_total_chunks,
                        payload_len: slice.len() as u32,
                        payload_crc32c: 0,
                        ns_id: self.ns_id.0,
                        phase: SyncPhase::HotSnapshot as u8,
                        flags: hw_flag | if is_last { SYNC_FLAG_EOS_PHASE } else { 0 },
                        _reserved: 0,
                    };
                    encode_sync_chunk_into(hdr, slice, &mut self.chunk_scratch)?;
                    encode_peer_frame(
                        PeerMsgType::SyncChunk,
                        from_node,
                        &self.chunk_scratch,
                        &mut self.frame_scratch,
                    )?;
                    send_frame(self.target_node, &self.frame_scratch)?;
                    self.window.commit_slot(slice.len() as u64);
                    self.hot_offset = end;
                    sent += 1;
                    if is_last {
                        self.stage = SenderStage::WalDelta;
                    }
                }
                SenderStage::WalDelta => {
                    self.delta_bytes_scratch.clear();
                    let mut packed = 0usize;
                    let mut batch_max_lsn = self.last_delta_lsn;
                    for rec in &self.delta_queue {
                        let rec_len = 12usize.saturating_add(rec.payload.len());
                        if packed > 0
                            && self.delta_bytes_scratch.len() + rec_len
                                > self.cfg.chunk_payload_bytes
                        {
                            break;
                        }
                        batch_max_lsn = Lsn(batch_max_lsn.0.max(rec.lsn.0));
                        self.delta_bytes_scratch
                            .extend_from_slice(&rec.lsn.0.to_le_bytes());
                        self.delta_bytes_scratch
                            .extend_from_slice(&(rec.payload.len() as u32).to_le_bytes());
                        self.delta_bytes_scratch.extend_from_slice(&rec.payload);
                        packed += 1;
                    }
                    let remaining_after = self.delta_queue.len().saturating_sub(packed);
                    let ready_cutover = remaining_after <= self.cfg.cutover_max_lag_records;
                    if packed > 0 {
                        let Some((seq, _)) = self.window.peek_next_slot() else {
                            break;
                        };
                        let hdr = SyncChunkHeader {
                            sync_id: self.sync_id,
                            tablet_id: self.tablet_id.0,
                            base_lsn: batch_max_lsn.0,
                            chunk_seq: seq,
                            total_chunks: 0,
                            payload_len: self.delta_bytes_scratch.len() as u32,
                            payload_crc32c: 0,
                            ns_id: self.ns_id.0,
                            phase: SyncPhase::WalDelta as u8,
                            flags: hw_flag | if ready_cutover { SYNC_FLAG_EOS_PHASE } else { 0 },
                            _reserved: 0,
                        };
                        encode_sync_chunk_into(
                            hdr,
                            &self.delta_bytes_scratch,
                            &mut self.chunk_scratch,
                        )?;
                        encode_peer_frame(
                            PeerMsgType::SyncChunk,
                            from_node,
                            &self.chunk_scratch,
                            &mut self.frame_scratch,
                        )?;
                        send_frame(self.target_node, &self.frame_scratch)?;
                        self.window
                            .commit_slot(self.delta_bytes_scratch.len() as u64);
                        self.delta_queue.drain(..packed);
                        self.last_delta_lsn = batch_max_lsn;
                        self.wal_deltas_streamed += packed as u64;
                        sent += 1;
                    }
                    if ready_cutover && self.delta_queue.is_empty() {
                        let Some((seq, _)) = self.window.peek_next_slot() else {
                            break;
                        };
                        let hdr = SyncChunkHeader {
                            sync_id: self.sync_id,
                            tablet_id: self.tablet_id.0,
                            base_lsn: self.last_delta_lsn.0,
                            chunk_seq: seq,
                            total_chunks: 0,
                            payload_len: 0,
                            payload_crc32c: 0,
                            ns_id: self.ns_id.0,
                            phase: SyncPhase::CutoverReady as u8,
                            flags: hw_flag | SYNC_FLAG_EOS_PHASE,
                            _reserved: 0,
                        };
                        encode_sync_chunk_into(hdr, &[], &mut self.chunk_scratch)?;
                        encode_peer_frame(
                            PeerMsgType::SyncChunk,
                            from_node,
                            &self.chunk_scratch,
                            &mut self.frame_scratch,
                        )?;
                        send_frame(self.target_node, &self.frame_scratch)?;
                        self.window.commit_slot(0);
                        sent += 1;
                        self.stage = SenderStage::AwaitingCutoverAck;
                        break;
                    }
                }
                SenderStage::AwaitingCutoverAck | SenderStage::Done => break,
            }
        }
        Ok(sent)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedLiveSync {
    pub sync_id: u64,
    pub ns_id: NamespaceId,
    pub tablet_id: TabletId,
    pub source_node: NodeId,
    pub base_lsn: Lsn,
    pub final_lsn: Lsn,
    pub pax_bytes: Vec<u8>,
    pub hot_bytes: Vec<u8>,
    pub wal_deltas: Vec<SyncDeltaRecord>,
}

pub struct LiveSyncReceiver {
    pub sync_id: u64,
    pub ns_id: NamespaceId,
    pub tablet_id: TabletId,
    pub source_node: NodeId,
    expected_seq: u32,
    ack_batch_stride: u32,
    unacked_count: u32,
    current_phase: u8,
    hw_crc_verified: bool,
    max_total_bytes: usize,
    received_bytes: usize,
    base_lsn: Lsn,
    final_lsn: Lsn,
    pax_bytes: Vec<u8>,
    hot_bytes: Vec<u8>,
    wal_deltas: Vec<SyncDeltaRecord>,
    completed: Option<CompletedLiveSync>,
    finished: bool,
    pending_credit: Option<SyncCreditPayload>,
    credit_frame_scratch: Vec<u8>,
}

impl LiveSyncReceiver {
    pub fn new(
        sync_id: u64,
        ns_id: NamespaceId,
        tablet_id: TabletId,
        source_node: NodeId,
        window_slots: usize,
    ) -> Self {
        Self {
            sync_id,
            ns_id,
            tablet_id,
            source_node,
            expected_seq: 1,
            ack_batch_stride: (window_slots / 4).max(1) as u32,
            unacked_count: 0,
            current_phase: SyncPhase::ColdPax as u8,
            hw_crc_verified: false,
            max_total_bytes: DEFAULT_MAX_SYNC_TOTAL_BYTES,
            received_bytes: 0,
            base_lsn: Lsn(0),
            final_lsn: Lsn(0),
            pax_bytes: Vec::new(),
            hot_bytes: Vec::new(),
            wal_deltas: Vec::new(),
            completed: None,
            finished: false,
            pending_credit: None,
            credit_frame_scratch: Vec::with_capacity(SYNC_CREDIT_PAYLOAD_SIZE + 32),
        }
    }

    #[inline]
    pub fn with_hw_crc_verified(mut self, enabled: bool) -> Self {
        self.hw_crc_verified = enabled;
        self
    }

    #[inline]
    pub fn with_max_total_bytes(mut self, max_bytes: usize) -> Self {
        self.max_total_bytes = max_bytes;
        self
    }

    pub fn take_completed(&mut self) -> Option<CompletedLiveSync> {
        self.completed.take()
    }

    #[inline]
    pub fn is_complete_and_flushed(&self) -> bool {
        self.finished && self.completed.is_none() && self.pending_credit.is_none()
    }

    pub fn flush_pending_credit<F>(
        &mut self,
        local_node: NodeId,
        mut send_credit_frame: F,
    ) -> Result<bool>
    where
        F: FnMut(NodeId, &[u8]) -> Result<()>,
    {
        let Some(credit) = self.pending_credit else {
            return Ok(false);
        };
        let mut raw = [0u8; SYNC_CREDIT_PAYLOAD_SIZE];
        encode_sync_credit(&credit, &mut raw);
        encode_peer_frame(
            PeerMsgType::SyncCredit,
            local_node,
            &raw,
            &mut self.credit_frame_scratch,
        )?;
        send_credit_frame(self.source_node, &self.credit_frame_scratch)?;
        self.pending_credit = None;
        Ok(true)
    }

    pub fn on_chunk<F>(
        &mut self,
        local_node: NodeId,
        raw_chunk: &[u8],
        send_credit_frame: F,
    ) -> Result<bool>
    where
        F: FnMut(NodeId, &[u8]) -> Result<()>,
    {
        let (hdr, payload) = decode_sync_chunk_verified(raw_chunk, self.hw_crc_verified)?;
        if hdr.sync_id != self.sync_id || hdr.tablet_id != self.tablet_id.0 {
            return Err(ZenonError::InvalidArg(
                "sync chunk mismatch for receiver".into(),
            ));
        }
        if self.finished {
            return Ok(false);
        }
        let seq_diff = hdr.chunk_seq.wrapping_sub(self.expected_seq) as i32;
        if seq_diff < 0 {
            return Ok(false);
        }
        if seq_diff != 0 {
            return Err(ZenonError::Corruption(format!(
                "out-of-order sync chunk: expected {}, got {}",
                self.expected_seq, hdr.chunk_seq
            )));
        }
        let Some(phase) = SyncPhase::from_u8(hdr.phase) else {
            return Err(ZenonError::Corruption("unknown sync phase".into()));
        };
        if hdr.phase < self.current_phase {
            return Err(ZenonError::Corruption("regressive live sync phase".into()));
        }
        let next_total = self
            .received_bytes
            .checked_add(payload.len())
            .filter(|&n| n <= self.max_total_bytes)
            .ok_or_else(|| ZenonError::Full("live sync receiver byte limit exceeded".into()))?;

        let mut status = SyncCreditStatus::Ok;
        let mut finished = false;
        match phase {
            SyncPhase::ColdPax => {
                if self.base_lsn.0 == 0 {
                    self.base_lsn = Lsn(hdr.base_lsn);
                }
                self.pax_bytes.extend_from_slice(payload);
            }
            SyncPhase::HotSnapshot => {
                self.hot_bytes.extend_from_slice(payload);
            }
            SyncPhase::WalDelta => {
                decode_wal_delta_batch(payload, &mut self.wal_deltas)?;
                self.final_lsn = Lsn(self.final_lsn.0.max(hdr.base_lsn));
            }
            SyncPhase::CutoverReady => {
                self.final_lsn = Lsn(self.final_lsn.0.max(hdr.base_lsn).max(self.base_lsn.0));
                status = SyncCreditStatus::CutoverComplete;
                finished = true;
                self.finished = true;
                self.completed = Some(CompletedLiveSync {
                    sync_id: self.sync_id,
                    ns_id: self.ns_id,
                    tablet_id: self.tablet_id,
                    source_node: self.source_node,
                    base_lsn: self.base_lsn,
                    final_lsn: self.final_lsn,
                    pax_bytes: std::mem::take(&mut self.pax_bytes),
                    hot_bytes: std::mem::take(&mut self.hot_bytes),
                    wal_deltas: std::mem::take(&mut self.wal_deltas),
                });
            }
        }

        self.received_bytes = next_total;
        self.current_phase = hdr.phase;
        self.expected_seq = self.expected_seq.wrapping_add(1);
        self.unacked_count = self.unacked_count.saturating_add(1);

        let is_eos = (hdr.flags & SYNC_FLAG_EOS_PHASE) != 0;
        if finished || is_eos || self.unacked_count >= self.ack_batch_stride {
            let credit = SyncCreditPayload {
                sync_id: self.sync_id,
                tablet_id: self.tablet_id.0,
                acked_seq: hdr.chunk_seq,
                granted_credits: self.unacked_count.min(u16::MAX as u32) as u16,
                status: status as u8,
                phase: hdr.phase,
            };
            self.pending_credit = Some(credit);
            self.unacked_count = 0;
            let _ = self.flush_pending_credit(local_node, send_credit_frame);
        }
        Ok(finished)
    }
}

fn decode_wal_delta_batch(payload: &[u8], out: &mut Vec<SyncDeltaRecord>) -> Result<()> {
    let mut pos = 0usize;
    while pos < payload.len() {
        let Some(body_start) = pos.checked_add(12) else {
            return Err(ZenonError::Corruption("wal delta header overflow".into()));
        };
        if body_start > payload.len() {
            return Err(ZenonError::Corruption("truncated wal delta header".into()));
        }
        let mut lsn_buf = [0u8; 8];
        lsn_buf.copy_from_slice(&payload[pos..pos + 8]);
        let lsn = u64::from_le_bytes(lsn_buf);
        let mut len_buf = [0u8; 4];
        len_buf.copy_from_slice(&payload[pos + 8..body_start]);
        let len = u32::from_le_bytes(len_buf) as usize;
        let Some(body_end) = body_start.checked_add(len) else {
            return Err(ZenonError::Corruption("wal delta length overflow".into()));
        };
        if body_end > payload.len() {
            return Err(ZenonError::Corruption("truncated wal delta body".into()));
        }
        out.push(SyncDeltaRecord {
            lsn: Lsn(lsn),
            payload: payload[body_start..body_end].to_vec(),
        });
        pos = body_end;
    }
    Ok(())
}
