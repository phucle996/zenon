mod mesh;
pub mod rdma;
mod wire;

use zenon_core::{NodeId, Result, ZenonError};

pub use mesh::{CorePeerMesh, DEFAULT_PEER_LANES, MAX_PEER_LANES};
pub use rdma::{
    RDMA_HANDSHAKE_SIZE, RDMA_IMM_FLAG_CREDIT_RETURN, RDMA_RING_SLOTS, RDMA_SLOT_BYTES,
    RdmaEngine, RdmaHandshake, RdmaMeshStats, pack_rdma_imm, pack_rdma_imm_asm, unpack_rdma_imm,
    unpack_rdma_imm_asm,
};
pub use wire::{
    MAX_PEER_FRAME_PAYLOAD, PEER_FRAME_HEADER_SIZE, PEER_FRAME_MAGIC, PEER_FRAME_VERSION,
    PeerFrameHeader, PeerLaneKind, PeerMsgType, decode_peer_frame, encode_peer_frame,
    try_decode_peer_frame,
};

pub trait PeerAuthenticator {
    fn authenticate_peer(&self, node_id: NodeId, token: &[u8]) -> Result<()>;
    fn local_token(&self) -> &[u8];
}

#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAllAuth;

impl PeerAuthenticator for AllowAllAuth {
    #[inline]
    fn authenticate_peer(&self, _node_id: NodeId, _token: &[u8]) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn local_token(&self) -> &[u8] {
        &[]
    }
}

#[derive(Debug, Clone)]
pub struct PreSharedKeyAuth {
    secret: Vec<u8>,
}

impl PreSharedKeyAuth {
    pub fn new(secret: impl Into<Vec<u8>>) -> Result<Self> {
        let secret = secret.into();
        if secret.is_empty() {
            return Err(ZenonError::InvalidArg(
                "psk secret must not be empty".into(),
            ));
        }
        Ok(Self { secret })
    }
}

impl PeerAuthenticator for PreSharedKeyAuth {
    fn authenticate_peer(&self, node_id: NodeId, token: &[u8]) -> Result<()> {
        if token.len() != self.secret.len() {
            return Err(ZenonError::AuthFailed(format!(
                "peer {:?} authentication failed",
                node_id
            )));
        }
        let mut diff = 0u8;
        for (&a, &b) in token.iter().zip(self.secret.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(ZenonError::AuthFailed(format!(
                "peer {:?} authentication failed",
                node_id
            )));
        }
        Ok(())
    }

    #[inline]
    fn local_token(&self) -> &[u8] {
        &self.secret
    }
}

pub trait PeerNet {
    fn send_to(&mut self, to: NodeId, frame: &[u8]) -> Result<()>;
    fn poll_incoming(&mut self, out: &mut Vec<(NodeId, Vec<u8>)>) -> Result<usize>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoopPeerNet;

impl PeerNet for NoopPeerNet {
    #[inline]
    fn send_to(&mut self, _to: NodeId, _frame: &[u8]) -> Result<()> {
        Ok(())
    }

    #[inline]
    fn poll_incoming(&mut self, _out: &mut Vec<(NodeId, Vec<u8>)>) -> Result<usize> {
        Ok(0)
    }
}
