use std::net::SocketAddr;
use std::sync::Arc;

use zenon_core::Result;
use zenon_raft::NodeId;
use zenon_tls::TlsEngine;
use zenon_transport::peer::{
    AllowAllAuth, CorePeerMesh, PeerNet, PreSharedKeyAuth, RdmaMeshStats,
};

pub(super) enum PeerTransport {
    AllowAll(CorePeerMesh<AllowAllAuth>),
    Psk(CorePeerMesh<PreSharedKeyAuth>),
}

impl PeerTransport {
    pub(super) fn new(
        local_node: NodeId,
        listen_addr: SocketAddr,
        psk: Option<&[u8]>,
        seed: u64,
        peer_tls: Option<Arc<TlsEngine>>,
    ) -> Result<Self> {
        match psk {
            Some(secret) => {
                let auth = PreSharedKeyAuth::new(secret)?;
                Ok(Self::Psk(CorePeerMesh::new_with_tls(
                    local_node,
                    listen_addr,
                    auth,
                    seed,
                    peer_tls,
                )?))
            }
            None => Ok(Self::AllowAll(CorePeerMesh::new_with_tls(
                local_node,
                listen_addr,
                AllowAllAuth,
                seed,
                peer_tls,
            )?)),
        }
    }

    #[inline]
    pub(super) fn local_addr(&self) -> SocketAddr {
        match self {
            Self::AllowAll(m) => m.local_addr(),
            Self::Psk(m) => m.local_addr(),
        }
    }

    #[inline]
    pub(super) fn register_peer(&mut self, node_id: NodeId, addr: SocketAddr) {
        match self {
            Self::AllowAll(m) => m.register_peer(node_id, addr),
            Self::Psk(m) => m.register_peer(node_id, addr),
        }
    }

    #[inline]
    pub(super) fn send_to(&mut self, to: NodeId, frame: &[u8]) -> Result<()> {
        match self {
            Self::AllowAll(m) => m.send_to(to, frame),
            Self::Psk(m) => m.send_to(to, frame),
        }
    }

    #[inline]
    pub(super) fn poll_incoming(&mut self, out: &mut Vec<(NodeId, Vec<u8>)>) -> Result<usize> {
        match self {
            Self::AllowAll(m) => m.poll_incoming(out),
            Self::Psk(m) => m.poll_incoming(out),
        }
    }

    #[inline]
    pub(super) fn rdma_stats(&self) -> RdmaMeshStats {
        match self {
            Self::AllowAll(m) => m.rdma_stats(),
            Self::Psk(m) => m.rdma_stats(),
        }
    }

    #[inline]
    pub(super) fn is_peer_rdma_active(&self, peer: NodeId) -> bool {
        match self {
            Self::AllowAll(m) => m.is_peer_rdma_active(peer),
            Self::Psk(m) => m.is_peer_rdma_active(peer),
        }
    }
}
