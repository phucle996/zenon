use std::fs;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SelectedTransport {
    SockIoUring,
    RdmaRoce,
    AfXdp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdmaDeviceInfo {
    pub name: String,
    pub active_ports: u8,
    pub link_layer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NicQueueInfo {
    pub iface: String,
    pub rx_queues: u16,
    pub tx_queues: u16,
    pub operstate_up: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetHardwareInfo {
    pub rdma_devices: Vec<RdmaDeviceInfo>,
    pub nics: Vec<NicQueueInfo>,
    pub af_xdp_capable: bool,
    pub preferred_peer_transport: SelectedTransport,
    pub preferred_client_transport: SelectedTransport,
}

pub fn probe_net() -> NetHardwareInfo {
    let mut rdma_devices = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/infiniband") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let mut active_ports = 0u8;
            let mut link_layer = String::new();
            if let Ok(ports) = fs::read_dir(entry.path().join("ports")) {
                for port in ports.flatten() {
                    let p = port.path();
                    if let Ok(state) = fs::read_to_string(p.join("state"))
                        && state.contains("ACTIVE")
                    {
                        active_ports = active_ports.saturating_add(1);
                    }
                    if link_layer.is_empty()
                        && let Ok(ll) = fs::read_to_string(p.join("link_layer"))
                    {
                        link_layer = ll.trim().to_string();
                    }
                }
            }
            rdma_devices.push(RdmaDeviceInfo {
                name,
                active_ports,
                link_layer,
            });
        }
    }
    rdma_devices.sort_by(|a, b| a.name.cmp(&b.name));

    let mut nics = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let iface = entry.file_name().to_string_lossy().into_owned();
            if iface == "lo" {
                continue;
            }
            let path = entry.path();
            let mut rx_queues = 0u16;
            let mut tx_queues = 0u16;
            if let Ok(queues) = fs::read_dir(path.join("queues")) {
                for q in queues.flatten() {
                    let qname = q.file_name();
                    let Some(s) = qname.to_str() else { continue };
                    if s.starts_with("rx-") {
                        rx_queues = rx_queues.saturating_add(1);
                    } else if s.starts_with("tx-") {
                        tx_queues = tx_queues.saturating_add(1);
                    }
                }
            }
            let operstate_up = fs::read_to_string(path.join("operstate"))
                .map(|s| s.trim() == "up")
                .unwrap_or(false);
            nics.push(NicQueueInfo {
                iface,
                rx_queues,
                tx_queues,
                operstate_up,
            });
        }
    }
    nics.sort_by(|a, b| a.iface.cmp(&b.iface));

    // SAFETY: non-destructive AF_XDP capability check; socket fd is closed immediately if created.
    let xdp_fd = unsafe { libc::socket(libc::AF_XDP, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
    let af_xdp_capable = if xdp_fd >= 0 {
        // SAFETY: xdp_fd was returned by libc::socket above and is uniquely owned here.
        unsafe {
            libc::close(xdp_fd);
        }
        true
    } else {
        false
    };

    let preferred_peer_transport = if rdma_devices.iter().any(|d| d.active_ports > 0) {
        SelectedTransport::RdmaRoce
    } else {
        SelectedTransport::SockIoUring
    };

    let has_mq_up_nic = nics.iter().any(|n| n.operstate_up && n.rx_queues >= 2);
    let preferred_client_transport = if af_xdp_capable && has_mq_up_nic {
        SelectedTransport::AfXdp
    } else {
        SelectedTransport::SockIoUring
    };

    NetHardwareInfo {
        rdma_devices,
        nics,
        af_xdp_capable,
        preferred_peer_transport,
        preferred_client_transport,
    }
}
