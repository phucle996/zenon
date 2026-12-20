pub mod cpu;
pub mod kernel;
pub mod net;

use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::Result;

pub use cpu::{CorePlan, CpuIsa, probe_cpu, probe_isa};
pub use kernel::{KernelCapabilities, KernelGeneration, KernelVersion, probe_kernel};
pub use net::{NetHardwareInfo, NicQueueInfo, RdmaDeviceInfo, SelectedTransport, probe_net};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapHardwareProfile {
    pub kernel: KernelCapabilities,
    pub cpu: CorePlan,
    pub isa: CpuIsa,
    pub net: NetHardwareInfo,
}

static HARDWARE_PROFILE: OnceLock<BootstrapHardwareProfile> = OnceLock::new();

pub fn bootstrap_probe() -> Result<&'static BootstrapHardwareProfile> {
    if let Some(profile) = HARDWARE_PROFILE.get() {
        return Ok(profile);
    }
    let profile = BootstrapHardwareProfile {
        kernel: probe_kernel()?,
        cpu: probe_cpu(),
        isa: probe_isa(),
        net: probe_net(),
    };
    Ok(HARDWARE_PROFILE.get_or_init(|| profile))
}

impl BootstrapHardwareProfile {
    pub fn summary_line(&self) -> String {
        let k = &self.kernel;
        let c = &self.cpu;
        let i = &self.isa;
        let n = &self.net;
        format!(
            "linux {} ({:?}) uring[fixed={} pbuf={} zc={} multi={} sqpoll={} atomic={} zcrx={} bbr={} ktls={}] cpu[{}C/{}T numa={} frontline={} logistics={} cache={}K/{}K/{}K hp2m={}/{} thp={}] isa[sse42={} avx2={} avx512={} vaes={} rdtscp={} tsc={}] net[peer={:?} client={:?} rdma={} nics={} xdp={}]",
            k.version,
            k.generation,
            k.fixed_files,
            k.pbuf_ring,
            k.send_zc,
            k.accept_multi && k.recv_multi,
            k.sqpoll,
            k.rwf_atomic,
            k.zcrx_ready,
            k.bbr_available,
            k.ktls_available,
            c.physical_cores,
            c.logical_cpus,
            c.numa_nodes,
            c.frontline_cores.len(),
            c.logistics_cores.len(),
            c.l1d_kib,
            c.l2_kib,
            c.l3_kib,
            c.hugepages_2m_free,
            c.hugepages_2m_total,
            c.thp_enabled,
            i.sse42_crc32c,
            i.avx2,
            i.avx512f,
            i.vaes,
            i.rdtscp,
            i.nonstop_tsc,
            n.preferred_peer_transport,
            n.preferred_client_transport,
            n.rdma_devices.len(),
            n.nics.len(),
            n.af_xdp_capable,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_hardware_probe_sot() {
        let p1 = bootstrap_probe().unwrap();
        let p2 = bootstrap_probe().unwrap();
        assert!(std::ptr::eq(p1, p2));
        assert!(p1.kernel.generation >= KernelGeneration::V6_1);
        assert!(p1.kernel.single_issuer && p1.kernel.read_write_fixed && p1.kernel.send_zc);
        assert!(p1.cpu.physical_cores >= 1);
        assert!(!p1.cpu.frontline_cores.is_empty());
        assert!(p1.isa.sse42_crc32c);
        let summary = p1.summary_line();
        assert!(!summary.is_empty());
        println!("{summary}");
    }
}
