use std::path::Path;

use zenon_config::ZenonConfig;
use zenon_core::probe::bootstrap_probe;

pub(crate) fn validate_config_file(path: &Path) -> Result<String, String> {
    let hw = bootstrap_probe().map_err(|e| format!("hardware probe failed: {e}"))?;
    let cfg = ZenonConfig::from_toml_file(path).map_err(|e| e.to_string())?;
    cfg.validate_against_sot(hw).map_err(|e| e.to_string())?;
    Ok(format!(
        "OK node_id={} mode={} cores={} listen={} uds={}",
        cfg.node.node_id,
        cfg.topology.mode,
        hw.cpu.frontline_cores.len().max(1),
        cfg.transport.listen,
        cfg.effective_uds_socket().display()
    ))
}
