use zenon_sim::{WalDstConfig, run_wal_dst};

#[test]
fn dst_recovery() {
    let cfg = WalDstConfig {
        steps: 140,
        tablet_count: 4,
        segment_size: 32 * 1024,
        gc_live_ratio_threshold: 0.5,
    };

    for seed in 1000..1128u64 {
        let rep = run_wal_dst(seed, cfg).unwrap_or_else(|e| panic!("seed {seed} failed: {e}"));
        assert!(rep.records_appended > 0);
    }
}
