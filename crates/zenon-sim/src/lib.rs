pub mod cluster_dst;
pub mod env;
pub mod wal_dst;

pub use cluster_dst::{
    ClusterChaosConfig, ClusterChaosReport, ElleTxRecord, SimNetwork, SimNetworkConfig, SimNode,
    SimRng, SimulatedCluster, check_elle_snapshot_isolation, run_quorum_chaos_seed,
};
pub use env::SimulatedEnv;
pub use wal_dst::{WalDstConfig, WalDstReport, run_wal_dst};

#[cfg(test)]
mod tests {
    use std::path::Path;

    use zenon_core::{AlignedBuf, SECTOR_SIZE};
    use zenon_env::{BlockIo, Clock, Rng};

    use super::*;

    #[test]
    fn sim_env_durability() {
        let mut env = SimulatedEnv::new(42);
        let dir = Path::new("/sim/env_test");
        let path = dir.join("seg.dat");
        env.create_dir_all(dir).unwrap();

        let t0 = env.now_ns();
        let w0 = env.wall_unix_us();
        env.advance_ns(5_000);
        assert_eq!(env.now_ns(), t0 + 5_000);
        assert_eq!(env.wall_unix_us(), w0 + 5);
        assert_ne!(env.next_u64(), env.next_u64());

        let fid = env.open_direct(&path, 64 * 1024).unwrap();
        assert_eq!(env.file_len(fid).unwrap(), 0);

        let mut buf = AlignedBuf::new_zeroed(SECTOR_SIZE, SECTOR_SIZE);
        buf[..5].copy_from_slice(b"SYNC1");
        env.write_batch_and_sync(fid, &[(0, &buf[..SECTOR_SIZE])])
            .unwrap();

        buf[..5].copy_from_slice(b"UNSYN");
        env.write_at(fid, SECTOR_SIZE as u64, &buf, SECTOR_SIZE)
            .unwrap();
        assert_eq!(env.file_len(fid).unwrap(), (SECTOR_SIZE * 2) as u64);

        env.crash_power_loss();
        let fid2 = env.open_direct(&path, 0).unwrap();
        assert_eq!(env.file_len(fid2).unwrap(), SECTOR_SIZE as u64);
        let mut rbuf = AlignedBuf::new_zeroed(SECTOR_SIZE, SECTOR_SIZE);
        assert_eq!(env.read_at(fid2, 0, &mut rbuf).unwrap(), SECTOR_SIZE);
        assert_eq!(&rbuf[..5], b"SYNC1");
    }

    #[test]
    fn wal_dst_128_seeds() {
        let cfg = WalDstConfig::default();
        let mut total_crashes = 0usize;
        let mut total_torn = 0usize;
        let mut total_gc = 0usize;
        let mut total_rollovers = 0usize;

        for seed in 1..=128u64 {
            let rep = run_wal_dst(seed, cfg).unwrap_or_else(|e| panic!("seed {seed} failed: {e}"));
            total_crashes += rep.power_loss_crashes;
            total_torn += rep.torn_sector_crashes;
            total_gc += rep.gc_reclaimed_segments;
            total_rollovers += rep.rollovers_observed;
        }

        assert!(total_crashes > 0);
        assert!(total_torn > 0);
        assert!(total_gc > 0);
        assert!(total_rollovers > 0);
    }
}
