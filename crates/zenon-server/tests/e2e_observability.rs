mod common;

use std::time::Duration;

use common::{Znw1Client, Znw1Reply, http_request, temp_data_dir, test_wal_config};
use zenon_config::ObservabilityConfig;
use zenon_server::{AuthMode, NodeId, ServerConfig, ZenonServer};
use zenon_transport::{CtlOp, CtlStatus, UdsClient, WireValue};

fn explain_text(rep: &Znw1Reply) -> String {
    assert!(rep.is_ok(), "EXPLAIN failed: {:?}", rep.error_msg);
    rep.rows
        .iter()
        .filter_map(|r| match r.first() {
            Some(WireValue::Text(s)) => Some(s.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn explain_analyze_shallow_perf_and_http_metrics() {
    let dir = temp_data_dir("obs_metrics");
    let uds_path = dir.join("zenond.sock");
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir,
        cores: 2,
        auth: AuthMode::Trust,
        uds_socket: Some(uds_path.clone()),
        wal_config: test_wal_config(),
        node_id: NodeId(1),
        seal_threshold: 1_000_000,
        shadow_interval: Duration::from_secs(60),
        observability: ObservabilityConfig {
            log_level: "info".into(),
            log_format: "json".into(),
            metrics_enabled: true,
            metrics_listen: "127.0.0.1:0".into(),
            slow_query_ms: 0,
            perf_pmu_enabled: true,
        },
        ..ServerConfig::default()
    };
    let server = ZenonServer::start(cfg).expect("server start failed");
    let metrics_addr = server.metrics_addr().expect("metrics http bound");

    let mut cli = Znw1Client::connect_trust(server.listen_addr());
    assert!(
        cli.query("CREATE TABLE dim (id BIGINT PRIMARY KEY, grp INT, w BIGINT)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE TABLE fact (id BIGINT PRIMARY KEY, dim_id BIGINT, val BIGINT)")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO dim VALUES (1,10,5),(2,20,7),(3,10,9)")
            .is_ok()
    );
    assert!(
        cli.query("INSERT INTO fact VALUES (1,1,100),(2,2,200),(3,1,300),(4,3,400)")
            .is_ok()
    );

    let join_sql = "SELECT d.grp, COUNT(*), SUM(f.val + d.w) FROM fact f INNER JOIN dim d ON f.dim_id = d.id GROUP BY d.grp";
    assert!(cli.query(join_sql).is_ok());

    let plan_txt = explain_text(&cli.query(&format!("EXPLAIN {join_sql}")));
    assert!(plan_txt.contains("BatchPipeline"), "plan={plan_txt}");

    let shallow_txt = explain_text(&cli.query(&format!("EXPLAIN ANALYZE {join_sql}")));
    assert!(
        shallow_txt.contains("Execution: mode=shallow,"),
        "shallow={shallow_txt}"
    );
    assert!(
        shallow_txt.contains("ProbeTable"),
        "shallow missing ProbeTable: {shallow_txt}"
    );
    assert!(
        shallow_txt.contains("LocalGroupAgg"),
        "shallow missing LocalGroupAgg: {shallow_txt}"
    );

    let perf_txt = explain_text(&cli.query(&format!("EXPLAIN (ANALYZE, PERF) {join_sql}")));
    assert!(
        perf_txt.contains("Execution: mode=perf,"),
        "perf={perf_txt}"
    );
    assert!(
        perf_txt.contains("Perf [total]: pmu="),
        "perf missing PMU line: {perf_txt}"
    );

    let (status, body) = http_request(metrics_addr, "GET", "/metrics");
    assert_eq!(status, 200);
    assert!(body.contains("zenon_queries_total "));
    assert!(body.contains("zenon_queries_batch_pipeline_total "));
    assert!(body.contains("zenon_queries_explain_analyze_total "));
    assert!(body.contains("zenon_queries_explain_perf_total "));
    assert!(body.contains("zenon_query_latency_us_bucket{le=\"+Inf\"}"));

    let mut uds = UdsClient::connect(&uds_path).expect("uds connect");
    let (st, slow_body) = uds.request(CtlOp::SlowLog, &[]).expect("slowlog ctl");
    assert_eq!(st, CtlStatus::Ok);
    assert_eq!(String::from_utf8(slow_body).unwrap(), "[]");

    cli.close();
    server.shutdown();
}

#[test]
fn rbac_analyze_and_perf_permissions() {
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: temp_data_dir("obs_rbac"),
        cores: 1,
        auth: AuthMode::Identity {
            root_password: "root_pw".into(),
        },
        wal_config: test_wal_config(),
        node_id: NodeId(1),
        seal_threshold: 1_000_000,
        shadow_interval: Duration::from_secs(60),
        ..ServerConfig::default()
    };
    let server = ZenonServer::start(cfg).expect("server start failed");
    assert!(server.metrics_addr().is_none());

    let mut root =
        Znw1Client::connect_plain(server.listen_addr(), "root", "root_pw", "system").unwrap();
    assert!(
        root.query(
            "CREATE ROLE obs_owner_role LEVEL 500 WITH PERMISSIONS SELECT, INSERT, CREATE_TABLE, CREATE_ROLE, CREATE_USER, GRANT_PERM, EXPLAIN, ANALYZE, PERF"
        )
        .is_ok()
    );
    assert!(
        root.query("CREATE USER obs_owner PASSWORD 'owner_pw' ROLE obs_owner_role")
            .is_ok()
    );
    assert!(
        root.query("CREATE NAMESPACE obs_ns OWNER obs_owner")
            .is_ok()
    );

    let mut owner =
        Znw1Client::connect_plain(server.listen_addr(), "obs_owner", "owner_pw", "obs_ns").unwrap();
    assert!(
        owner
            .query("CREATE TABLE items (id BIGINT PRIMARY KEY, v BIGINT)")
            .is_ok()
    );
    assert!(
        owner
            .query("INSERT INTO items VALUES (1,10),(2,20)")
            .is_ok()
    );
    assert!(
        owner
            .query("CREATE ROLE analyst LEVEL 10 WITH PERMISSIONS select, explain")
            .is_ok()
    );
    assert!(
        owner
            .query("CREATE USER bob PASSWORD 'bob_pw' ROLE analyst")
            .is_ok()
    );

    let mut bob =
        Znw1Client::connect_plain(server.listen_addr(), "bob", "bob_pw", "obs_ns").unwrap();
    assert!(bob.query("EXPLAIN SELECT id, v FROM items").is_ok());

    let denied_analyze = bob.query("EXPLAIN ANALYZE SELECT id, v FROM items");
    assert!(!denied_analyze.is_ok(), "ANALYZE must require ANALYZE perm");

    let denied_perf = bob.query("EXPLAIN (ANALYZE, PERF) SELECT id, v FROM items");
    assert!(!denied_perf.is_ok(), "PERF must require PERF perm");

    assert!(
        owner.query("GRANT ANALYZE TO ROLE analyst").is_ok(),
        "grant analyze failed"
    );

    let mut bob2 =
        Znw1Client::connect_plain(server.listen_addr(), "bob", "bob_pw", "obs_ns").unwrap();
    let ok_analyze = bob2.query("EXPLAIN ANALYZE SELECT id, v FROM items");
    assert!(
        ok_analyze.is_ok(),
        "ANALYZE should succeed after grant: {:?}",
        ok_analyze.error_msg
    );
    let still_denied_perf = bob2.query("EXPLAIN (ANALYZE, PERF) SELECT id, v FROM items");
    assert!(
        !still_denied_perf.is_ok(),
        "PERF must still be denied before GRANT PERF"
    );

    assert!(
        owner.query("GRANT PERF TO ROLE analyst").is_ok(),
        "grant perf failed"
    );

    let mut bob3 =
        Znw1Client::connect_plain(server.listen_addr(), "bob", "bob_pw", "obs_ns").unwrap();
    let ok_perf = bob3.query("EXPLAIN (ANALYZE, PERF) SELECT id, v FROM items");
    assert!(
        ok_perf.is_ok(),
        "PERF should succeed after grant: {:?}",
        ok_perf.error_msg
    );
    let txt = explain_text(&ok_perf);
    assert!(txt.contains("Execution: mode=perf,"));
    assert!(txt.contains("Perf [total]: pmu="));

    bob.close();
    bob2.close();
    owner.close();
    bob3.close();
    root.close();
    server.shutdown();
}
