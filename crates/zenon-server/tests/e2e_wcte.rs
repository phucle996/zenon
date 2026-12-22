mod common;

use std::time::Duration;

use common::{Znw1Client, temp_data_dir, test_wal_config};
use zenon_server::{AuthMode, NodeId, ServerConfig, ZenonServer};
use zenon_transport::{WireColType, WireValue};

fn start_trust_server(tag: &str) -> ZenonServer {
    let data_dir = temp_data_dir(tag);
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir,
        cores: 1,
        auth: AuthMode::Trust,
        wal_config: test_wal_config(),
        node_id: NodeId(1),
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };
    ZenonServer::start(cfg).expect("server start failed")
}

fn start_identity_server(tag: &str, root_password: &str) -> ZenonServer {
    let data_dir = temp_data_dir(tag);
    let cfg = ServerConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir,
        cores: 1,
        auth: AuthMode::Identity {
            root_password: root_password.into(),
        },
        wal_config: test_wal_config(),
        node_id: NodeId(1),
        seal_threshold: 100_000,
        shadow_interval: Duration::from_secs(30),
        ..ServerConfig::default()
    };
    ZenonServer::start(cfg).expect("server start failed")
}

#[test]
fn wcte_insert_single_dsync() {
    let server = start_trust_server("wcte_insert_post");
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    assert!(
        cli.query(
            "CREATE TABLE posts (id BIGSERIAL PRIMARY KEY, author_id BIGINT, body TEXT, created_at BIGINT)"
        )
        .is_ok()
    );
    assert!(
        cli.query(
            "CREATE TABLE indexed_posts (post_id BIGINT PRIMARY KEY, author_id BIGINT, body TEXT)"
        )
        .is_ok()
    );
    assert!(
        cli.query(
            "CREATE TABLE notifications (id BIGSERIAL PRIMARY KEY, user_id BIGINT, post_id BIGINT, kind TEXT)"
        )
        .is_ok()
    );

    let insert_post_sql = "\
        WITH ins AS (\
          INSERT INTO posts (author_id, body, created_at) VALUES ($1, $2, $3) RETURNING id, author_id, body, created_at\
        ), idx AS (\
          INSERT INTO indexed_posts (post_id, author_id, body) SELECT id, author_id, body FROM ins RETURNING post_id\
        ), notif AS (\
          INSERT INTO notifications (user_id, post_id, kind) SELECT author_id, id, 'post' FROM ins RETURNING id\
        ) \
        SELECT id, author_id, body, created_at FROM ins";

    let prep = cli
        .prepare(insert_post_sql)
        .expect("prepare insert_post wCTE");
    assert_eq!(prep.param_count, 3);

    let before = server.stats().expect("stats before").engine;
    let rep = cli.exec_prepared(
        prep.stmt_id,
        &[
            WireValue::Int64(42),
            WireValue::Text("hello zenon wcte".into()),
            WireValue::Int64(1_700_000_000),
        ],
    );
    assert!(rep.is_ok(), "insert_post wCTE failed: {:?}", rep.error_msg);
    assert_eq!(rep.rows.len(), 1);
    assert_eq!(
        rep.columns.iter().map(|c| c.col_type).collect::<Vec<_>>(),
        vec![
            WireColType::Int64,
            WireColType::Int64,
            WireColType::Text,
            WireColType::Int64,
        ]
    );
    assert_eq!(rep.rows[0][0], WireValue::Int64(1));
    assert_eq!(rep.rows[0][1], WireValue::Int64(42));
    assert_eq!(rep.rows[0][2], WireValue::Text("hello zenon wcte".into()));
    assert_eq!(rep.rows[0][3], WireValue::Int64(1_700_000_000));

    let after = server.stats().expect("stats after").engine;
    assert_eq!(
        after.wal_sync_barriers - before.wal_sync_barriers,
        1,
        "3-table wCTE must flush durably in exactly 1 WAL sync barrier"
    );
    assert_eq!(
        (after.single_tablet_commits + after.parallel_2pc_commits)
            - (before.single_tablet_commits + before.parallel_2pc_commits),
        1,
        "3-table wCTE must commit in exactly 1 atomic transaction"
    );

    let posts = cli.query("SELECT id, author_id, body, created_at FROM posts");
    assert_eq!(posts.rows.len(), 1);
    assert_eq!(posts.rows[0][0], WireValue::Int64(1));

    let idx = cli.query("SELECT post_id, author_id, body FROM indexed_posts");
    assert_eq!(idx.rows.len(), 1);
    assert_eq!(idx.rows[0][0], WireValue::Int64(1));
    assert_eq!(idx.rows[0][1], WireValue::Int64(42));
    assert_eq!(idx.rows[0][2], WireValue::Text("hello zenon wcte".into()));

    let notif = cli.query("SELECT id, user_id, post_id, kind FROM notifications");
    assert_eq!(notif.rows.len(), 1);
    assert_eq!(notif.rows[0][0], WireValue::Int64(1));
    assert_eq!(notif.rows[0][1], WireValue::Int64(42));
    assert_eq!(notif.rows[0][2], WireValue::Int64(1));
    assert_eq!(notif.rows[0][3], WireValue::Text("post".into()));
}

#[test]
fn wcte_toggle_like_guard() {
    let server = start_trust_server("wcte_toggle_like");
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    assert!(
        cli.query(
            "CREATE TABLE likes (post_id BIGINT, user_id BIGINT, PRIMARY KEY (post_id, user_id))"
        )
        .is_ok()
    );
    assert!(
        cli.query(
            "CREATE TABLE notifications (id BIGSERIAL PRIMARY KEY, user_id BIGINT, post_id BIGINT, kind TEXT)"
        )
        .is_ok()
    );

    let toggle_sql = "\
        WITH del AS (\
          DELETE FROM likes WHERE post_id = $1 AND user_id = $2 RETURNING post_id\
        ), ins AS (\
          INSERT INTO likes (post_id, user_id) SELECT $1, $2 WHERE NOT EXISTS (SELECT 1 FROM del) RETURNING post_id\
        ), notif AS (\
          INSERT INTO notifications (user_id, post_id, kind) SELECT $3, post_id, 'like' FROM ins RETURNING id\
        ) \
        SELECT EXISTS (SELECT 1 FROM ins) AS liked";

    let prep = cli.prepare(toggle_sql).expect("prepare toggle_like wCTE");
    assert_eq!(prep.param_count, 3);
    let args = [
        WireValue::Int64(9001),
        WireValue::Int64(7),
        WireValue::Int64(99),
    ];

    let r1 = cli.exec_prepared(prep.stmt_id, &args);
    assert!(r1.is_ok(), "toggle 1 failed: {:?}", r1.error_msg);
    assert_eq!(r1.col_names(), vec!["liked"]);
    assert_eq!(r1.rows, vec![vec![WireValue::Bool(true)]]);
    assert_eq!(
        cli.query("SELECT COUNT(*) FROM likes").rows,
        vec![vec![WireValue::Int64(1)]]
    );
    assert_eq!(
        cli.query("SELECT COUNT(*) FROM notifications").rows,
        vec![vec![WireValue::Int64(1)]]
    );

    let r2 = cli.exec_prepared(prep.stmt_id, &args);
    assert!(r2.is_ok(), "toggle 2 failed: {:?}", r2.error_msg);
    assert_eq!(r2.rows, vec![vec![WireValue::Bool(false)]]);
    assert_eq!(
        cli.query("SELECT COUNT(*) FROM likes").rows,
        vec![vec![WireValue::Int64(0)]]
    );
    assert_eq!(
        cli.query("SELECT COUNT(*) FROM notifications").rows,
        vec![vec![WireValue::Int64(1)]]
    );

    let r3 = cli.exec_prepared(prep.stmt_id, &args);
    assert!(r3.is_ok(), "toggle 3 failed: {:?}", r3.error_msg);
    assert_eq!(r3.rows, vec![vec![WireValue::Bool(true)]]);
    assert_eq!(
        cli.query("SELECT COUNT(*) FROM likes").rows,
        vec![vec![WireValue::Int64(1)]]
    );
    assert_eq!(
        cli.query("SELECT COUNT(*) FROM notifications").rows,
        vec![vec![WireValue::Int64(2)]]
    );
}

#[test]
fn wcte_rollback_and_rbac() {
    let server = start_identity_server("wcte_atomic_rbac", "root_secret");
    let addr = server.listen_addr();
    let mut sys = Znw1Client::connect_plain(addr, "root", "root_secret", "system").unwrap();
    assert!(
        sys.query(
            "CREATE ROLE wcte_owner_role LEVEL 500 WITH PERMISSIONS SELECT, INSERT, UPDATE, DELETE, CREATE_TABLE, CREATE_ROLE, CREATE_USER, GRANT_PERM"
        )
        .is_ok()
    );
    assert!(
        sys.query("CREATE USER wcte_owner PASSWORD 'owner_pw' ROLE wcte_owner_role")
            .is_ok()
    );
    assert!(
        sys.query("CREATE NAMESPACE wcte_ns OWNER wcte_owner")
            .is_ok()
    );

    let mut root = Znw1Client::connect_plain(addr, "wcte_owner", "owner_pw", "wcte_ns").unwrap();

    assert!(
        root.query("CREATE TABLE posts (id BIGINT PRIMARY KEY, body TEXT)")
            .is_ok()
    );
    assert!(
        root.query("CREATE TABLE unique_slugs (slug TEXT PRIMARY KEY, post_id BIGINT)")
            .is_ok()
    );
    assert!(
        root.query("INSERT INTO unique_slugs (slug, post_id) VALUES ('taken', 100)")
            .is_ok()
    );

    let failing_wcte = "\
        WITH ins AS (\
          INSERT INTO posts (id, body) VALUES (777, 'should rollback') RETURNING id\
        ), slug_ins AS (\
          INSERT INTO unique_slugs (slug, post_id) SELECT 'taken', id FROM ins RETURNING slug\
        ) \
        SELECT id FROM ins";

    let fail_res = root.query(failing_wcte);
    assert!(
        !fail_res.is_ok(),
        "step 2 PK conflict must fail the entire wCTE"
    );
    assert_eq!(
        root.query("SELECT COUNT(*) FROM posts").rows,
        vec![vec![WireValue::Int64(0)]],
        "step 1 insert must be 100% rolled back"
    );

    assert!(
        root.query("CREATE ROLE partial_writer LEVEL 100 WITH PERMISSIONS SELECT")
            .is_ok()
    );
    assert!(
        root.query("GRANT INSERT ON TABLE posts TO ROLE partial_writer")
            .is_ok()
    );
    assert!(
        root.query("CREATE USER bob PASSWORD 'bob_pw' ROLE partial_writer")
            .is_ok()
    );

    let mut bob = Znw1Client::connect_plain(addr, "bob", "bob_pw", "wcte_ns").unwrap();
    let unauth_wcte = "\
        WITH ins AS (\
          INSERT INTO posts (id, body) VALUES (888, 'must not run') RETURNING id\
        ), slug_ins AS (\
          INSERT INTO unique_slugs (slug, post_id) SELECT 'fresh-slug', id FROM ins RETURNING slug\
        ) \
        SELECT id FROM ins";

    let denied = bob.query(unauth_wcte);
    assert_eq!(
        denied.error_sqlstate.as_deref(),
        Some("42501"),
        "unauthorized user must be rejected before step 0, got {:?} / {:?}",
        denied.error_sqlstate,
        denied.error_msg
    );
    assert_eq!(
        root.query("SELECT COUNT(*) FROM posts").rows,
        vec![vec![WireValue::Int64(0)]],
        "RBAC fail-fast must prevent step 0 from mutating posts"
    );
    assert_eq!(
        root.query("SELECT COUNT(*) FROM unique_slugs").rows,
        vec![vec![WireValue::Int64(1)]]
    );
}

#[test]
fn wcte_micro_cache_alpha() {
    let server = start_trust_server("wcte_micro_cache");
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    assert!(
        cli.query("CREATE TABLE posts (id BIGSERIAL PRIMARY KEY, author_id BIGINT, body TEXT)")
            .is_ok()
    );
    assert!(
        cli.query("CREATE TABLE audit_log (id BIGSERIAL PRIMARY KEY, post_id BIGINT, tag TEXT)")
            .is_ok()
    );

    let wcte_alpha = "\
        WITH a AS (\
          INSERT INTO posts (author_id, body) VALUES (10, 'alpha') RETURNING id\
        ), b AS (\
          INSERT INTO audit_log (post_id, tag) SELECT id, 'tag-a' FROM a RETURNING id\
        ) \
        SELECT (SELECT COUNT(*) FROM b) AS logged";
    let wcte_beta = "\
        WITH first_step AS (\
          INSERT INTO posts (author_id, body) VALUES (20, 'beta') RETURNING id\
        ), second_step AS (\
          INSERT INTO audit_log (post_id, tag) SELECT id, 'tag-b' FROM first_step RETURNING id\
        ) \
        SELECT (SELECT COUNT(*) FROM second_step) AS logged";

    let r1 = cli.query(wcte_alpha);
    assert!(r1.is_ok(), "alpha wCTE failed: {:?}", r1.error_msg);
    assert_eq!(r1.rows, vec![vec![WireValue::Int64(1)]]);

    let r2 = cli.query(wcte_beta);
    assert!(r2.is_ok(), "beta wCTE failed: {:?}", r2.error_msg);
    assert_eq!(r2.rows, vec![vec![WireValue::Int64(1)]]);

    let stats = server.stats().expect("stats").engine;
    assert!(
        stats.micro_plan_cache_hits > 0,
        "expected cross-alias MicroPlanCache hits > 0, got {:?}",
        stats
    );

    let tags = cli.query("SELECT tag FROM audit_log ORDER BY id ASC");
    assert_eq!(
        tags.rows,
        vec![
            vec![WireValue::Text("tag-a".into())],
            vec![WireValue::Text("tag-b".into())],
        ]
    );
}

#[test]
fn wcte_update_from_scalar() {
    let server = start_trust_server("wcte_update_from");
    let mut cli = Znw1Client::connect_trust(server.listen_addr());

    assert!(
        cli.query("CREATE TABLE posts (id BIGINT PRIMARY KEY, body TEXT, edits BIGINT)")
            .is_ok()
    );
    assert!(
        cli.query(
            "CREATE TABLE post_revisions (id BIGSERIAL PRIMARY KEY, post_id BIGINT, new_body TEXT)"
        )
        .is_ok()
    );
    assert!(
        cli.query("INSERT INTO posts (id, body, edits) VALUES (1, 'v0', 0)")
            .is_ok()
    );

    let upd_sql = "\
        WITH rev AS (\
          INSERT INTO post_revisions (post_id, new_body) VALUES (1, 'v1-edited') RETURNING id, post_id, new_body\
        ), upd AS (\
          UPDATE posts SET body = rev.new_body, edits = posts.edits + 1 FROM rev WHERE posts.id = rev.post_id RETURNING posts.id, posts.body, posts.edits\
        ) \
        SELECT (SELECT body FROM upd LIMIT 1) AS final_body, (SELECT COUNT(*) FROM rev) AS rev_cnt";

    let rep = cli.query(upd_sql);
    assert!(rep.is_ok(), "UPDATE FROM wCTE failed: {:?}", rep.error_msg);
    assert_eq!(rep.col_names(), vec!["final_body", "rev_cnt"]);
    assert_eq!(
        rep.rows,
        vec![vec![
            WireValue::Text("v1-edited".into()),
            WireValue::Int64(1),
        ]]
    );

    let post = cli.query("SELECT body, edits FROM posts WHERE id = 1");
    assert_eq!(
        post.rows,
        vec![vec![
            WireValue::Text("v1-edited".into()),
            WireValue::Int64(1),
        ]]
    );
}
