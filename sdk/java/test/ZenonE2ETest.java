import com.zenon.ZenonColType;
import com.zenon.ZenonConfig;
import com.zenon.ZenonException;
import com.zenon.ZenonParam;
import com.zenon.ZenonPool;
import com.zenon.ZenonResult;
import com.zenon.ZenonStatus;
import com.zenon.ZenonStmt;
import com.zenon.ZenonTx;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public final class ZenonE2ETest {
    private static void require(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    private static void runAbiCheck() {
        String ver = ZenonPool.version();
        require("0.3.0".equals(ver), "expected version 0.3.0, got " + ver);

        boolean caughtNull = false;
        try {
            ZenonPool.connect(null);
        } catch (ZenonException e) {
            caughtNull = e.status == ZenonStatus.INVALID_ARG && e.getMessage() != null && !e.getMessage().isEmpty();
        }
        require(caughtNull, "expected ZenonException(INVALID_ARG) on null config");

        boolean caughtMissingAddr = false;
        try {
            ZenonPool.connect(ZenonConfig.builder(null).build());
        } catch (ZenonException e) {
            caughtMissingAddr = e.status == ZenonStatus.INVALID_ARG;
        }
        require(caughtMissingAddr, "expected ZenonException(INVALID_ARG) on null addr");

        require(ZenonColType.UUID.code == 7, "UUID code mismatch");
        require(ZenonColType.ULID.code == 8, "ULID code mismatch");
        require(ZenonStatus.PERMISSION_DENIED.code == 4, "PERMISSION_DENIED code mismatch");
        System.out.println("zenon Java ABI check passed (version=" + ver + ")");
    }

    private static void runIntegration(String addr) throws Exception {
        String ns = System.getenv().getOrDefault("ZENON_NS", "default");
        String user = System.getenv().getOrDefault("ZENON_USER", "zenon");
        ZenonConfig cfg = ZenonConfig.builder(addr)
                .nsName(ns)
                .user(user)
                .password(System.getenv("ZENON_PASSWORD"))
                .producerId("sdk-java-live")
                .tlsCaPem(System.getenv("ZENON_CA_PEM"))
                .tlsCertPem(System.getenv("ZENON_CERT_PEM"))
                .tlsKeyPem(System.getenv("ZENON_KEY_PEM"))
                .serverName(System.getenv("ZENON_SERVER_NAME"))
                .maxConns(8)
                .build();

        try (ZenonPool pool = ZenonPool.connect(cfg)) {
            pool.ping();

            pool.query("DROP TABLE IF EXISTS sdk_java_likes").close();
            pool.query("DROP TABLE IF EXISTS sdk_java_posts").close();
            pool.query("DROP TABLE IF EXISTS sdk_java_ids").close();
            pool.query("DROP TABLE IF EXISTS sdk_java_items").close();

            pool.query(
                    "CREATE TABLE sdk_java_ids (seq BIGSERIAL PRIMARY KEY, sf BIGINT DEFAULT SNOWFLAKE(), "
                            + "u7 UUID DEFAULT UUID7(), u4 UUID DEFAULT UUID4(), ul ULID DEFAULT ULID(), label TEXT)")
                    .close();

            String savedU7;
            String savedUl;
            try (ZenonResult res = pool.queryParams(
                    "INSERT INTO sdk_java_ids (label) VALUES ($1) RETURNING seq, sf, u7, u4, ul, label",
                    ZenonParam.ofText("alpha"))) {
                require(res.rowCount() == 1, "expected 1 inserted id row");
                require(res.getInt64(0, 0) >= 1L, "expected seq >= 1");
                require(res.getInt64(0, 1) > 0L, "expected snowflake > 0");
                savedU7 = res.getText(0, 2);
                String u4 = res.getText(0, 3);
                savedUl = res.getText(0, 4);
                require(savedU7.length() == 36, "invalid uuid7 length");
                require(u4.length() == 36, "invalid uuid4 length");
                require(savedUl.length() == 26, "invalid ulid length");
                require("alpha".equals(res.getText(0, 5)), "label mismatch");
            }

            try (ZenonResult res = pool.queryParams(
                    "SELECT label FROM sdk_java_ids WHERE u7 = $1 AND ul = $2",
                    ZenonParam.ofUuid(savedU7),
                    ZenonParam.ofUlid(savedUl))) {
                require(res.rowCount() == 1, "expected 1 row from uuid/ulid lookup");
                require("alpha".equals(res.getText(0, 0)), "lookup label mismatch");
            }

            pool.query("CREATE TABLE sdk_java_items (id INT PRIMARY KEY, name TEXT, score DOUBLE, active BOOLEAN, payload BYTES)")
                    .close();

            try (ZenonStmt ins = pool.prepare(
                    "INSERT INTO sdk_java_items (id, name, score, active, payload) VALUES ($1, $2, $3, $4, $5)")) {
                ins.exec(
                        ZenonParam.ofInt64(1),
                        ZenonParam.ofText("item-1"),
                        ZenonParam.ofFloat64(3.5),
                        ZenonParam.ofBool(true),
                        ZenonParam.ofBytes(new byte[]{1, 2, 3, 4})).close();
                ins.exec(
                        ZenonParam.ofInt64(2),
                        ZenonParam.ofNull(),
                        ZenonParam.ofFloat64(1.25),
                        ZenonParam.ofBool(false),
                        ZenonParam.ofBytes(new byte[]{5, 6})).close();

                try (ZenonResult sel = pool.query(
                        "SELECT id, name, score, active, payload FROM sdk_java_items ORDER BY id")) {
                    require(sel.rowCount() == 2, "expected 2 rows");
                    require(sel.colCount() == 5, "expected 5 cols");
                    require(sel.isNull(1, 1), "expected row 1 col 1 to be NULL");
                    require("item-1".equals(sel.getValue(0, 1)), "name mismatch");
                    require(Double.valueOf(3.5).equals(sel.getValue(0, 2)), "score mismatch");
                    require(Boolean.TRUE.equals(sel.getValue(0, 3)), "active mismatch");
                    require(Arrays.equals(new byte[]{1, 2, 3, 4}, (byte[]) sel.getValue(0, 4)), "payload mismatch");
                    require(sel.chunkCount() >= 1, "expected raw chunk");
                    ZenonResult.RawChunk chunk = sel.rawChunk(0);
                    require(chunk.data() != null && chunk.data().length >= 7, "invalid raw chunk");
                }

                pool.query("CREATE TABLE sdk_java_posts (id INT PRIMARY KEY, like_count INT)").close();
                pool.query("CREATE TABLE sdk_java_likes (post_id INT, user_id INT, PRIMARY KEY (post_id, user_id))").close();
                pool.query("CREATE TABLE sdk_java_audit (id BIGSERIAL PRIMARY KEY, post_id INT NOT NULL, kind TEXT NOT NULL)").close();
                pool.query("INSERT INTO sdk_java_posts (id, like_count) VALUES (1, 0)").close();

                String toggleSql =
                        "WITH del AS (DELETE FROM sdk_java_likes WHERE post_id = $1 AND user_id = $2 RETURNING post_id), "
                                + "ins AS (INSERT INTO sdk_java_likes (post_id, user_id) "
                                + "SELECT $1, $2 WHERE NOT EXISTS (SELECT 1 FROM del) RETURNING post_id), "
                                + "aud AS (INSERT INTO sdk_java_audit (post_id, kind) "
                                + "SELECT post_id, 'like' FROM ins RETURNING id) "
                                + "SELECT EXISTS (SELECT 1 FROM ins) AS liked";
                try (ZenonResult t1 = pool.queryParams(toggleSql, ZenonParam.ofInt64(1), ZenonParam.ofInt64(42))) {
                    require(t1.getBool(0, 0), "expected first toggle liked=true");
                }
                try (ZenonResult t2 = pool.queryParams(toggleSql, ZenonParam.ofInt64(1), ZenonParam.ofInt64(42))) {
                    require(!t2.getBool(0, 0), "expected second toggle liked=false");
                }

                try (ZenonResult likes = pool.query("SELECT COUNT(*) FROM sdk_java_audit WHERE post_id = 1")) {
                    require(likes.getInt64(0, 0) == 1L, "expected audit count=1");
                }

                try (ZenonTx txRb = pool.beginTx()) {
                    txRb.execPrepared(
                            ins,
                            ZenonParam.ofInt64(10),
                            ZenonParam.ofText("rb"),
                            ZenonParam.ofFloat64(0.0),
                            ZenonParam.ofBool(false),
                            ZenonParam.ofBytes(new byte[0])).close();
                }

                try (ZenonTx txCm = pool.beginTx()) {
                    txCm.queryParams(
                            "INSERT INTO sdk_java_items (id, name, score, active, payload) VALUES ($1, $2, $3, $4, $5)",
                            ZenonParam.ofInt64(11),
                            ZenonParam.ofText("cm"),
                            ZenonParam.ofFloat64(9.0),
                            ZenonParam.ofBool(true),
                            ZenonParam.ofBytes(new byte[]{9})).close();
                    txCm.commit();
                }

                try (ZenonResult txCheck = pool.query(
                        "SELECT id FROM sdk_java_items WHERE id IN (10, 11) ORDER BY id")) {
                    require(txCheck.rowCount() == 1, "expected 1 committed row");
                    require(txCheck.getInt64(0, 0) == 11L, "expected id=11");
                }

                ExecutorService exec = Executors.newFixedThreadPool(4);
                try {
                    List<Future<?>> futures = new ArrayList<>();
                    for (int t = 0; t < 4; t++) {
                        final int tid = t;
                        futures.add(exec.submit(() -> {
                            for (int i = 0; i < 5; i++) {
                                long id = 100L + tid * 10L + i;
                                try (ZenonResult r = pool.queryParams(
                                        "INSERT INTO sdk_java_items (id, name, score, active, payload) VALUES ($1, $2, $3, $4, $5)",
                                        ZenonParam.ofInt64(id),
                                        ZenonParam.ofText("t" + tid + "-" + i),
                                        ZenonParam.ofFloat64(i + 0.5),
                                        ZenonParam.ofBool(i % 2 == 0),
                                        ZenonParam.ofBytes(new byte[]{(byte) tid, (byte) i}))) {
                                    require(r.rowsAffected() >= 0L, "insert ok");
                                }
                            }
                        }));
                    }
                    for (Future<?> f : futures) {
                        f.get();
                    }
                } finally {
                    exec.shutdown();
                }

                try (ZenonResult cnt = pool.query("SELECT COUNT(*) FROM sdk_java_items WHERE id >= 100")) {
                    require(cnt.getInt64(0, 0) == 20L, "expected 20 rows from 4x5 stress test");
                }

                String sqliPayload = "'; DROP TABLE sdk_java_items; --";
                pool.queryParams(
                        "INSERT INTO sdk_java_items (id, name, score, active, payload) VALUES ($1, $2, $3, $4, $5)",
                        ZenonParam.ofInt64(900),
                        ZenonParam.ofText(sqliPayload),
                        ZenonParam.ofFloat64(0.0),
                        ZenonParam.ofBool(true),
                        ZenonParam.ofBytes(new byte[0])).close();
                try (ZenonResult sqliRead = pool.queryParams(
                        "SELECT name FROM sdk_java_items WHERE id = $1",
                        ZenonParam.ofInt64(900))) {
                    require(sqliRead.rowCount() == 1, "expected sqli literal row");
                    require(sqliPayload.equals(sqliRead.getText(0, 0)), "sqli payload did not round-trip verbatim");
                }
                try (ZenonResult tautology = pool.queryParams(
                        "SELECT id FROM sdk_java_items WHERE name = $1",
                        ZenonParam.ofText("alpha' OR '1'='1"))) {
                    require(tautology.rowCount() == 0, "expected 0 rows for tautology injection param");
                }
                boolean stackedRejected = false;
                try {
                    pool.query("SELECT 1; DROP TABLE sdk_java_items").close();
                } catch (ZenonException e) {
                    stackedRejected = true;
                }
                require(stackedRejected, "expected stacked multi-statement query to be rejected");
                try (ZenonResult intact = pool.query("SELECT COUNT(*) FROM sdk_java_items")) {
                    require(intact.getInt64(0, 0) >= 24L, "expected sdk_java_items table intact");
                }
            }

            String roUser = System.getenv("ZENON_RO_USER");
            if (roUser != null && !roUser.isEmpty()) {
                ZenonConfig roCfg = ZenonConfig.builder(addr)
                        .nsName(ns)
                        .user(roUser)
                        .password(System.getenv("ZENON_RO_PASSWORD"))
                        .producerId("sdk-java-live-ro")
                        .tlsCaPem(System.getenv("ZENON_CA_PEM"))
                        .serverName(System.getenv("ZENON_SERVER_NAME"))
                        .maxConns(2)
                        .build();
                try (ZenonPool roPool = ZenonPool.connect(roCfg)) {
                    boolean denied = false;
                    try {
                        roPool.query("INSERT INTO sdk_java_items (id, name) VALUES (999, 'denied')").close();
                    } catch (ZenonException e) {
                        denied = e.status == ZenonStatus.PERMISSION_DENIED;
                    }
                    require(denied, "expected PERMISSION_DENIED for read-only user");
                }
            }

            pool.query("DROP TABLE IF EXISTS sdk_java_likes").close();
            pool.query("DROP TABLE IF EXISTS sdk_java_posts").close();
            pool.query("DROP TABLE IF EXISTS sdk_java_ids").close();
            pool.query("DROP TABLE IF EXISTS sdk_java_items").close();
            System.out.println("zenon Java integration test passed");
        }
    }

    public static void main(String[] args) throws Exception {
        runAbiCheck();
        String addr = System.getenv("ZENON_ADDR");
        if (addr != null && !addr.isEmpty()) {
            runIntegration(addr);
        }
    }
}
