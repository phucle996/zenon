#include <assert.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zenon.h"

static void run_abi_check(void) {
    assert(sizeof(ZenonParam) == 40);
    assert(ZENON_TYPE_UUID == ZENON_COL_UUID);
    assert(ZENON_TYPE_ULID == ZENON_COL_ULID);

    const char *ver = zenon_sdk_version();
    assert(ver != NULL && strcmp(ver, "0.3.0") == 0);

    ZenonPool *pool = NULL;
    ZenonStatus st = zenon_pool_connect(NULL, &pool);
    assert(st == ZENON_INVALID_ARG && pool == NULL);

    const char *err = zenon_last_error();
    assert(err != NULL && strlen(err) > 0);

    assert(zenon_pool_ping(NULL) == ZENON_INVALID_ARG);

    ZenonResult *res = NULL;
    assert(zenon_query(NULL, "SELECT 1", &res) == ZENON_INVALID_ARG && res == NULL);
    assert(zenon_query_params(NULL, "SELECT $1", NULL, 0, &res) == ZENON_INVALID_ARG && res == NULL);

    ZenonParam bad_p;
    memset(&bad_p, 0, sizeof(bad_p));
    bad_p.tag = ZENON_COL_INT64;
    assert(zenon_query_params(NULL, "SELECT $1", &bad_p, 1, &res) == ZENON_INVALID_ARG && res == NULL);

    ZenonStmt *stmt = NULL;
    assert(zenon_prepare(NULL, "SELECT $1", &stmt) == ZENON_INVALID_ARG && stmt == NULL);
    assert(zenon_exec_prepared(NULL, NULL, NULL, 0, &res) == ZENON_INVALID_ARG && res == NULL);

    ZenonTx *tx = NULL;
    assert(zenon_tx_begin(NULL, &tx) == ZENON_INVALID_ARG && tx == NULL);
    assert(zenon_tx_query(NULL, "SELECT 1", &res) == ZENON_INVALID_ARG && res == NULL);
    assert(zenon_tx_query_params(NULL, "SELECT $1", NULL, 0, &res) == ZENON_INVALID_ARG && res == NULL);
    assert(zenon_tx_query_params(NULL, "SELECT $1", &bad_p, 1, &res) == ZENON_INVALID_ARG && res == NULL);
    assert(zenon_tx_exec_prepared(NULL, NULL, NULL, 0, &res) == ZENON_INVALID_ARG && res == NULL);
    assert(zenon_tx_commit(NULL) == ZENON_INVALID_ARG);
    assert(zenon_tx_rollback(NULL) == ZENON_INVALID_ARG);

    assert(zenon_result_chunk_count(NULL) == 0);
    assert(zenon_result_row_count(NULL) == 0);
    assert(zenon_result_col_count(NULL) == 0);
    assert(zenon_result_rows_affected(NULL) == 0);
    assert(zenon_result_col_name(NULL, 0) == NULL);
    assert(zenon_result_col_type(NULL, 0) == ZENON_COL_NULL);
    assert(zenon_result_is_null(NULL, 0, 0) == -1);

    const uint8_t *raw_ptr = NULL;
    size_t raw_len = 0;
    uint8_t is_col = 0;
    assert(zenon_result_chunk_raw(NULL, 0, &raw_ptr, &raw_len, &is_col) == ZENON_INVALID_ARG);
    assert(raw_ptr == NULL && raw_len == 0);

    int64_t iv = 0;
    double fv = 0.0;
    uint8_t bv = 0;
    assert(zenon_result_get_i64(NULL, 0, 0, &iv) == ZENON_INVALID_ARG);
    assert(zenon_result_get_f64(NULL, 0, 0, &fv) == ZENON_INVALID_ARG);
    assert(zenon_result_get_bool(NULL, 0, 0, &bv) == ZENON_INVALID_ARG);
    assert(zenon_result_get_bytes(NULL, 0, 0, &raw_ptr, &raw_len) == ZENON_INVALID_ARG);

    zenon_pool_close(NULL);
    zenon_stmt_close(NULL);
    zenon_result_free(NULL);
    printf("zenon C ABI check passed (v%s, 29 symbols verified)\n", ver);
}

static void check_ok(ZenonStatus st, const char *ctx) {
    if (st != ZENON_OK) {
        fprintf(stderr, "%s failed (status=%d): %s\n", ctx, (int)st, zenon_last_error());
        exit(1);
    }
}

static ZenonParam param_null(void) {
    ZenonParam p;
    memset(&p, 0, sizeof(p));
    p.tag = ZENON_COL_NULL;
    return p;
}

static ZenonParam param_bool(int v) {
    ZenonParam p;
    memset(&p, 0, sizeof(p));
    p.tag = ZENON_COL_BOOL;
    p.i64_val = v ? 1 : 0;
    return p;
}

static ZenonParam param_i64(int64_t v) {
    ZenonParam p;
    memset(&p, 0, sizeof(p));
    p.tag = ZENON_COL_INT64;
    p.i64_val = v;
    return p;
}

static ZenonParam param_f64(double v) {
    ZenonParam p;
    memset(&p, 0, sizeof(p));
    p.tag = ZENON_COL_FLOAT64;
    p.f64_val = v;
    return p;
}

static ZenonParam param_text(const char *s) {
    ZenonParam p;
    memset(&p, 0, sizeof(p));
    p.tag = ZENON_COL_TEXT;
    p.bytes_ptr = (const uint8_t *)s;
    p.bytes_len = strlen(s);
    return p;
}

static ZenonParam param_bytes(const uint8_t *ptr, size_t len) {
    ZenonParam p;
    memset(&p, 0, sizeof(p));
    p.tag = ZENON_COL_BYTES;
    p.bytes_ptr = ptr;
    p.bytes_len = len;
    return p;
}

static ZenonParam param_uuid(const uint8_t *ptr, size_t len) {
    ZenonParam p;
    memset(&p, 0, sizeof(p));
    p.tag = ZENON_COL_UUID;
    p.bytes_ptr = ptr;
    p.bytes_len = len;
    return p;
}

static ZenonParam param_ulid(const uint8_t *ptr, size_t len) {
    ZenonParam p;
    memset(&p, 0, sizeof(p));
    p.tag = ZENON_COL_ULID;
    p.bytes_ptr = ptr;
    p.bytes_len = len;
    return p;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_uuid_bytes(const char *s, size_t len, uint8_t out[16]) {
    if (len != 36) return 0;
    size_t bi = 0;
    for (size_t i = 0; i < len;) {
        if (s[i] == '-') {
            i++;
            continue;
        }
        if (i + 1 >= len || bi >= 16) return 0;
        int hi = hex_nibble(s[i]);
        int lo = hex_nibble(s[i + 1]);
        if (hi < 0 || lo < 0) return 0;
        out[bi++] = (uint8_t)((hi << 4) | lo);
        i += 2;
    }
    return bi == 16;
}

static void exec_ddl(ZenonPool *pool, const char *sql, const char *label) {
    ZenonResult *res = NULL;
    check_ok(zenon_query(pool, sql, &res), label);
    zenon_result_free(res);
}

static int64_t query_count(ZenonPool *pool, const char *sql, const char *label) {
    ZenonResult *res = NULL;
    check_ok(zenon_query(pool, sql, &res), label);
    assert(zenon_result_row_count(res) == 1);
    int64_t n = 0;
    check_ok(zenon_result_get_i64(res, 0, 0, &n), label);
    zenon_result_free(res);
    return n;
}

typedef struct ThreadArg {
    ZenonPool *pool;
    int64_t tid;
    int failed;
} ThreadArg;

static void *pool_worker(void *raw) {
    ThreadArg *arg = (ThreadArg *)raw;
    for (int64_t i = 0; i < 5; i++) {
        int64_t id = arg->tid * 100 + i;
        char label[32];
        snprintf(label, sizeof(label), "t%" PRId64 "-%" PRId64, arg->tid, i);
        ZenonParam ps[2] = { param_i64(id), param_text(label) };
        ZenonResult *res = NULL;
        ZenonStatus st = zenon_query_params(
            arg->pool,
            "INSERT INTO sdk_c_pool (id, label) VALUES ($1, $2)",
            ps,
            2,
            &res
        );
        if (st != ZENON_OK) {
            fprintf(stderr, "thread %" PRId64 " insert %" PRId64 " failed: %s\n", arg->tid, id, zenon_last_error());
            arg->failed = 1;
            return NULL;
        }
        zenon_result_free(res);
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--abi-check") == 0) {
        run_abi_check();
        return 0;
    }

    const char *addr = getenv("ZENON_ADDR");
    if (addr == NULL || addr[0] == '\0') {
        run_abi_check();
        return 0;
    }

    const char *ns_name = getenv("ZENON_NS");
    if (ns_name == NULL || ns_name[0] == '\0') ns_name = "default";
    const char *user = getenv("ZENON_USER");
    if (user == NULL || user[0] == '\0') user = "zenon";

    ZenonConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.addr = addr;
    cfg.ns_name = ns_name;
    cfg.user = user;
    cfg.password = getenv("ZENON_PASSWORD");
    cfg.producer_id = "sdk-c-live";
    cfg.tls_ca_pem = getenv("ZENON_CA_PEM");
    cfg.tls_cert_pem = getenv("ZENON_CERT_PEM");
    cfg.tls_key_pem = getenv("ZENON_KEY_PEM");
    cfg.server_name = getenv("ZENON_SERVER_NAME");
    cfg.max_conns = 8;

    assert(strcmp(zenon_sdk_version(), "0.3.0") == 0);
    ZenonPool *pool = NULL;
    check_ok(zenon_pool_connect(&cfg, &pool), "zenon_pool_connect");
    check_ok(zenon_pool_ping(pool), "zenon_pool_ping");

    exec_ddl(pool, "CREATE TABLE IF NOT EXISTS sdk_c_items (id BIGSERIAL PRIMARY KEY, sf SNOWFLAKE, u7 UUID7, u4 UUID4, ul ULID, label TEXT)", "create items");
    exec_ddl(pool, "DELETE FROM sdk_c_items", "clear items");
    exec_ddl(pool, "CREATE TABLE IF NOT EXISTS sdk_c_types (id BIGINT PRIMARY KEY, b BOOL, i BIGINT, f DOUBLE, t TEXT, raw BYTEA, n TEXT)", "create types");
    exec_ddl(pool, "DELETE FROM sdk_c_types", "clear types");
    exec_ddl(pool, "CREATE TABLE IF NOT EXISTS sdk_c_posts (id BIGSERIAL PRIMARY KEY, author_id BIGINT, body TEXT)", "create posts");
    exec_ddl(pool, "DELETE FROM sdk_c_posts", "clear posts");
    exec_ddl(pool, "CREATE TABLE IF NOT EXISTS sdk_c_audit (post_id BIGINT PRIMARY KEY, author_id BIGINT, body TEXT)", "create audit");
    exec_ddl(pool, "DELETE FROM sdk_c_audit", "clear audit");
    exec_ddl(pool, "CREATE TABLE IF NOT EXISTS sdk_c_likes (post_id BIGINT, user_id BIGINT, PRIMARY KEY (post_id, user_id))", "create likes");
    exec_ddl(pool, "DELETE FROM sdk_c_likes", "clear likes");
    exec_ddl(pool, "CREATE TABLE IF NOT EXISTS sdk_c_notifs (id BIGSERIAL PRIMARY KEY, user_id BIGINT, post_id BIGINT, kind TEXT)", "create notifs");
    exec_ddl(pool, "DELETE FROM sdk_c_notifs", "clear notifs");
    exec_ddl(pool, "CREATE TABLE IF NOT EXISTS sdk_c_tx (id BIGINT PRIMARY KEY, name TEXT)", "create tx");
    exec_ddl(pool, "DELETE FROM sdk_c_tx", "clear tx");
    exec_ddl(pool, "CREATE TABLE IF NOT EXISTS sdk_c_pool (id BIGINT PRIMARY KEY, label TEXT)", "create pool");
    exec_ddl(pool, "DELETE FROM sdk_c_pool", "clear pool");

    ZenonResult *res = NULL;
    ZenonParam item_p[1] = { param_text("auto-id-c") };
    check_ok(
        zenon_query_params(pool, "INSERT INTO sdk_c_items (label) VALUES ($1) RETURNING id, sf, u7, u4, ul, label", item_p, 1, &res),
        "insert auto-id item"
    );
    assert(zenon_result_row_count(res) == 1);
    assert(zenon_result_col_count(res) == 6);
    assert(zenon_result_col_type(res, 0) == ZENON_COL_INT64);
    assert(zenon_result_col_type(res, 1) == ZENON_COL_INT64);
    assert(zenon_result_col_type(res, 2) == ZENON_COL_UUID);
    assert(zenon_result_col_type(res, 3) == ZENON_COL_UUID);
    assert(zenon_result_col_type(res, 4) == ZENON_COL_ULID);
    assert(zenon_result_col_type(res, 5) == ZENON_COL_TEXT);

    int64_t item_id = 0, sf = 0;
    check_ok(zenon_result_get_i64(res, 0, 0, &item_id), "item id");
    check_ok(zenon_result_get_i64(res, 0, 1, &sf), "item sf");
    assert(item_id > 0 && sf > 0);

    const uint8_t *u7_ptr = NULL, *u4_ptr = NULL, *ul_ptr = NULL, *lbl_ptr = NULL;
    size_t u7_len = 0, u4_len = 0, ul_len = 0, lbl_len = 0;
    check_ok(zenon_result_get_bytes(res, 0, 2, &u7_ptr, &u7_len), "item u7");
    check_ok(zenon_result_get_bytes(res, 0, 3, &u4_ptr, &u4_len), "item u4");
    check_ok(zenon_result_get_bytes(res, 0, 4, &ul_ptr, &ul_len), "item ul");
    check_ok(zenon_result_get_bytes(res, 0, 5, &lbl_ptr, &lbl_len), "item label");
    assert(u7_len == 36 && u7_ptr[14] == '7');
    assert(u4_len == 36 && u4_ptr[14] == '4');
    assert(ul_len == 26);
    assert(lbl_len == 9 && memcmp(lbl_ptr, "auto-id-c", 9) == 0);

    char u7_str[37], ul_str[27];
    memcpy(u7_str, u7_ptr, 36);
    u7_str[36] = '\0';
    memcpy(ul_str, ul_ptr, 26);
    ul_str[26] = '\0';
    uint8_t u7_raw[16];
    assert(parse_uuid_bytes(u7_str, 36, u7_raw));
    zenon_result_free(res);

    ZenonParam lookup_u7_str[1] = { param_uuid((const uint8_t *)u7_str, 36) };
    check_ok(zenon_query_params(pool, "SELECT id FROM sdk_c_items WHERE u7 = $1", lookup_u7_str, 1, &res), "lookup u7 str");
    int64_t got_id = 0;
    assert(zenon_result_row_count(res) == 1);
    check_ok(zenon_result_get_i64(res, 0, 0, &got_id), "lookup u7 str id");
    assert(got_id == item_id);
    zenon_result_free(res);

    ZenonParam lookup_u7_raw[1] = { param_uuid(u7_raw, 16) };
    check_ok(zenon_query_params(pool, "SELECT id FROM sdk_c_items WHERE u7 = $1", lookup_u7_raw, 1, &res), "lookup u7 raw");
    assert(zenon_result_row_count(res) == 1);
    check_ok(zenon_result_get_i64(res, 0, 0, &got_id), "lookup u7 raw id");
    assert(got_id == item_id);
    zenon_result_free(res);

    ZenonParam lookup_ul_str[1] = { param_ulid((const uint8_t *)ul_str, 26) };
    check_ok(zenon_query_params(pool, "SELECT id FROM sdk_c_items WHERE ul = $1", lookup_ul_str, 1, &res), "lookup ul str");
    assert(zenon_result_row_count(res) == 1);
    check_ok(zenon_result_get_i64(res, 0, 0, &got_id), "lookup ul str id");
    assert(got_id == item_id);
    zenon_result_free(res);

    static const uint8_t bin_payload[6] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x42 };
    ZenonParam type_ps[7] = {
        param_i64(1),
        param_bool(1),
        param_i64(-424242),
        param_f64(3.14159265358979),
        param_text("zenon-utf8"),
        param_bytes(bin_payload, sizeof(bin_payload)),
        param_null(),
    };
    check_ok(
        zenon_query_params(pool, "INSERT INTO sdk_c_types (id, b, i, f, t, raw, n) VALUES ($1, $2, $3, $4, $5, $6, $7)", type_ps, 7, &res),
        "insert types"
    );
    zenon_result_free(res);

    check_ok(zenon_query(pool, "SELECT id, b, i, f, t, raw, n FROM sdk_c_types WHERE id = 1", &res), "select types");
    assert(zenon_result_row_count(res) == 1);
    uint8_t got_b = 0;
    int64_t got_i = 0;
    double got_f = 0.0;
    const uint8_t *got_t = NULL, *got_raw = NULL;
    size_t got_t_len = 0, got_raw_len = 0;
    check_ok(zenon_result_get_bool(res, 0, 1, &got_b), "get bool");
    check_ok(zenon_result_get_i64(res, 0, 2, &got_i), "get i64");
    check_ok(zenon_result_get_f64(res, 0, 3, &got_f), "get f64");
    check_ok(zenon_result_get_bytes(res, 0, 4, &got_t, &got_t_len), "get text");
    check_ok(zenon_result_get_bytes(res, 0, 5, &got_raw, &got_raw_len), "get bytes");
    assert(got_b == 1);
    assert(got_i == -424242);
    double fdiff = got_f - 3.14159265358979;
    assert((fdiff < 0 ? -fdiff : fdiff) < 1e-12);
    assert(got_t_len == 10 && memcmp(got_t, "zenon-utf8", 10) == 0);
    assert(got_raw_len == sizeof(bin_payload) && memcmp(got_raw, bin_payload, sizeof(bin_payload)) == 0);
    assert(zenon_result_is_null(res, 0, 6) == 1);

    assert(zenon_result_chunk_count(res) >= 1);
    const uint8_t *chunk_ptr = NULL;
    size_t chunk_len = 0;
    uint8_t is_col = 0;
    check_ok(zenon_result_chunk_raw(res, 0, &chunk_ptr, &chunk_len, &is_col), "raw chunk");
    assert(chunk_ptr != NULL && chunk_len > 0);
    zenon_result_free(res);

    ZenonStmt *ins_tx = NULL;
    check_ok(zenon_prepare(pool, "INSERT INTO sdk_c_tx (id, name) VALUES ($1, $2)", &ins_tx), "prepare tx insert");
    ZenonParam p_init[2] = { param_i64(1), param_text("alpha") };
    check_ok(zenon_exec_prepared(pool, ins_tx, p_init, 2, &res), "exec_prepared init");
    zenon_result_free(res);

    const char *wcte_sql =
        "WITH ins AS ("
        "INSERT INTO sdk_c_posts (author_id, body) VALUES ($1, $2) RETURNING id, author_id, body"
        "), aud AS ("
        "INSERT INTO sdk_c_audit (post_id, author_id, body) SELECT id, author_id, body FROM ins RETURNING post_id"
        ") SELECT id, author_id, body FROM ins";
    ZenonParam wcte_ps[2] = { param_i64(42), param_text("c-wcte") };
    check_ok(zenon_query_params(pool, wcte_sql, wcte_ps, 2, &res), "wcte insert");
    assert(zenon_result_row_count(res) == 1);
    zenon_result_free(res);
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_c_posts", "count posts") == 1);
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_c_audit", "count audit") == 1);

    const char *toggle_sql =
        "WITH del AS ("
        "DELETE FROM sdk_c_likes WHERE post_id = $1 AND user_id = $2 RETURNING post_id"
        "), ins AS ("
        "INSERT INTO sdk_c_likes (post_id, user_id) SELECT $1, $2 WHERE NOT EXISTS (SELECT 1 FROM del) RETURNING post_id"
        "), notif AS ("
        "INSERT INTO sdk_c_notifs (user_id, post_id, kind) SELECT $3, post_id, 'like' FROM ins RETURNING id"
        ") SELECT EXISTS (SELECT 1 FROM ins) AS liked";
    ZenonStmt *toggle = NULL;
    check_ok(zenon_prepare(pool, toggle_sql, &toggle), "prepare toggle");
    ZenonParam toggle_ps[3] = { param_i64(9001), param_i64(7), param_i64(99) };
    uint8_t liked = 0;

    check_ok(zenon_exec_prepared(pool, toggle, toggle_ps, 3, &res), "toggle 1");
    check_ok(zenon_result_get_bool(res, 0, 0, &liked), "toggle 1 liked");
    assert(liked == 1);
    zenon_result_free(res);
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_c_notifs", "notifs after toggle 1") == 1);

    check_ok(zenon_exec_prepared(pool, toggle, toggle_ps, 3, &res), "toggle 2");
    check_ok(zenon_result_get_bool(res, 0, 0, &liked), "toggle 2 liked");
    assert(liked == 0);
    zenon_result_free(res);
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_c_likes", "likes after toggle 2") == 0);
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_c_notifs", "notifs after toggle 2") == 1);
    zenon_stmt_close(toggle);

    ZenonTx *tx_rb = NULL;
    check_ok(zenon_tx_begin(pool, &tx_rb), "tx begin rb");
    ZenonParam rb_ps[2] = { param_i64(2), param_text("rolled_back") };
    check_ok(zenon_tx_query_params(tx_rb, "INSERT INTO sdk_c_tx (id, name) VALUES ($1, $2)", rb_ps, 2, &res), "tx_query_params rb");
    zenon_result_free(res);
    check_ok(zenon_tx_rollback(tx_rb), "tx rollback");
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_c_tx WHERE id = 2", "verify rb") == 0);

    ZenonTx *tx_cm = NULL;
    check_ok(zenon_tx_begin(pool, &tx_cm), "tx begin cm");
    ZenonParam cm_ps[2] = { param_i64(3), param_text("committed") };
    check_ok(zenon_tx_exec_prepared(tx_cm, ins_tx, cm_ps, 2, &res), "tx_exec_prepared cm");
    zenon_result_free(res);
    check_ok(zenon_tx_commit(tx_cm), "tx commit");
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_c_tx WHERE id = 3", "verify cm") == 1);
    zenon_stmt_close(ins_tx);

    const char *ro_user = getenv("ZENON_RO_USER");
    const char *ro_pw = getenv("ZENON_RO_PASSWORD");
    if (ro_user != NULL && ro_user[0] != '\0' && ro_pw != NULL) {
        ZenonConfig ro_cfg = cfg;
        ro_cfg.user = ro_user;
        ro_cfg.password = ro_pw;
        ZenonPool *ro_pool = NULL;
        check_ok(zenon_pool_connect(&ro_cfg, &ro_pool), "ro connect");
        ZenonResult *ro_res = NULL;
        ZenonStatus ro_st = zenon_query(ro_pool, "INSERT INTO sdk_c_items (label) VALUES ('denied')", &ro_res);
        assert(ro_st == ZENON_PERMISSION_DENIED);
        zenon_result_free(ro_res);
        zenon_pool_close(ro_pool);
    } else {
        printf("zenon C RBAC check skipped (ZENON_RO_USER unset)\n");
    }

    pthread_t threads[4];
    ThreadArg args[4];
    for (int t = 0; t < 4; t++) {
        args[t].pool = pool;
        args[t].tid = t;
        args[t].failed = 0;
        assert(pthread_create(&threads[t], NULL, pool_worker, &args[t]) == 0);
    }
    for (int t = 0; t < 4; t++) {
        assert(pthread_join(threads[t], NULL) == 0);
        assert(args[t].failed == 0);
    }
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_c_pool", "verify pool stress") == 20);

    const char *sqli_drop = "'; DROP TABLE sdk_c_items; --";
    ZenonParam sqli_p[1] = { param_text(sqli_drop) };
    check_ok(
        zenon_query_params(pool, "INSERT INTO sdk_c_items (label) VALUES ($1) RETURNING label", sqli_p, 1, &res),
        "sqli insert"
    );
    assert(zenon_result_row_count(res) == 1);
    const uint8_t *sqli_ptr = NULL;
    size_t sqli_len = 0;
    check_ok(zenon_result_get_bytes(res, 0, 0, &sqli_ptr, &sqli_len), "sqli roundtrip");
    assert(sqli_len == strlen(sqli_drop) && memcmp(sqli_ptr, sqli_drop, sqli_len) == 0);
    zenon_result_free(res);

    ZenonParam taut_p[1] = { param_text("alpha' OR '1'='1") };
    check_ok(
        zenon_query_params(pool, "SELECT id FROM sdk_c_items WHERE label = $1", taut_p, 1, &res),
        "sqli tautology"
    );
    assert(zenon_result_row_count(res) == 0);
    zenon_result_free(res);

    ZenonStatus stacked_st = zenon_query(pool, "SELECT 1; DROP TABLE sdk_c_items", &res);
    assert(stacked_st != ZENON_OK);
    zenon_result_free(res);
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_c_items", "items intact") == 2);

    zenon_pool_close(pool);
    printf("zenon C conformance passed (9/9)\n");
    return 0;
}
