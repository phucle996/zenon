#include <assert.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "zenon.h"

static void run_abi_check(void) {
    assert(sizeof(ZenonParam) == 40);

    ZenonPool *pool = NULL;
    ZenonStatus st = zenon_pool_connect(NULL, &pool);
    assert(st == ZENON_INVALID_ARG);
    assert(pool == NULL);

    const char *err = zenon_last_error();
    assert(err != NULL && strlen(err) > 0);

    st = zenon_pool_ping(NULL);
    assert(st == ZENON_INVALID_ARG);

    ZenonResult *res = NULL;
    st = zenon_query(NULL, "SELECT 1", &res);
    assert(st == ZENON_INVALID_ARG);
    assert(res == NULL);

    ZenonStmt *stmt = NULL;
    st = zenon_prepare(NULL, "SELECT $1", &stmt);
    assert(st == ZENON_INVALID_ARG);
    assert(stmt == NULL);

    ZenonTx *tx = NULL;
    st = zenon_tx_begin(NULL, &tx);
    assert(st == ZENON_INVALID_ARG);
    assert(tx == NULL);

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
    st = zenon_result_chunk_raw(NULL, 0, &raw_ptr, &raw_len, &is_col);
    assert(st == ZENON_INVALID_ARG);
    assert(raw_ptr == NULL && raw_len == 0);

    int64_t iv = 0;
    assert(zenon_result_get_i64(NULL, 0, 0, &iv) == ZENON_INVALID_ARG);
    double fv = 0.0;
    assert(zenon_result_get_f64(NULL, 0, 0, &fv) == ZENON_INVALID_ARG);
    uint8_t bv = 0;
    assert(zenon_result_get_bool(NULL, 0, 0, &bv) == ZENON_INVALID_ARG);
    assert(zenon_result_get_bytes(NULL, 0, 0, &raw_ptr, &raw_len) == ZENON_INVALID_ARG);

    zenon_pool_close(NULL);
    zenon_stmt_close(NULL);
    zenon_result_free(NULL);
    printf("zenon C ABI check passed\n");
}

static void check_ok(ZenonStatus st, const char *ctx) {
    if (st != ZENON_OK) {
        fprintf(stderr, "%s failed (status=%d): %s\n", ctx, (int)st, zenon_last_error());
        exit(1);
    }
}

static ZenonParam param_i64(int64_t v) {
    ZenonParam p;
    memset(&p, 0, sizeof(p));
    p.tag = ZENON_COL_INT64;
    p.i64_val = v;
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
    if (ns_name == NULL || ns_name[0] == '\0') {
        ns_name = "default";
    }
    const char *user = getenv("ZENON_USER");
    if (user == NULL || user[0] == '\0') {
        user = "zenon";
    }

    ZenonConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.addr = addr;
    cfg.ns_name = ns_name;
    cfg.user = user;
    cfg.password = getenv("ZENON_PASSWORD");
    cfg.tls_ca_pem = getenv("ZENON_CA_PEM");
    cfg.tls_cert_pem = getenv("ZENON_CERT_PEM");
    cfg.tls_key_pem = getenv("ZENON_KEY_PEM");
    cfg.server_name = getenv("ZENON_SERVER_NAME");
    cfg.max_conns = 4;

    ZenonPool *pool = NULL;
    check_ok(zenon_pool_connect(&cfg, &pool), "zenon_pool_connect");
    check_ok(zenon_pool_ping(pool), "zenon_pool_ping");

    ZenonResult *res = NULL;
    check_ok(
        zenon_query(pool, "CREATE TABLE IF NOT EXISTS sdk_c_test (id INT PRIMARY KEY, name TEXT)", &res),
        "CREATE TABLE"
    );
    zenon_result_free(res);

    ZenonStmt *ins = NULL;
    check_ok(
        zenon_prepare(pool, "INSERT INTO sdk_c_test (id, name) VALUES ($1, $2)", &ins),
        "zenon_prepare"
    );

    ZenonParam ins_params[2] = { param_i64(1), param_text("alpha") };
    check_ok(zenon_exec_prepared(pool, ins, ins_params, 2, &res), "zenon_exec_prepared");
    zenon_result_free(res);

    check_ok(zenon_query(pool, "SELECT id, name FROM sdk_c_test WHERE id = 1", &res), "SELECT");
    assert(zenon_result_row_count(res) >= 1);
    assert(zenon_result_col_count(res) == 2);
    assert(zenon_result_col_name(res, 0) != NULL);

    int64_t got_id = 0;
    check_ok(zenon_result_get_i64(res, 0, 0, &got_id), "get_i64");
    assert(got_id == 1);

    const uint8_t *name_ptr = NULL;
    size_t name_len = 0;
    check_ok(zenon_result_get_bytes(res, 0, 1, &name_ptr, &name_len), "get_bytes");
    assert(name_len == 5 && memcmp(name_ptr, "alpha", 5) == 0);

    assert(zenon_result_chunk_count(res) >= 1);
    const uint8_t *chunk_ptr = NULL;
    size_t chunk_len = 0;
    uint8_t is_columnar = 0;
    check_ok(zenon_result_chunk_raw(res, 0, &chunk_ptr, &chunk_len, &is_columnar), "chunk_raw");
    assert(chunk_ptr != NULL && chunk_len >= 7);
    zenon_result_free(res);

    ZenonTx *tx_rb = NULL;
    check_ok(zenon_tx_begin(pool, &tx_rb), "zenon_tx_begin(rollback)");
    ZenonParam rb_params[2] = { param_i64(2), param_text("rolled_back") };
    check_ok(zenon_tx_exec_prepared(tx_rb, ins, rb_params, 2, &res), "tx_exec_prepared(rb)");
    zenon_result_free(res);
    check_ok(zenon_tx_rollback(tx_rb), "zenon_tx_rollback");

    ZenonTx *tx_cm = NULL;
    check_ok(zenon_tx_begin(pool, &tx_cm), "zenon_tx_begin(commit)");
    ZenonParam cm_params[2] = { param_i64(3), param_text("committed") };
    check_ok(zenon_tx_exec_prepared(tx_cm, ins, cm_params, 2, &res), "tx_exec_prepared(cm)");
    zenon_result_free(res);
    check_ok(zenon_tx_commit(tx_cm), "zenon_tx_commit");

    zenon_stmt_close(ins);
    zenon_pool_close(pool);
    printf("zenon C integration test passed\n");
    return 0;
}
