#ifndef ZENON_H
#define ZENON_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum ZenonStatus {
    ZENON_OK = 0,
    ZENON_INVALID_ARG = 1,
    ZENON_IO = 2,
    ZENON_AUTH_FAILED = 3,
    ZENON_PERMISSION_DENIED = 4,
    ZENON_NOT_FOUND = 5,
    ZENON_CORRUPTION = 6,
    ZENON_INTERNAL = 7
} ZenonStatus;

typedef enum ZenonColType {
    ZENON_COL_NULL = 0,
    ZENON_COL_BOOL = 1,
    ZENON_COL_INT64 = 2,
    ZENON_COL_FLOAT64 = 3,
    ZENON_COL_TEXT = 4,
    ZENON_COL_BYTES = 5,
    ZENON_COL_TIMESTAMP = 6,
    ZENON_COL_UUID = 7,
    ZENON_COL_ULID = 8
} ZenonColType;

#define ZENON_TYPE_UUID ZENON_COL_UUID
#define ZENON_TYPE_ULID ZENON_COL_ULID

typedef struct ZenonConfig {
    const char *addr;
    const char *ns_name;
    const char *user;
    const char *password;
    const char *tls_ca_pem;
    const char *tls_cert_pem;
    const char *tls_key_pem;
    const char *server_name;
    uint32_t max_conns;
} ZenonConfig;

typedef struct ZenonParam {
    uint8_t tag;
    uint8_t _pad[7];
    int64_t i64_val;
    double f64_val;
    const uint8_t *bytes_ptr;
    size_t bytes_len;
} ZenonParam;

typedef struct ZenonPool ZenonPool;
typedef struct ZenonStmt ZenonStmt;
typedef struct ZenonTx ZenonTx;
typedef struct ZenonResult ZenonResult;

const char *zenon_sdk_version(void);
const char *zenon_last_error(void);

ZenonStatus zenon_pool_connect(const ZenonConfig *cfg, ZenonPool **out_pool);
void zenon_pool_close(ZenonPool *pool);
ZenonStatus zenon_pool_ping(ZenonPool *pool);

ZenonStatus zenon_query(ZenonPool *pool, const char *sql, ZenonResult **out_res);
ZenonStatus zenon_query_params(
    ZenonPool *pool,
    const char *sql,
    const ZenonParam *params,
    size_t param_count,
    ZenonResult **out_res
);
ZenonStatus zenon_prepare(ZenonPool *pool, const char *sql, ZenonStmt **out_stmt);
void zenon_stmt_close(ZenonStmt *stmt);
ZenonStatus zenon_exec_prepared(
    ZenonPool *pool,
    const ZenonStmt *stmt,
    const ZenonParam *params,
    size_t param_count,
    ZenonResult **out_res
);

ZenonStatus zenon_tx_begin(ZenonPool *pool, ZenonTx **out_tx);
ZenonStatus zenon_tx_query(ZenonTx *tx, const char *sql, ZenonResult **out_res);
ZenonStatus zenon_tx_query_params(
    ZenonTx *tx,
    const char *sql,
    const ZenonParam *params,
    size_t param_count,
    ZenonResult **out_res
);
ZenonStatus zenon_tx_exec_prepared(
    ZenonTx *tx,
    const ZenonStmt *stmt,
    const ZenonParam *params,
    size_t param_count,
    ZenonResult **out_res
);
ZenonStatus zenon_tx_commit(ZenonTx *tx);
ZenonStatus zenon_tx_rollback(ZenonTx *tx);

size_t zenon_result_chunk_count(const ZenonResult *res);
ZenonStatus zenon_result_chunk_raw(
    const ZenonResult *res,
    size_t chunk_idx,
    const uint8_t **out_ptr,
    size_t *out_len,
    uint8_t *out_is_columnar
);

uint64_t zenon_result_rows_affected(const ZenonResult *res);
size_t zenon_result_row_count(const ZenonResult *res);
size_t zenon_result_col_count(const ZenonResult *res);
const char *zenon_result_col_name(const ZenonResult *res, size_t col_idx);
uint8_t zenon_result_col_type(const ZenonResult *res, size_t col_idx);
int32_t zenon_result_is_null(const ZenonResult *res, size_t row_idx, size_t col_idx);

ZenonStatus zenon_result_get_i64(
    const ZenonResult *res,
    size_t row_idx,
    size_t col_idx,
    int64_t *out_val
);
ZenonStatus zenon_result_get_f64(
    const ZenonResult *res,
    size_t row_idx,
    size_t col_idx,
    double *out_val
);
ZenonStatus zenon_result_get_bool(
    const ZenonResult *res,
    size_t row_idx,
    size_t col_idx,
    uint8_t *out_val
);
ZenonStatus zenon_result_get_bytes(
    const ZenonResult *res,
    size_t row_idx,
    size_t col_idx,
    const uint8_t **out_ptr,
    size_t *out_len
);
void zenon_result_free(ZenonResult *res);

#ifdef __cplusplus
}
#endif

#endif
