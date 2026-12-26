#define NAPI_VERSION 8
#include <node_api.h>
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "zenon.h"

typedef struct {
    ZenonPool *ptr;
} PoolBox;

typedef struct {
    ZenonStmt *ptr;
} StmtBox;

typedef struct {
    ZenonTx *ptr;
} TxBox;

typedef struct {
    ZenonResult *ptr;
} ResultBox;

static void pool_finalize(napi_env env, void *data, void *hint) {
    (void)env;
    (void)hint;
    PoolBox *box = (PoolBox *)data;
    if (box != NULL) {
        if (box->ptr != NULL) {
            zenon_pool_close(box->ptr);
            box->ptr = NULL;
        }
        free(box);
    }
}

static void stmt_finalize(napi_env env, void *data, void *hint) {
    (void)env;
    (void)hint;
    StmtBox *box = (StmtBox *)data;
    if (box != NULL) {
        if (box->ptr != NULL) {
            zenon_stmt_close(box->ptr);
            box->ptr = NULL;
        }
        free(box);
    }
}

static void tx_finalize(napi_env env, void *data, void *hint) {
    (void)env;
    (void)hint;
    TxBox *box = (TxBox *)data;
    if (box != NULL) {
        if (box->ptr != NULL) {
            zenon_tx_rollback(box->ptr);
            box->ptr = NULL;
        }
        free(box);
    }
}

static void result_finalize(napi_env env, void *data, void *hint) {
    (void)env;
    (void)hint;
    ResultBox *box = (ResultBox *)data;
    if (box != NULL) {
        if (box->ptr != NULL) {
            zenon_result_free(box->ptr);
            box->ptr = NULL;
        }
        free(box);
    }
}

static void throw_zenon_status(napi_env env, ZenonStatus status, const char *fallback) {
    const char *msg = zenon_last_error();
    if (msg == NULL || msg[0] == '\0') {
        msg = fallback != NULL ? fallback : "zenon error";
    }
    napi_value msg_val;
    napi_value err_obj;
    napi_value code_val;
    if (napi_create_string_utf8(env, msg, NAPI_AUTO_LENGTH, &msg_val) != napi_ok) {
        napi_throw_error(env, NULL, msg);
        return;
    }
    if (napi_create_error(env, NULL, msg_val, &err_obj) != napi_ok) {
        napi_throw_error(env, NULL, msg);
        return;
    }
    if (napi_create_int32(env, (int32_t)status, &code_val) == napi_ok) {
        napi_set_named_property(env, err_obj, "status", code_val);
    }
    napi_throw(env, err_obj);
}

static char *dup_utf8_prop(napi_env env, napi_value obj, const char *name, int *out_ok) {
    bool has = false;
    *out_ok = 1;
    if (napi_has_named_property(env, obj, name, &has) != napi_ok || !has) {
        return NULL;
    }
    napi_value val;
    if (napi_get_named_property(env, obj, name, &val) != napi_ok) {
        *out_ok = 0;
        return NULL;
    }
    napi_valuetype t;
    if (napi_typeof(env, val, &t) != napi_ok) {
        *out_ok = 0;
        return NULL;
    }
    if (t == napi_null || t == napi_undefined) {
        return NULL;
    }
    if (t != napi_string) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "config string field must be a string");
        *out_ok = 0;
        return NULL;
    }
    size_t len = 0;
    if (napi_get_value_string_utf8(env, val, NULL, 0, &len) != napi_ok) {
        *out_ok = 0;
        return NULL;
    }
    char *buf = (char *)malloc(len + 1);
    if (buf == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        *out_ok = 0;
        return NULL;
    }
    if (napi_get_value_string_utf8(env, val, buf, len + 1, &len) != napi_ok) {
        free(buf);
        *out_ok = 0;
        return NULL;
    }
    return buf;
}

static char *dup_utf8_val(napi_env env, napi_value val, size_t *out_len) {
    size_t len = 0;
    if (napi_get_value_string_utf8(env, val, NULL, 0, &len) != napi_ok) {
        return NULL;
    }
    char *buf = (char *)malloc(len + 1);
    if (buf == NULL) {
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    if (napi_get_value_string_utf8(env, val, buf, len + 1, &len) != napi_ok) {
        free(buf);
        return NULL;
    }
    if (out_len != NULL) {
        *out_len = len;
    }
    return buf;
}

static void *get_external_box(napi_env env, napi_value val, const char *err_msg) {
    napi_valuetype t;
    if (napi_typeof(env, val, &t) != napi_ok || t != napi_external) {
        throw_zenon_status(env, ZENON_INVALID_ARG, err_msg);
        return NULL;
    }
    void *data = NULL;
    if (napi_get_value_external(env, val, &data) != napi_ok || data == NULL) {
        throw_zenon_status(env, ZENON_INVALID_ARG, err_msg);
        return NULL;
    }
    return data;
}

static napi_value wrap_result(napi_env env, ZenonResult *res) {
    ResultBox *box = (ResultBox *)malloc(sizeof(ResultBox));
    if (box == NULL) {
        zenon_result_free(res);
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    box->ptr = res;
    napi_value out;
    if (napi_create_external(env, box, result_finalize, NULL, &out) != napi_ok) {
        zenon_result_free(res);
        free(box);
        return NULL;
    }
    return out;
}

static int decode_bytes_or_string(
    napi_env env,
    napi_value val,
    const uint8_t **out_ptr,
    size_t *out_len,
    char **alloc_slot
) {
    bool is_buf = false;
    if (napi_is_buffer(env, val, &is_buf) == napi_ok && is_buf) {
        void *data = NULL;
        size_t len = 0;
        if (napi_get_buffer_info(env, val, &data, &len) != napi_ok) {
            return 0;
        }
        *out_ptr = (const uint8_t *)data;
        *out_len = len;
        return 1;
    }
    bool is_ta = false;
    if (napi_is_typedarray(env, val, &is_ta) == napi_ok && is_ta) {
        napi_typedarray_type ta_type;
        size_t len = 0;
        void *data = NULL;
        napi_value ab;
        size_t offset = 0;
        if (napi_get_typedarray_info(env, val, &ta_type, &len, &data, &ab, &offset) != napi_ok) {
            return 0;
        }
        if (ta_type != napi_uint8_array) {
            throw_zenon_status(env, ZENON_INVALID_ARG, "typed array parameter must be Uint8Array");
            return 0;
        }
        *out_ptr = (const uint8_t *)data;
        *out_len = len;
        return 1;
    }
    napi_valuetype t;
    if (napi_typeof(env, val, &t) == napi_ok && t == napi_string) {
        size_t len = 0;
        char *s = dup_utf8_val(env, val, &len);
        if (s == NULL) {
            return 0;
        }
        *alloc_slot = s;
        *out_ptr = (const uint8_t *)s;
        *out_len = len;
        return 1;
    }
    throw_zenon_status(env, ZENON_INVALID_ARG, "expected string, Buffer, or Uint8Array");
    return 0;
}

static int decode_int64_val(napi_env env, napi_value val, int64_t *out) {
    napi_valuetype t;
    if (napi_typeof(env, val, &t) != napi_ok) {
        return 0;
    }
    if (t == napi_bigint) {
        bool lossless = false;
        if (napi_get_value_bigint_int64(env, val, out, &lossless) != napi_ok) {
            return 0;
        }
        return 1;
    }
    if (t == napi_number) {
        return napi_get_value_int64(env, val, out) == napi_ok;
    }
    if (t == napi_boolean) {
        bool b = false;
        if (napi_get_value_bool(env, val, &b) != napi_ok) {
            return 0;
        }
        *out = b ? 1 : 0;
        return 1;
    }
    throw_zenon_status(env, ZENON_INVALID_ARG, "expected integer, bigint, or boolean");
    return 0;
}

static int decode_params_array(
    napi_env env,
    napi_value arr,
    ZenonParam **out_params,
    char ***out_allocs,
    size_t *out_count
) {
    *out_params = NULL;
    *out_allocs = NULL;
    *out_count = 0;

    napi_valuetype t;
    if (napi_typeof(env, arr, &t) != napi_ok || t == napi_null || t == napi_undefined) {
        return 1;
    }
    bool is_arr = false;
    if (napi_is_array(env, arr, &is_arr) != napi_ok || !is_arr) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "params must be an array");
        return 0;
    }
    uint32_t count = 0;
    if (napi_get_array_length(env, arr, &count) != napi_ok) {
        return 0;
    }
    if (count == 0) {
        return 1;
    }

    ZenonParam *params = (ZenonParam *)calloc(count, sizeof(ZenonParam));
    char **allocs = (char **)calloc(count, sizeof(char *));
    if (params == NULL || allocs == NULL) {
        free(params);
        free(allocs);
        napi_throw_error(env, NULL, "out of memory");
        return 0;
    }

    for (uint32_t i = 0; i < count; i++) {
        napi_value elem;
        if (napi_get_element(env, arr, i, &elem) != napi_ok) {
            goto fail;
        }
        napi_valuetype et;
        if (napi_typeof(env, elem, &et) != napi_ok) {
            goto fail;
        }
        if (et == napi_null || et == napi_undefined) {
            params[i].tag = ZENON_COL_NULL;
            continue;
        }
        if (et == napi_boolean) {
            bool b = false;
            if (napi_get_value_bool(env, elem, &b) != napi_ok) {
                goto fail;
            }
            params[i].tag = ZENON_COL_BOOL;
            params[i].i64_val = b ? 1 : 0;
            continue;
        }
        if (et == napi_bigint) {
            int64_t iv = 0;
            bool lossless = false;
            if (napi_get_value_bigint_int64(env, elem, &iv, &lossless) != napi_ok) {
                goto fail;
            }
            params[i].tag = ZENON_COL_INT64;
            params[i].i64_val = iv;
            continue;
        }
        if (et == napi_number) {
            double dv = 0.0;
            if (napi_get_value_double(env, elem, &dv) != napi_ok) {
                goto fail;
            }
            if (isfinite(dv) && floor(dv) == dv && dv >= -9007199254740991.0 && dv <= 9007199254740991.0) {
                params[i].tag = ZENON_COL_INT64;
                params[i].i64_val = (int64_t)dv;
            } else {
                params[i].tag = ZENON_COL_FLOAT64;
                params[i].f64_val = dv;
            }
            continue;
        }
        if (et == napi_string) {
            size_t len = 0;
            char *s = dup_utf8_val(env, elem, &len);
            if (s == NULL) {
                goto fail;
            }
            allocs[i] = s;
            params[i].tag = ZENON_COL_TEXT;
            params[i].bytes_ptr = (const uint8_t *)s;
            params[i].bytes_len = len;
            continue;
        }
        if (et == napi_object) {
            bool is_buf = false;
            bool is_ta = false;
            if ((napi_is_buffer(env, elem, &is_buf) == napi_ok && is_buf) ||
                (napi_is_typedarray(env, elem, &is_ta) == napi_ok && is_ta)) {
                const uint8_t *bp = NULL;
                size_t bl = 0;
                if (!decode_bytes_or_string(env, elem, &bp, &bl, &allocs[i])) {
                    goto fail;
                }
                params[i].tag = ZENON_COL_BYTES;
                params[i].bytes_ptr = bp;
                params[i].bytes_len = bl;
                continue;
            }

            napi_value key_tag;
            bool has_tag = false;
            if (napi_create_string_utf8(env, "tag", 3, &key_tag) != napi_ok ||
                napi_has_own_property(env, elem, key_tag, &has_tag) != napi_ok) {
                goto fail;
            }
            if (has_tag) {
                napi_value tag_val;
                uint32_t tag_u32 = 0;
                if (napi_get_named_property(env, elem, "tag", &tag_val) != napi_ok ||
                    napi_get_value_uint32(env, tag_val, &tag_u32) != napi_ok) {
                    throw_zenon_status(env, ZENON_INVALID_ARG, "param tag must be a uint8 number");
                    goto fail;
                }
                params[i].tag = (uint8_t)tag_u32;
                if (tag_u32 == ZENON_COL_BOOL || tag_u32 == ZENON_COL_INT64 || tag_u32 == ZENON_COL_TIMESTAMP) {
                    napi_value iv_val;
                    if (napi_get_named_property(env, elem, "i64", &iv_val) != napi_ok ||
                        !decode_int64_val(env, iv_val, &params[i].i64_val)) {
                        goto fail;
                    }
                } else if (tag_u32 == ZENON_COL_FLOAT64) {
                    napi_value fv_val;
                    if (napi_get_named_property(env, elem, "f64", &fv_val) != napi_ok ||
                        napi_get_value_double(env, fv_val, &params[i].f64_val) != napi_ok) {
                        throw_zenon_status(env, ZENON_INVALID_ARG, "param f64 must be a number");
                        goto fail;
                    }
                } else if (tag_u32 == ZENON_COL_TEXT || tag_u32 == ZENON_COL_BYTES ||
                           tag_u32 == ZENON_COL_UUID || tag_u32 == ZENON_COL_ULID) {
                    napi_value b_val;
                    if (napi_get_named_property(env, elem, "bytes", &b_val) != napi_ok ||
                        !decode_bytes_or_string(env, b_val, &params[i].bytes_ptr, &params[i].bytes_len, &allocs[i])) {
                        goto fail;
                    }
                }
                continue;
            }

            napi_value key_type;
            bool has_type = false;
            if (napi_create_string_utf8(env, "type", 4, &key_type) != napi_ok ||
                napi_has_own_property(env, elem, key_type, &has_type) != napi_ok) {
                goto fail;
            }
            if (has_type) {
                napi_value type_val;
                napi_value value_val;
                char type_buf[32];
                size_t type_len = 0;
                if (napi_get_named_property(env, elem, "type", &type_val) != napi_ok ||
                    napi_get_value_string_utf8(env, type_val, type_buf, sizeof(type_buf), &type_len) != napi_ok ||
                    napi_get_named_property(env, elem, "value", &value_val) != napi_ok) {
                    throw_zenon_status(env, ZENON_INVALID_ARG, "typed param requires { type, value }");
                    goto fail;
                }
                if (strcmp(type_buf, "uuid") == 0) {
                    params[i].tag = ZENON_COL_UUID;
                    if (!decode_bytes_or_string(env, value_val, &params[i].bytes_ptr, &params[i].bytes_len, &allocs[i])) {
                        goto fail;
                    }
                    continue;
                }
                if (strcmp(type_buf, "ulid") == 0) {
                    params[i].tag = ZENON_COL_ULID;
                    if (!decode_bytes_or_string(env, value_val, &params[i].bytes_ptr, &params[i].bytes_len, &allocs[i])) {
                        goto fail;
                    }
                    continue;
                }
                if (strcmp(type_buf, "timestamp") == 0) {
                    params[i].tag = ZENON_COL_TIMESTAMP;
                    if (!decode_int64_val(env, value_val, &params[i].i64_val)) {
                        goto fail;
                    }
                    continue;
                }
                throw_zenon_status(env, ZENON_INVALID_ARG, "unsupported param type");
                goto fail;
            }
        }
        throw_zenon_status(env, ZENON_INVALID_ARG, "unsupported parameter value");
        goto fail;
    }

    *out_params = params;
    *out_allocs = allocs;
    *out_count = count;
    return 1;

fail:
    for (uint32_t i = 0; i < count; i++) {
        free(allocs[i]);
    }
    free(allocs);
    free(params);
    return 0;
}

static void free_params(ZenonParam *params, char **allocs, size_t count) {
    if (allocs != NULL) {
        for (size_t i = 0; i < count; i++) {
            free(allocs[i]);
        }
        free(allocs);
    }
    free(params);
}

static napi_value fn_sdk_version(napi_env env, napi_callback_info info) {
    (void)info;
    const char *ver = zenon_sdk_version();
    napi_value out;
    if (napi_create_string_utf8(env, ver != NULL ? ver : "", NAPI_AUTO_LENGTH, &out) != napi_ok) {
        return NULL;
    }
    return out;
}

static napi_value fn_pool_connect(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "poolConnect requires a config object");
        return NULL;
    }
    napi_valuetype t;
    if (napi_typeof(env, argv[0], &t) != napi_ok || t == napi_null || t == napi_undefined) {
        ZenonPool *pool = NULL;
        ZenonStatus st = zenon_pool_connect(NULL, &pool);
        throw_zenon_status(env, st, "cfg must not be null");
        return NULL;
    }
    if (t != napi_object) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "cfg must be an object");
        return NULL;
    }

    int ok = 1;
    char *addr = NULL, *ns_name = NULL, *user = NULL, *password = NULL, *producer_id = NULL;
    char *tls_ca_pem = NULL, *tls_cert_pem = NULL, *tls_key_pem = NULL, *server_name = NULL;
    uint32_t max_conns = 0;
    bool has_mc = false;
    ZenonConfig cfg;
    ZenonPool *pool = NULL;
    ZenonStatus st = ZENON_INVALID_ARG;

    addr = dup_utf8_prop(env, argv[0], "addr", &ok); if (!ok) goto cleanup;
    ns_name = dup_utf8_prop(env, argv[0], "nsName", &ok); if (!ok) goto cleanup;
    if (ns_name == NULL) {
        ns_name = dup_utf8_prop(env, argv[0], "ns_name", &ok); if (!ok) goto cleanup;
    }
    user = dup_utf8_prop(env, argv[0], "user", &ok); if (!ok) goto cleanup;
    password = dup_utf8_prop(env, argv[0], "password", &ok); if (!ok) goto cleanup;
    producer_id = dup_utf8_prop(env, argv[0], "producerId", &ok); if (!ok) goto cleanup;
    if (producer_id == NULL) {
        producer_id = dup_utf8_prop(env, argv[0], "producer_id", &ok); if (!ok) goto cleanup;
    }
    tls_ca_pem = dup_utf8_prop(env, argv[0], "tlsCaPem", &ok); if (!ok) goto cleanup;
    if (tls_ca_pem == NULL) {
        tls_ca_pem = dup_utf8_prop(env, argv[0], "tls_ca_pem", &ok); if (!ok) goto cleanup;
    }
    tls_cert_pem = dup_utf8_prop(env, argv[0], "tlsCertPem", &ok); if (!ok) goto cleanup;
    if (tls_cert_pem == NULL) {
        tls_cert_pem = dup_utf8_prop(env, argv[0], "tls_cert_pem", &ok); if (!ok) goto cleanup;
    }
    tls_key_pem = dup_utf8_prop(env, argv[0], "tlsKeyPem", &ok); if (!ok) goto cleanup;
    if (tls_key_pem == NULL) {
        tls_key_pem = dup_utf8_prop(env, argv[0], "tls_key_pem", &ok); if (!ok) goto cleanup;
    }
    server_name = dup_utf8_prop(env, argv[0], "serverName", &ok); if (!ok) goto cleanup;
    if (server_name == NULL) {
        server_name = dup_utf8_prop(env, argv[0], "server_name", &ok); if (!ok) goto cleanup;
    }

    if (napi_has_named_property(env, argv[0], "maxConns", &has_mc) == napi_ok && has_mc) {
        napi_value mc;
        if (napi_get_named_property(env, argv[0], "maxConns", &mc) == napi_ok) {
            napi_valuetype mct;
            if (napi_typeof(env, mc, &mct) == napi_ok && mct == napi_number) {
                napi_get_value_uint32(env, mc, &max_conns);
            }
        }
    } else if (napi_has_named_property(env, argv[0], "max_conns", &has_mc) == napi_ok && has_mc) {
        napi_value mc;
        if (napi_get_named_property(env, argv[0], "max_conns", &mc) == napi_ok) {
            napi_valuetype mct;
            if (napi_typeof(env, mc, &mct) == napi_ok && mct == napi_number) {
                napi_get_value_uint32(env, mc, &max_conns);
            }
        }
    }

    memset(&cfg, 0, sizeof(cfg));
    cfg.addr = addr;
    cfg.ns_name = ns_name;
    cfg.user = user;
    cfg.password = password;
    cfg.producer_id = producer_id;
    cfg.tls_ca_pem = tls_ca_pem;
    cfg.tls_cert_pem = tls_cert_pem;
    cfg.tls_key_pem = tls_key_pem;
    cfg.server_name = server_name;
    cfg.max_conns = max_conns;

    st = zenon_pool_connect(&cfg, &pool);

cleanup:
    free(addr);
    free(ns_name);
    free(user);
    free(password);
    free(producer_id);
    free(tls_ca_pem);
    free(tls_cert_pem);
    free(tls_key_pem);
    free(server_name);

    if (!ok) {
        return NULL;
    }
    if (st != ZENON_OK) {
        throw_zenon_status(env, st, "zenon_pool_connect failed");
        return NULL;
    }
    PoolBox *box = (PoolBox *)malloc(sizeof(PoolBox));
    if (box == NULL) {
        zenon_pool_close(pool);
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    box->ptr = pool;
    napi_value out;
    if (napi_create_external(env, box, pool_finalize, NULL, &out) != napi_ok) {
        zenon_pool_close(pool);
        free(box);
        return NULL;
    }
    return out;
}

static napi_value fn_pool_close(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        return NULL;
    }
    PoolBox *box = (PoolBox *)get_external_box(env, argv[0], "invalid pool handle");
    if (box == NULL) {
        return NULL;
    }
    if (box->ptr != NULL) {
        zenon_pool_close(box->ptr);
        box->ptr = NULL;
    }
    return NULL;
}

static napi_value fn_pool_ping(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "poolPing requires pool");
        return NULL;
    }
    PoolBox *box = (PoolBox *)get_external_box(env, argv[0], "invalid pool handle");
    if (box == NULL) {
        return NULL;
    }
    ZenonStatus st = zenon_pool_ping(box->ptr);
    if (st != ZENON_OK) {
        throw_zenon_status(env, st, "zenon_pool_ping failed");
    }
    return NULL;
}

static napi_value fn_pool_query(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 2) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "poolQuery requires (pool, sql)");
        return NULL;
    }
    PoolBox *box = (PoolBox *)get_external_box(env, argv[0], "invalid pool handle");
    if (box == NULL) {
        return NULL;
    }
    char *sql = dup_utf8_val(env, argv[1], NULL);
    if (sql == NULL) {
        return NULL;
    }
    ZenonResult *res = NULL;
    ZenonStatus st = zenon_query(box->ptr, sql, &res);
    free(sql);
    if (st != ZENON_OK) {
        throw_zenon_status(env, st, "zenon_query failed");
        return NULL;
    }
    return wrap_result(env, res);
}

static napi_value fn_pool_query_params(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 2) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "poolQueryParams requires (pool, sql, params)");
        return NULL;
    }
    PoolBox *box = (PoolBox *)get_external_box(env, argv[0], "invalid pool handle");
    if (box == NULL) {
        return NULL;
    }
    char *sql = dup_utf8_val(env, argv[1], NULL);
    if (sql == NULL) {
        return NULL;
    }
    ZenonParam *params = NULL;
    char **allocs = NULL;
    size_t count = 0;
    if (argc >= 3 && !decode_params_array(env, argv[2], &params, &allocs, &count)) {
        free(sql);
        return NULL;
    }
    ZenonResult *res = NULL;
    ZenonStatus st = zenon_query_params(box->ptr, sql, params, count, &res);
    free_params(params, allocs, count);
    free(sql);
    if (st != ZENON_OK) {
        throw_zenon_status(env, st, "zenon_query_params failed");
        return NULL;
    }
    return wrap_result(env, res);
}

static napi_value fn_pool_prepare(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 2) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "poolPrepare requires (pool, sql)");
        return NULL;
    }
    PoolBox *box = (PoolBox *)get_external_box(env, argv[0], "invalid pool handle");
    if (box == NULL) {
        return NULL;
    }
    char *sql = dup_utf8_val(env, argv[1], NULL);
    if (sql == NULL) {
        return NULL;
    }
    ZenonStmt *stmt = NULL;
    ZenonStatus st = zenon_prepare(box->ptr, sql, &stmt);
    free(sql);
    if (st != ZENON_OK) {
        throw_zenon_status(env, st, "zenon_prepare failed");
        return NULL;
    }
    StmtBox *sbox = (StmtBox *)malloc(sizeof(StmtBox));
    if (sbox == NULL) {
        zenon_stmt_close(stmt);
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    sbox->ptr = stmt;
    napi_value out;
    if (napi_create_external(env, sbox, stmt_finalize, NULL, &out) != napi_ok) {
        zenon_stmt_close(stmt);
        free(sbox);
        return NULL;
    }
    return out;
}

static napi_value fn_stmt_close(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        return NULL;
    }
    StmtBox *box = (StmtBox *)get_external_box(env, argv[0], "invalid stmt handle");
    if (box == NULL) {
        return NULL;
    }
    if (box->ptr != NULL) {
        zenon_stmt_close(box->ptr);
        box->ptr = NULL;
    }
    return NULL;
}

static napi_value fn_stmt_exec(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 2) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "stmtExec requires (pool, stmt, params)");
        return NULL;
    }
    PoolBox *pbox = (PoolBox *)get_external_box(env, argv[0], "invalid pool handle");
    if (pbox == NULL) {
        return NULL;
    }
    StmtBox *sbox = (StmtBox *)get_external_box(env, argv[1], "invalid stmt handle");
    if (sbox == NULL) {
        return NULL;
    }
    ZenonParam *params = NULL;
    char **allocs = NULL;
    size_t count = 0;
    if (argc >= 3 && !decode_params_array(env, argv[2], &params, &allocs, &count)) {
        return NULL;
    }
    ZenonResult *res = NULL;
    ZenonStatus st = zenon_exec_prepared(pbox->ptr, sbox->ptr, params, count, &res);
    free_params(params, allocs, count);
    if (st != ZENON_OK) {
        throw_zenon_status(env, st, "zenon_exec_prepared failed");
        return NULL;
    }
    return wrap_result(env, res);
}

static napi_value fn_tx_begin(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "txBegin requires pool");
        return NULL;
    }
    PoolBox *pbox = (PoolBox *)get_external_box(env, argv[0], "invalid pool handle");
    if (pbox == NULL) {
        return NULL;
    }
    ZenonTx *tx = NULL;
    ZenonStatus st = zenon_tx_begin(pbox->ptr, &tx);
    if (st != ZENON_OK) {
        throw_zenon_status(env, st, "zenon_tx_begin failed");
        return NULL;
    }
    TxBox *tbox = (TxBox *)malloc(sizeof(TxBox));
    if (tbox == NULL) {
        zenon_tx_rollback(tx);
        napi_throw_error(env, NULL, "out of memory");
        return NULL;
    }
    tbox->ptr = tx;
    napi_value out;
    if (napi_create_external(env, tbox, tx_finalize, NULL, &out) != napi_ok) {
        zenon_tx_rollback(tx);
        free(tbox);
        return NULL;
    }
    return out;
}

static napi_value fn_tx_query(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 2) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "txQuery requires (tx, sql)");
        return NULL;
    }
    TxBox *tbox = (TxBox *)get_external_box(env, argv[0], "invalid tx handle");
    if (tbox == NULL) {
        return NULL;
    }
    char *sql = dup_utf8_val(env, argv[1], NULL);
    if (sql == NULL) {
        return NULL;
    }
    ZenonResult *res = NULL;
    ZenonStatus st = zenon_tx_query(tbox->ptr, sql, &res);
    free(sql);
    if (st != ZENON_OK) {
        throw_zenon_status(env, st, "zenon_tx_query failed");
        return NULL;
    }
    return wrap_result(env, res);
}

static napi_value fn_tx_query_params(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 2) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "txQueryParams requires (tx, sql, params)");
        return NULL;
    }
    TxBox *tbox = (TxBox *)get_external_box(env, argv[0], "invalid tx handle");
    if (tbox == NULL) {
        return NULL;
    }
    char *sql = dup_utf8_val(env, argv[1], NULL);
    if (sql == NULL) {
        return NULL;
    }
    ZenonParam *params = NULL;
    char **allocs = NULL;
    size_t count = 0;
    if (argc >= 3 && !decode_params_array(env, argv[2], &params, &allocs, &count)) {
        free(sql);
        return NULL;
    }
    ZenonResult *res = NULL;
    ZenonStatus st = zenon_tx_query_params(tbox->ptr, sql, params, count, &res);
    free_params(params, allocs, count);
    free(sql);
    if (st != ZENON_OK) {
        throw_zenon_status(env, st, "zenon_tx_query_params failed");
        return NULL;
    }
    return wrap_result(env, res);
}

static napi_value fn_tx_exec_prepared(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 2) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "txExecPrepared requires (tx, stmt, params)");
        return NULL;
    }
    TxBox *tbox = (TxBox *)get_external_box(env, argv[0], "invalid tx handle");
    if (tbox == NULL) {
        return NULL;
    }
    StmtBox *sbox = (StmtBox *)get_external_box(env, argv[1], "invalid stmt handle");
    if (sbox == NULL) {
        return NULL;
    }
    ZenonParam *params = NULL;
    char **allocs = NULL;
    size_t count = 0;
    if (argc >= 3 && !decode_params_array(env, argv[2], &params, &allocs, &count)) {
        return NULL;
    }
    ZenonResult *res = NULL;
    ZenonStatus st = zenon_tx_exec_prepared(tbox->ptr, sbox->ptr, params, count, &res);
    free_params(params, allocs, count);
    if (st != ZENON_OK) {
        throw_zenon_status(env, st, "zenon_tx_exec_prepared failed");
        return NULL;
    }
    return wrap_result(env, res);
}

static napi_value fn_tx_commit(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "txCommit requires tx");
        return NULL;
    }
    TxBox *tbox = (TxBox *)get_external_box(env, argv[0], "invalid tx handle");
    if (tbox == NULL) {
        return NULL;
    }
    ZenonTx *tx = tbox->ptr;
    tbox->ptr = NULL;
    ZenonStatus st = zenon_tx_commit(tx);
    if (st != ZENON_OK) {
        throw_zenon_status(env, st, "zenon_tx_commit failed");
    }
    return NULL;
}

static napi_value fn_tx_rollback(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "txRollback requires tx");
        return NULL;
    }
    TxBox *tbox = (TxBox *)get_external_box(env, argv[0], "invalid tx handle");
    if (tbox == NULL) {
        return NULL;
    }
    ZenonTx *tx = tbox->ptr;
    tbox->ptr = NULL;
    ZenonStatus st = zenon_tx_rollback(tx);
    if (st != ZENON_OK) {
        throw_zenon_status(env, st, "zenon_tx_rollback failed");
    }
    return NULL;
}

static napi_value fn_result_free(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        return NULL;
    }
    ResultBox *rbox = (ResultBox *)get_external_box(env, argv[0], "invalid result handle");
    if (rbox == NULL) {
        return NULL;
    }
    if (rbox->ptr != NULL) {
        zenon_result_free(rbox->ptr);
        rbox->ptr = NULL;
    }
    return NULL;
}

static napi_value fn_result_meta(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value argv[1];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 1) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "resultMeta requires result");
        return NULL;
    }
    ResultBox *rbox = (ResultBox *)get_external_box(env, argv[0], "invalid result handle");
    if (rbox == NULL) {
        return NULL;
    }
    ZenonResult *res = rbox->ptr;
    size_t row_count = zenon_result_row_count(res);
    size_t col_count = zenon_result_col_count(res);
    uint64_t rows_affected = zenon_result_rows_affected(res);
    size_t chunk_count = zenon_result_chunk_count(res);

    napi_value obj, v_rows, v_cols, v_aff, v_chunks, cols_arr;
    napi_create_object(env, &obj);
    napi_create_double(env, (double)row_count, &v_rows);
    napi_create_double(env, (double)col_count, &v_cols);
    napi_create_double(env, (double)rows_affected, &v_aff);
    napi_create_double(env, (double)chunk_count, &v_chunks);
    napi_create_array_with_length(env, col_count, &cols_arr);

    for (size_t i = 0; i < col_count; i++) {
        napi_value col_obj, v_name, v_type;
        const char *name = zenon_result_col_name(res, i);
        uint8_t col_type = zenon_result_col_type(res, i);
        napi_create_object(env, &col_obj);
        napi_create_string_utf8(env, name != NULL ? name : "", NAPI_AUTO_LENGTH, &v_name);
        napi_create_uint32(env, (uint32_t)col_type, &v_type);
        napi_set_named_property(env, col_obj, "name", v_name);
        napi_set_named_property(env, col_obj, "type", v_type);
        napi_set_element(env, cols_arr, (uint32_t)i, col_obj);
    }

    napi_set_named_property(env, obj, "rowCount", v_rows);
    napi_set_named_property(env, obj, "colCount", v_cols);
    napi_set_named_property(env, obj, "rowsAffected", v_aff);
    napi_set_named_property(env, obj, "chunkCount", v_chunks);
    napi_set_named_property(env, obj, "columns", cols_arr);
    return obj;
}

static napi_value fn_result_is_null(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 3) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "resultIsNull requires (res, row, col)");
        return NULL;
    }
    ResultBox *rbox = (ResultBox *)get_external_box(env, argv[0], "invalid result handle");
    if (rbox == NULL) {
        return NULL;
    }
    uint32_t row = 0, col = 0;
    if (napi_get_value_uint32(env, argv[1], &row) != napi_ok ||
        napi_get_value_uint32(env, argv[2], &col) != napi_ok) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "row and col must be unsigned integers");
        return NULL;
    }
    int32_t v = zenon_result_is_null(rbox->ptr, row, col);
    if (v < 0) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "invalid result cell index");
        return NULL;
    }
    napi_value out;
    napi_get_boolean(env, v == 1, &out);
    return out;
}

static napi_value fn_result_get_value(napi_env env, napi_callback_info info) {
    size_t argc = 3;
    napi_value argv[3];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 3) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "resultGetValue requires (res, row, col)");
        return NULL;
    }
    ResultBox *rbox = (ResultBox *)get_external_box(env, argv[0], "invalid result handle");
    if (rbox == NULL) {
        return NULL;
    }
    uint32_t row = 0, col = 0;
    if (napi_get_value_uint32(env, argv[1], &row) != napi_ok ||
        napi_get_value_uint32(env, argv[2], &col) != napi_ok) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "row and col must be unsigned integers");
        return NULL;
    }
    ZenonResult *res = rbox->ptr;
    int32_t is_null = zenon_result_is_null(res, row, col);
    if (is_null < 0) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "invalid result cell index");
        return NULL;
    }
    if (is_null == 1) {
        napi_value out;
        napi_get_null(env, &out);
        return out;
    }

    uint8_t col_type = zenon_result_col_type(res, col);
    napi_value out;
    switch (col_type) {
        case ZENON_COL_NULL:
            napi_get_null(env, &out);
            return out;
        case ZENON_COL_BOOL: {
            uint8_t bv = 0;
            ZenonStatus st = zenon_result_get_bool(res, row, col, &bv);
            if (st != ZENON_OK) {
                throw_zenon_status(env, st, "zenon_result_get_bool failed");
                return NULL;
            }
            napi_get_boolean(env, bv != 0, &out);
            return out;
        }
        case ZENON_COL_INT64:
        case ZENON_COL_TIMESTAMP: {
            int64_t iv = 0;
            ZenonStatus st = zenon_result_get_i64(res, row, col, &iv);
            if (st != ZENON_OK) {
                throw_zenon_status(env, st, "zenon_result_get_i64 failed");
                return NULL;
            }
            napi_create_bigint_int64(env, iv, &out);
            return out;
        }
        case ZENON_COL_FLOAT64: {
            double fv = 0.0;
            ZenonStatus st = zenon_result_get_f64(res, row, col, &fv);
            if (st != ZENON_OK) {
                throw_zenon_status(env, st, "zenon_result_get_f64 failed");
                return NULL;
            }
            napi_create_double(env, fv, &out);
            return out;
        }
        case ZENON_COL_TEXT:
        case ZENON_COL_UUID:
        case ZENON_COL_ULID: {
            const uint8_t *ptr = NULL;
            size_t len = 0;
            ZenonStatus st = zenon_result_get_bytes(res, row, col, &ptr, &len);
            if (st != ZENON_OK) {
                throw_zenon_status(env, st, "zenon_result_get_bytes failed");
                return NULL;
            }
            napi_create_string_utf8(env, ptr != NULL ? (const char *)ptr : "", len, &out);
            return out;
        }
        case ZENON_COL_BYTES: {
            const uint8_t *ptr = NULL;
            size_t len = 0;
            ZenonStatus st = zenon_result_get_bytes(res, row, col, &ptr, &len);
            if (st != ZENON_OK) {
                throw_zenon_status(env, st, "zenon_result_get_bytes failed");
                return NULL;
            }
            void *copy = NULL;
            napi_create_buffer_copy(env, len, len > 0 ? (const void *)ptr : (const void *)"", &copy, &out);
            return out;
        }
        default: {
            const uint8_t *ptr = NULL;
            size_t len = 0;
            ZenonStatus st = zenon_result_get_bytes(res, row, col, &ptr, &len);
            if (st != ZENON_OK) {
                throw_zenon_status(env, st, "zenon_result_get_bytes failed");
                return NULL;
            }
            void *copy = NULL;
            napi_create_buffer_copy(env, len, len > 0 ? (const void *)ptr : (const void *)"", &copy, &out);
            return out;
        }
    }
}

static napi_value fn_result_raw_chunk(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value argv[2];
    if (napi_get_cb_info(env, info, &argc, argv, NULL, NULL) != napi_ok || argc < 2) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "resultRawChunk requires (res, idx)");
        return NULL;
    }
    ResultBox *rbox = (ResultBox *)get_external_box(env, argv[0], "invalid result handle");
    if (rbox == NULL) {
        return NULL;
    }
    uint32_t idx = 0;
    if (napi_get_value_uint32(env, argv[1], &idx) != napi_ok) {
        throw_zenon_status(env, ZENON_INVALID_ARG, "chunk idx must be an unsigned integer");
        return NULL;
    }
    const uint8_t *ptr = NULL;
    size_t len = 0;
    uint8_t is_columnar = 0;
    ZenonStatus st = zenon_result_chunk_raw(rbox->ptr, idx, &ptr, &len, &is_columnar);
    if (st != ZENON_OK) {
        throw_zenon_status(env, st, "zenon_result_chunk_raw failed");
        return NULL;
    }
    napi_value obj, buf, v_col;
    void *copy = NULL;
    napi_create_object(env, &obj);
    napi_create_buffer_copy(env, len, len > 0 ? (const void *)ptr : (const void *)"", &copy, &buf);
    napi_get_boolean(env, is_columnar != 0, &v_col);
    napi_set_named_property(env, obj, "data", buf);
    napi_set_named_property(env, obj, "isColumnar", v_col);
    return obj;
}

static napi_value init(napi_env env, napi_value exports) {
    const napi_property_descriptor descs[] = {
        { "sdkVersion", NULL, fn_sdk_version, NULL, NULL, NULL, napi_default, NULL },
        { "poolConnect", NULL, fn_pool_connect, NULL, NULL, NULL, napi_default, NULL },
        { "poolClose", NULL, fn_pool_close, NULL, NULL, NULL, napi_default, NULL },
        { "poolPing", NULL, fn_pool_ping, NULL, NULL, NULL, napi_default, NULL },
        { "poolQuery", NULL, fn_pool_query, NULL, NULL, NULL, napi_default, NULL },
        { "poolQueryParams", NULL, fn_pool_query_params, NULL, NULL, NULL, napi_default, NULL },
        { "poolPrepare", NULL, fn_pool_prepare, NULL, NULL, NULL, napi_default, NULL },
        { "stmtClose", NULL, fn_stmt_close, NULL, NULL, NULL, napi_default, NULL },
        { "stmtExec", NULL, fn_stmt_exec, NULL, NULL, NULL, napi_default, NULL },
        { "txBegin", NULL, fn_tx_begin, NULL, NULL, NULL, napi_default, NULL },
        { "txQuery", NULL, fn_tx_query, NULL, NULL, NULL, napi_default, NULL },
        { "txQueryParams", NULL, fn_tx_query_params, NULL, NULL, NULL, napi_default, NULL },
        { "txExecPrepared", NULL, fn_tx_exec_prepared, NULL, NULL, NULL, napi_default, NULL },
        { "txCommit", NULL, fn_tx_commit, NULL, NULL, NULL, napi_default, NULL },
        { "txRollback", NULL, fn_tx_rollback, NULL, NULL, NULL, napi_default, NULL },
        { "resultFree", NULL, fn_result_free, NULL, NULL, NULL, napi_default, NULL },
        { "resultMeta", NULL, fn_result_meta, NULL, NULL, NULL, napi_default, NULL },
        { "resultGetValue", NULL, fn_result_get_value, NULL, NULL, NULL, napi_default, NULL },
        { "resultIsNull", NULL, fn_result_is_null, NULL, NULL, NULL, napi_default, NULL },
        { "resultRawChunk", NULL, fn_result_raw_chunk, NULL, NULL, NULL, napi_default, NULL },
    };
    napi_define_properties(env, exports, sizeof(descs) / sizeof(descs[0]), descs);
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init)
