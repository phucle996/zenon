#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "zenon.h"

static void throw_zenon(JNIEnv *env, ZenonStatus status, const char *fallback) {
    const char *msg = zenon_last_error();
    if (msg == NULL || msg[0] == '\0') {
        msg = fallback != NULL ? fallback : "zenon error";
    }
    jclass cls = (*env)->FindClass(env, "com/zenon/ZenonException");
    if (cls == NULL) {
        jclass rt = (*env)->FindClass(env, "java/lang/RuntimeException");
        if (rt != NULL) {
            (*env)->ThrowNew(env, rt, msg);
        }
        return;
    }
    jmethodID ctor = (*env)->GetMethodID(env, cls, "<init>", "(ILjava/lang/String;)V");
    if (ctor == NULL) {
        (*env)->DeleteLocalRef(env, cls);
        return;
    }
    jstring jmsg = (*env)->NewStringUTF(env, msg);
    jobject ex = (*env)->NewObject(env, cls, ctor, (jint)status, jmsg);
    if (ex != NULL) {
        (*env)->Throw(env, (jthrowable)ex);
        (*env)->DeleteLocalRef(env, ex);
    }
    if (jmsg != NULL) {
        (*env)->DeleteLocalRef(env, jmsg);
    }
    (*env)->DeleteLocalRef(env, cls);
}

static char *dup_jbytes_cstr(JNIEnv *env, jbyteArray arr, int *out_ok) {
    *out_ok = 1;
    if (arr == NULL) {
        return NULL;
    }
    jsize len = (*env)->GetArrayLength(env, arr);
    char *buf = (char *)malloc((size_t)len + 1);
    if (buf == NULL) {
        throw_zenon(env, ZENON_INTERNAL, "out of memory");
        *out_ok = 0;
        return NULL;
    }
    if (len > 0) {
        (*env)->GetByteArrayRegion(env, arr, 0, len, (jbyte *)buf);
    }
    buf[len] = '\0';
    return buf;
}

static int decode_params(
    JNIEnv *env,
    jbyteArray tags,
    jlongArray i64s,
    jdoubleArray f64s,
    jobjectArray bytes_arr,
    ZenonParam **out_params,
    jbyteArray **out_jarrays,
    jbyte ***out_ptrs,
    size_t *out_count
) {
    *out_params = NULL;
    *out_jarrays = NULL;
    *out_ptrs = NULL;
    *out_count = 0;

    if (tags == NULL) {
        return 1;
    }
    jsize count = (*env)->GetArrayLength(env, tags);
    if (count == 0) {
        return 1;
    }

    ZenonParam *params = (ZenonParam *)calloc((size_t)count, sizeof(ZenonParam));
    jbyteArray *jarrays = (jbyteArray *)calloc((size_t)count, sizeof(jbyteArray));
    jbyte **ptrs = (jbyte **)calloc((size_t)count, sizeof(jbyte *));
    jbyte *tag_buf = (jbyte *)malloc((size_t)count);
    jlong *i64_buf = (jlong *)malloc((size_t)count * sizeof(jlong));
    jdouble *f64_buf = (jdouble *)malloc((size_t)count * sizeof(jdouble));

    if (params == NULL || jarrays == NULL || ptrs == NULL ||
        tag_buf == NULL || i64_buf == NULL || f64_buf == NULL) {
        free(params);
        free(jarrays);
        free(ptrs);
        free(tag_buf);
        free(i64_buf);
        free(f64_buf);
        throw_zenon(env, ZENON_INTERNAL, "out of memory");
        return 0;
    }

    (*env)->GetByteArrayRegion(env, tags, 0, count, tag_buf);
    (*env)->GetLongArrayRegion(env, i64s, 0, count, i64_buf);
    (*env)->GetDoubleArrayRegion(env, f64s, 0, count, f64_buf);

    for (jsize i = 0; i < count; i++) {
        uint8_t tag = (uint8_t)tag_buf[i];
        params[i].tag = tag;
        params[i].i64_val = (int64_t)i64_buf[i];
        params[i].f64_val = (double)f64_buf[i];

        if (tag == ZENON_COL_TEXT || tag == ZENON_COL_BYTES ||
            tag == ZENON_COL_UUID || tag == ZENON_COL_ULID) {
            jbyteArray elem = (jbyteArray)(*env)->GetObjectArrayElement(env, bytes_arr, i);
            if (elem != NULL) {
                jsize blen = (*env)->GetArrayLength(env, elem);
                jbyte *bptr = (*env)->GetByteArrayElements(env, elem, NULL);
                if (bptr == NULL) {
                    (*env)->DeleteLocalRef(env, elem);
                    for (jsize j = 0; j < i; j++) {
                        if (jarrays[j] != NULL) {
                            (*env)->ReleaseByteArrayElements(env, jarrays[j], ptrs[j], JNI_ABORT);
                            (*env)->DeleteLocalRef(env, jarrays[j]);
                        }
                    }
                    free(params);
                    free(jarrays);
                    free(ptrs);
                    free(tag_buf);
                    free(i64_buf);
                    free(f64_buf);
                    throw_zenon(env, ZENON_INTERNAL, "failed to pin parameter bytes");
                    return 0;
                }
                jarrays[i] = elem;
                ptrs[i] = bptr;
                params[i].bytes_ptr = (const uint8_t *)bptr;
                params[i].bytes_len = (size_t)blen;
            }
        }
    }

    free(tag_buf);
    free(i64_buf);
    free(f64_buf);
    *out_params = params;
    *out_jarrays = jarrays;
    *out_ptrs = ptrs;
    *out_count = (size_t)count;
    return 1;
}

static void release_params(
    JNIEnv *env,
    ZenonParam *params,
    jbyteArray *jarrays,
    jbyte **ptrs,
    size_t count
) {
    if (jarrays != NULL && ptrs != NULL) {
        for (size_t i = 0; i < count; i++) {
            if (jarrays[i] != NULL) {
                (*env)->ReleaseByteArrayElements(env, jarrays[i], ptrs[i], JNI_ABORT);
                (*env)->DeleteLocalRef(env, jarrays[i]);
            }
        }
    }
    free(jarrays);
    free(ptrs);
    free(params);
}

JNIEXPORT jstring JNICALL
Java_com_zenon_ZenonNative_sdkVersion(JNIEnv *env, jclass cls) {
    (void)cls;
    const char *ver = zenon_sdk_version();
    return (*env)->NewStringUTF(env, ver != NULL ? ver : "");
}

JNIEXPORT jlong JNICALL
Java_com_zenon_ZenonNative_poolConnect(
    JNIEnv *env,
    jclass cls,
    jbyteArray j_addr,
    jbyteArray j_ns,
    jbyteArray j_user,
    jbyteArray j_password,
    jbyteArray j_producer_id,
    jbyteArray j_ca,
    jbyteArray j_cert,
    jbyteArray j_key,
    jbyteArray j_server_name,
    jint max_conns
) {
    (void)cls;
    int ok = 1;
    char *addr = NULL, *ns_name = NULL, *user = NULL, *password = NULL, *producer_id = NULL;
    char *ca = NULL, *cert = NULL, *key = NULL, *server_name = NULL;
    ZenonConfig cfg;
    ZenonPool *pool = NULL;
    ZenonStatus st = ZENON_INVALID_ARG;

    if (j_addr == NULL && j_ns == NULL && j_user == NULL) {
        st = zenon_pool_connect(NULL, &pool);
        throw_zenon(env, st, "cfg must not be null");
        return 0;
    }

    addr = dup_jbytes_cstr(env, j_addr, &ok); if (!ok) goto cleanup;
    ns_name = dup_jbytes_cstr(env, j_ns, &ok); if (!ok) goto cleanup;
    user = dup_jbytes_cstr(env, j_user, &ok); if (!ok) goto cleanup;
    password = dup_jbytes_cstr(env, j_password, &ok); if (!ok) goto cleanup;
    producer_id = dup_jbytes_cstr(env, j_producer_id, &ok); if (!ok) goto cleanup;
    ca = dup_jbytes_cstr(env, j_ca, &ok); if (!ok) goto cleanup;
    cert = dup_jbytes_cstr(env, j_cert, &ok); if (!ok) goto cleanup;
    key = dup_jbytes_cstr(env, j_key, &ok); if (!ok) goto cleanup;
    server_name = dup_jbytes_cstr(env, j_server_name, &ok); if (!ok) goto cleanup;

    memset(&cfg, 0, sizeof(cfg));
    cfg.addr = addr;
    cfg.ns_name = ns_name;
    cfg.user = user;
    cfg.password = password;
    cfg.producer_id = producer_id;
    cfg.tls_ca_pem = ca;
    cfg.tls_cert_pem = cert;
    cfg.tls_key_pem = key;
    cfg.server_name = server_name;
    cfg.max_conns = max_conns > 0 ? (uint32_t)max_conns : 0;

    st = zenon_pool_connect(&cfg, &pool);

cleanup:
    free(addr);
    free(ns_name);
    free(user);
    free(password);
    free(producer_id);
    free(ca);
    free(cert);
    free(key);
    free(server_name);

    if (!ok) {
        return 0;
    }
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_pool_connect failed");
        return 0;
    }
    return (jlong)(uintptr_t)pool;
}

JNIEXPORT void JNICALL
Java_com_zenon_ZenonNative_poolClose(JNIEnv *env, jclass cls, jlong handle) {
    (void)env;
    (void)cls;
    zenon_pool_close((ZenonPool *)(uintptr_t)handle);
}

JNIEXPORT void JNICALL
Java_com_zenon_ZenonNative_poolPing(JNIEnv *env, jclass cls, jlong handle) {
    (void)cls;
    ZenonStatus st = zenon_pool_ping((ZenonPool *)(uintptr_t)handle);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_pool_ping failed");
    }
}

JNIEXPORT jlong JNICALL
Java_com_zenon_ZenonNative_poolQuery(JNIEnv *env, jclass cls, jlong handle, jbyteArray j_sql) {
    (void)cls;
    int ok = 1;
    char *sql = dup_jbytes_cstr(env, j_sql, &ok);
    if (!ok) {
        return 0;
    }
    ZenonResult *res = NULL;
    ZenonStatus st = zenon_query((ZenonPool *)(uintptr_t)handle, sql, &res);
    free(sql);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_query failed");
        return 0;
    }
    return (jlong)(uintptr_t)res;
}

JNIEXPORT jlong JNICALL
Java_com_zenon_ZenonNative_poolQueryParams(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jbyteArray j_sql,
    jbyteArray tags,
    jlongArray i64s,
    jdoubleArray f64s,
    jobjectArray bytes_arr
) {
    (void)cls;
    int ok = 1;
    char *sql = dup_jbytes_cstr(env, j_sql, &ok);
    if (!ok) {
        return 0;
    }
    ZenonParam *params = NULL;
    jbyteArray *jarrays = NULL;
    jbyte **ptrs = NULL;
    size_t count = 0;
    if (!decode_params(env, tags, i64s, f64s, bytes_arr, &params, &jarrays, &ptrs, &count)) {
        free(sql);
        return 0;
    }
    ZenonResult *res = NULL;
    ZenonStatus st = zenon_query_params((ZenonPool *)(uintptr_t)handle, sql, params, count, &res);
    release_params(env, params, jarrays, ptrs, count);
    free(sql);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_query_params failed");
        return 0;
    }
    return (jlong)(uintptr_t)res;
}

JNIEXPORT jlong JNICALL
Java_com_zenon_ZenonNative_poolPrepare(JNIEnv *env, jclass cls, jlong handle, jbyteArray j_sql) {
    (void)cls;
    int ok = 1;
    char *sql = dup_jbytes_cstr(env, j_sql, &ok);
    if (!ok) {
        return 0;
    }
    ZenonStmt *stmt = NULL;
    ZenonStatus st = zenon_prepare((ZenonPool *)(uintptr_t)handle, sql, &stmt);
    free(sql);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_prepare failed");
        return 0;
    }
    return (jlong)(uintptr_t)stmt;
}

JNIEXPORT void JNICALL
Java_com_zenon_ZenonNative_stmtClose(JNIEnv *env, jclass cls, jlong handle) {
    (void)env;
    (void)cls;
    zenon_stmt_close((ZenonStmt *)(uintptr_t)handle);
}

JNIEXPORT jlong JNICALL
Java_com_zenon_ZenonNative_stmtExec(
    JNIEnv *env,
    jclass cls,
    jlong pool_handle,
    jlong stmt_handle,
    jbyteArray tags,
    jlongArray i64s,
    jdoubleArray f64s,
    jobjectArray bytes_arr
) {
    (void)cls;
    ZenonParam *params = NULL;
    jbyteArray *jarrays = NULL;
    jbyte **ptrs = NULL;
    size_t count = 0;
    if (!decode_params(env, tags, i64s, f64s, bytes_arr, &params, &jarrays, &ptrs, &count)) {
        return 0;
    }
    ZenonResult *res = NULL;
    ZenonStatus st = zenon_exec_prepared(
        (ZenonPool *)(uintptr_t)pool_handle,
        (const ZenonStmt *)(uintptr_t)stmt_handle,
        params,
        count,
        &res
    );
    release_params(env, params, jarrays, ptrs, count);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_exec_prepared failed");
        return 0;
    }
    return (jlong)(uintptr_t)res;
}

JNIEXPORT jlong JNICALL
Java_com_zenon_ZenonNative_txBegin(JNIEnv *env, jclass cls, jlong pool_handle) {
    (void)cls;
    ZenonTx *tx = NULL;
    ZenonStatus st = zenon_tx_begin((ZenonPool *)(uintptr_t)pool_handle, &tx);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_tx_begin failed");
        return 0;
    }
    return (jlong)(uintptr_t)tx;
}

JNIEXPORT jlong JNICALL
Java_com_zenon_ZenonNative_txQuery(JNIEnv *env, jclass cls, jlong tx_handle, jbyteArray j_sql) {
    (void)cls;
    int ok = 1;
    char *sql = dup_jbytes_cstr(env, j_sql, &ok);
    if (!ok) {
        return 0;
    }
    ZenonResult *res = NULL;
    ZenonStatus st = zenon_tx_query((ZenonTx *)(uintptr_t)tx_handle, sql, &res);
    free(sql);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_tx_query failed");
        return 0;
    }
    return (jlong)(uintptr_t)res;
}

JNIEXPORT jlong JNICALL
Java_com_zenon_ZenonNative_txQueryParams(
    JNIEnv *env,
    jclass cls,
    jlong tx_handle,
    jbyteArray j_sql,
    jbyteArray tags,
    jlongArray i64s,
    jdoubleArray f64s,
    jobjectArray bytes_arr
) {
    (void)cls;
    int ok = 1;
    char *sql = dup_jbytes_cstr(env, j_sql, &ok);
    if (!ok) {
        return 0;
    }
    ZenonParam *params = NULL;
    jbyteArray *jarrays = NULL;
    jbyte **ptrs = NULL;
    size_t count = 0;
    if (!decode_params(env, tags, i64s, f64s, bytes_arr, &params, &jarrays, &ptrs, &count)) {
        free(sql);
        return 0;
    }
    ZenonResult *res = NULL;
    ZenonStatus st = zenon_tx_query_params((ZenonTx *)(uintptr_t)tx_handle, sql, params, count, &res);
    release_params(env, params, jarrays, ptrs, count);
    free(sql);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_tx_query_params failed");
        return 0;
    }
    return (jlong)(uintptr_t)res;
}

JNIEXPORT jlong JNICALL
Java_com_zenon_ZenonNative_txExecPrepared(
    JNIEnv *env,
    jclass cls,
    jlong tx_handle,
    jlong stmt_handle,
    jbyteArray tags,
    jlongArray i64s,
    jdoubleArray f64s,
    jobjectArray bytes_arr
) {
    (void)cls;
    ZenonParam *params = NULL;
    jbyteArray *jarrays = NULL;
    jbyte **ptrs = NULL;
    size_t count = 0;
    if (!decode_params(env, tags, i64s, f64s, bytes_arr, &params, &jarrays, &ptrs, &count)) {
        return 0;
    }
    ZenonResult *res = NULL;
    ZenonStatus st = zenon_tx_exec_prepared(
        (ZenonTx *)(uintptr_t)tx_handle,
        (const ZenonStmt *)(uintptr_t)stmt_handle,
        params,
        count,
        &res
    );
    release_params(env, params, jarrays, ptrs, count);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_tx_exec_prepared failed");
        return 0;
    }
    return (jlong)(uintptr_t)res;
}

JNIEXPORT void JNICALL
Java_com_zenon_ZenonNative_txCommit(JNIEnv *env, jclass cls, jlong tx_handle) {
    (void)cls;
    ZenonStatus st = zenon_tx_commit((ZenonTx *)(uintptr_t)tx_handle);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_tx_commit failed");
    }
}

JNIEXPORT void JNICALL
Java_com_zenon_ZenonNative_txRollback(JNIEnv *env, jclass cls, jlong tx_handle) {
    (void)cls;
    ZenonStatus st = zenon_tx_rollback((ZenonTx *)(uintptr_t)tx_handle);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_tx_rollback failed");
    }
}

JNIEXPORT void JNICALL
Java_com_zenon_ZenonNative_resultFree(JNIEnv *env, jclass cls, jlong handle) {
    (void)env;
    (void)cls;
    zenon_result_free((ZenonResult *)(uintptr_t)handle);
}

JNIEXPORT jlong JNICALL
Java_com_zenon_ZenonNative_resultRowsAffected(JNIEnv *env, jclass cls, jlong handle) {
    (void)env;
    (void)cls;
    return (jlong)zenon_result_rows_affected((const ZenonResult *)(uintptr_t)handle);
}

JNIEXPORT jint JNICALL
Java_com_zenon_ZenonNative_resultRowCount(JNIEnv *env, jclass cls, jlong handle) {
    (void)env;
    (void)cls;
    return (jint)zenon_result_row_count((const ZenonResult *)(uintptr_t)handle);
}

JNIEXPORT jint JNICALL
Java_com_zenon_ZenonNative_resultColCount(JNIEnv *env, jclass cls, jlong handle) {
    (void)env;
    (void)cls;
    return (jint)zenon_result_col_count((const ZenonResult *)(uintptr_t)handle);
}

JNIEXPORT jint JNICALL
Java_com_zenon_ZenonNative_resultChunkCount(JNIEnv *env, jclass cls, jlong handle) {
    (void)env;
    (void)cls;
    return (jint)zenon_result_chunk_count((const ZenonResult *)(uintptr_t)handle);
}

JNIEXPORT jbyteArray JNICALL
Java_com_zenon_ZenonNative_resultColName(JNIEnv *env, jclass cls, jlong handle, jint col) {
    (void)cls;
    if (col < 0) {
        return NULL;
    }
    const char *name = zenon_result_col_name((const ZenonResult *)(uintptr_t)handle, (size_t)col);
    if (name == NULL) {
        return NULL;
    }
    jsize len = (jsize)strlen(name);
    jbyteArray out = (*env)->NewByteArray(env, len);
    if (out != NULL && len > 0) {
        (*env)->SetByteArrayRegion(env, out, 0, len, (const jbyte *)name);
    }
    return out;
}

JNIEXPORT jint JNICALL
Java_com_zenon_ZenonNative_resultColType(JNIEnv *env, jclass cls, jlong handle, jint col) {
    (void)env;
    (void)cls;
    if (col < 0) {
        return ZENON_COL_NULL;
    }
    return (jint)zenon_result_col_type((const ZenonResult *)(uintptr_t)handle, (size_t)col);
}

JNIEXPORT jint JNICALL
Java_com_zenon_ZenonNative_resultIsNull(JNIEnv *env, jclass cls, jlong handle, jint row, jint col) {
    (void)env;
    (void)cls;
    if (row < 0 || col < 0) {
        return -1;
    }
    return (jint)zenon_result_is_null((const ZenonResult *)(uintptr_t)handle, (size_t)row, (size_t)col);
}

JNIEXPORT jboolean JNICALL
Java_com_zenon_ZenonNative_resultGetBool(JNIEnv *env, jclass cls, jlong handle, jint row, jint col) {
    (void)cls;
    uint8_t val = 0;
    if (row < 0 || col < 0) {
        throw_zenon(env, ZENON_INVALID_ARG, "negative row or col index");
        return JNI_FALSE;
    }
    ZenonStatus st = zenon_result_get_bool((const ZenonResult *)(uintptr_t)handle, (size_t)row, (size_t)col, &val);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_result_get_bool failed");
        return JNI_FALSE;
    }
    return val != 0 ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jlong JNICALL
Java_com_zenon_ZenonNative_resultGetI64(JNIEnv *env, jclass cls, jlong handle, jint row, jint col) {
    (void)cls;
    int64_t val = 0;
    if (row < 0 || col < 0) {
        throw_zenon(env, ZENON_INVALID_ARG, "negative row or col index");
        return 0;
    }
    ZenonStatus st = zenon_result_get_i64((const ZenonResult *)(uintptr_t)handle, (size_t)row, (size_t)col, &val);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_result_get_i64 failed");
        return 0;
    }
    return (jlong)val;
}

JNIEXPORT jdouble JNICALL
Java_com_zenon_ZenonNative_resultGetF64(JNIEnv *env, jclass cls, jlong handle, jint row, jint col) {
    (void)cls;
    double val = 0.0;
    if (row < 0 || col < 0) {
        throw_zenon(env, ZENON_INVALID_ARG, "negative row or col index");
        return 0.0;
    }
    ZenonStatus st = zenon_result_get_f64((const ZenonResult *)(uintptr_t)handle, (size_t)row, (size_t)col, &val);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_result_get_f64 failed");
        return 0.0;
    }
    return (jdouble)val;
}

JNIEXPORT jbyteArray JNICALL
Java_com_zenon_ZenonNative_resultGetBytes(JNIEnv *env, jclass cls, jlong handle, jint row, jint col) {
    (void)cls;
    const uint8_t *ptr = NULL;
    size_t len = 0;
    if (row < 0 || col < 0) {
        throw_zenon(env, ZENON_INVALID_ARG, "negative row or col index");
        return NULL;
    }
    ZenonStatus st = zenon_result_get_bytes((const ZenonResult *)(uintptr_t)handle, (size_t)row, (size_t)col, &ptr, &len);
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_result_get_bytes failed");
        return NULL;
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)len);
    if (out != NULL && len > 0) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)len, (const jbyte *)ptr);
    }
    return out;
}

JNIEXPORT jbyteArray JNICALL
Java_com_zenon_ZenonNative_resultChunkRaw(
    JNIEnv *env,
    jclass cls,
    jlong handle,
    jint chunk_idx,
    jbooleanArray out_is_columnar
) {
    (void)cls;
    if (chunk_idx < 0) {
        throw_zenon(env, ZENON_INVALID_ARG, "negative chunk index");
        return NULL;
    }
    const uint8_t *ptr = NULL;
    size_t len = 0;
    uint8_t is_col = 0;
    ZenonStatus st = zenon_result_chunk_raw(
        (const ZenonResult *)(uintptr_t)handle,
        (size_t)chunk_idx,
        &ptr,
        &len,
        &is_col
    );
    if (st != ZENON_OK) {
        throw_zenon(env, st, "zenon_result_chunk_raw failed");
        return NULL;
    }
    if (out_is_columnar != NULL && (*env)->GetArrayLength(env, out_is_columnar) > 0) {
        jboolean flag = is_col != 0 ? JNI_TRUE : JNI_FALSE;
        (*env)->SetBooleanArrayRegion(env, out_is_columnar, 0, 1, &flag);
    }
    jbyteArray out = (*env)->NewByteArray(env, (jsize)len);
    if (out != NULL && len > 0) {
        (*env)->SetByteArrayRegion(env, out, 0, (jsize)len, (const jbyte *)ptr);
    }
    return out;
}
