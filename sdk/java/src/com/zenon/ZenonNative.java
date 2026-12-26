package com.zenon;

import java.nio.charset.StandardCharsets;

final class ZenonNative {
    static {
        String path = System.getProperty("zenon.jni.path");
        if (path != null && !path.isEmpty()) {
            System.load(path);
        } else {
            System.loadLibrary("zenon_jni");
        }
    }

    private ZenonNative() {}

    static byte[] utf8(String s) {
        return s == null ? null : s.getBytes(StandardCharsets.UTF_8);
    }

    static native String sdkVersion();

    static native long poolConnect(
            byte[] addr,
            byte[] nsName,
            byte[] user,
            byte[] password,
            byte[] producerId,
            byte[] tlsCaPem,
            byte[] tlsCertPem,
            byte[] tlsKeyPem,
            byte[] serverName,
            int maxConns);

    static native void poolClose(long handle);
    static native void poolPing(long handle);

    static native long poolQuery(long handle, byte[] sql);
    static native long poolQueryParams(
            long handle,
            byte[] sql,
            byte[] tags,
            long[] i64s,
            double[] f64s,
            byte[][] bytesArr);

    static native long poolPrepare(long handle, byte[] sql);
    static native void stmtClose(long handle);
    static native long stmtExec(
            long poolHandle,
            long stmtHandle,
            byte[] tags,
            long[] i64s,
            double[] f64s,
            byte[][] bytesArr);

    static native long txBegin(long poolHandle);
    static native long txQuery(long txHandle, byte[] sql);
    static native long txQueryParams(
            long txHandle,
            byte[] sql,
            byte[] tags,
            long[] i64s,
            double[] f64s,
            byte[][] bytesArr);
    static native long txExecPrepared(
            long txHandle,
            long stmtHandle,
            byte[] tags,
            long[] i64s,
            double[] f64s,
            byte[][] bytesArr);
    static native void txCommit(long txHandle);
    static native void txRollback(long txHandle);

    static native void resultFree(long handle);
    static native long resultRowsAffected(long handle);
    static native int resultRowCount(long handle);
    static native int resultColCount(long handle);
    static native int resultChunkCount(long handle);
    static native byte[] resultColName(long handle, int col);
    static native int resultColType(long handle, int col);
    static native int resultIsNull(long handle, int row, int col);
    static native boolean resultGetBool(long handle, int row, int col);
    static native long resultGetI64(long handle, int row, int col);
    static native double resultGetF64(long handle, int row, int col);
    static native byte[] resultGetBytes(long handle, int row, int col);
    static native byte[] resultChunkRaw(long handle, int chunkIdx, boolean[] outIsColumnar);
}
