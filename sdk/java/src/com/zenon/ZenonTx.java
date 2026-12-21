package com.zenon;

import java.util.concurrent.atomic.AtomicLong;

public final class ZenonTx implements AutoCloseable {
    private final AtomicLong handle;

    ZenonTx(long handle) {
        this.handle = new AtomicLong(handle);
    }

    private long requireHandle() {
        long h = handle.get();
        if (h == 0L) {
            throw new ZenonException(ZenonStatus.INVALID_ARG, "transaction already closed");
        }
        return h;
    }

    public ZenonResult query(String sql) {
        long res = ZenonNative.txQuery(requireHandle(), ZenonNative.utf8(sql));
        return new ZenonResult(res);
    }

    public ZenonResult queryParams(String sql, ZenonParam... params) {
        int n = params == null ? 0 : params.length;
        byte[] tags = new byte[n];
        long[] i64s = new long[n];
        double[] f64s = new double[n];
        byte[][] bytesArr = new byte[n][];
        for (int i = 0; i < n; i++) {
            ZenonParam p = params[i] == null ? ZenonParam.ofNull() : params[i];
            tags[i] = p.tag;
            i64s[i] = p.i64Val;
            f64s[i] = p.f64Val;
            bytesArr[i] = p.bytesVal;
        }
        long res = ZenonNative.txQueryParams(requireHandle(), ZenonNative.utf8(sql), tags, i64s, f64s, bytesArr);
        return new ZenonResult(res);
    }

    public ZenonResult execPrepared(ZenonStmt stmt, ZenonParam... params) {
        int n = params == null ? 0 : params.length;
        byte[] tags = new byte[n];
        long[] i64s = new long[n];
        double[] f64s = new double[n];
        byte[][] bytesArr = new byte[n][];
        for (int i = 0; i < n; i++) {
            ZenonParam p = params[i] == null ? ZenonParam.ofNull() : params[i];
            tags[i] = p.tag;
            i64s[i] = p.i64Val;
            f64s[i] = p.f64Val;
            bytesArr[i] = p.bytesVal;
        }
        long res = ZenonNative.txExecPrepared(requireHandle(), stmt.requireHandle(), tags, i64s, f64s, bytesArr);
        return new ZenonResult(res);
    }

    public void commit() {
        long h = handle.getAndSet(0L);
        if (h == 0L) {
            throw new ZenonException(ZenonStatus.INVALID_ARG, "transaction already closed");
        }
        ZenonNative.txCommit(h);
    }

    public void rollback() {
        long h = handle.getAndSet(0L);
        if (h != 0L) {
            ZenonNative.txRollback(h);
        }
    }

    @Override
    public void close() {
        long h = handle.getAndSet(0L);
        if (h != 0L) {
            try {
                ZenonNative.txRollback(h);
            } catch (ZenonException ignored) {
            }
        }
    }
}
