package com.zenon;

import java.util.concurrent.atomic.AtomicLong;

public final class ZenonPool implements AutoCloseable {
    private final AtomicLong handle;

    private ZenonPool(long handle) {
        this.handle = new AtomicLong(handle);
    }

    public static String version() {
        return ZenonNative.sdkVersion();
    }

    public static ZenonPool connect(ZenonConfig cfg) {
        if (cfg == null) {
            long ignored = ZenonNative.poolConnect(null, null, null, null, null, null, null, null, null, 0);
            throw new ZenonException(ZenonStatus.INVALID_ARG, "cfg must not be null (" + ignored + ")");
        }
        long h = ZenonNative.poolConnect(
                ZenonNative.utf8(cfg.addr),
                ZenonNative.utf8(cfg.nsName),
                ZenonNative.utf8(cfg.user),
                ZenonNative.utf8(cfg.password),
                ZenonNative.utf8(cfg.producerId),
                ZenonNative.utf8(cfg.tlsCaPem),
                ZenonNative.utf8(cfg.tlsCertPem),
                ZenonNative.utf8(cfg.tlsKeyPem),
                ZenonNative.utf8(cfg.serverName),
                cfg.maxConns);
        return new ZenonPool(h);
    }

    long requireHandle() {
        long h = handle.get();
        if (h == 0L) {
            throw new ZenonException(ZenonStatus.INVALID_ARG, "pool already closed");
        }
        return h;
    }

    public void ping() {
        ZenonNative.poolPing(requireHandle());
    }

    public ZenonResult query(String sql) {
        long res = ZenonNative.poolQuery(requireHandle(), ZenonNative.utf8(sql));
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
        long res = ZenonNative.poolQueryParams(requireHandle(), ZenonNative.utf8(sql), tags, i64s, f64s, bytesArr);
        return new ZenonResult(res);
    }

    public ZenonStmt prepare(String sql) {
        long stmt = ZenonNative.poolPrepare(requireHandle(), ZenonNative.utf8(sql));
        return new ZenonStmt(this, stmt);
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
        long res = ZenonNative.stmtExec(requireHandle(), stmt.requireHandle(), tags, i64s, f64s, bytesArr);
        return new ZenonResult(res);
    }

    public ZenonTx beginTx() {
        long tx = ZenonNative.txBegin(requireHandle());
        return new ZenonTx(tx);
    }

    @Override
    public void close() {
        long h = handle.getAndSet(0L);
        if (h != 0L) {
            ZenonNative.poolClose(h);
        }
    }
}
