package com.zenon;

import java.util.concurrent.atomic.AtomicLong;

public final class ZenonStmt implements AutoCloseable {
    private final ZenonPool pool;
    private final AtomicLong handle;

    ZenonStmt(ZenonPool pool, long handle) {
        this.pool = pool;
        this.handle = new AtomicLong(handle);
    }

    long requireHandle() {
        long h = handle.get();
        if (h == 0L) {
            throw new ZenonException(ZenonStatus.INVALID_ARG, "statement already closed");
        }
        return h;
    }

    public ZenonResult exec(ZenonParam... params) {
        return pool.execPrepared(this, params);
    }

    @Override
    public void close() {
        long h = handle.getAndSet(0L);
        if (h != 0L) {
            ZenonNative.stmtClose(h);
        }
    }
}
