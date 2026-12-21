package com.zenon;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicLong;

public final class ZenonResult implements AutoCloseable {
    public record RawChunk(byte[] data, boolean isColumnar) {}

    private final AtomicLong handle;

    ZenonResult(long handle) {
        this.handle = new AtomicLong(handle);
    }

    private long requireHandle() {
        long h = handle.get();
        if (h == 0L) {
            throw new ZenonException(ZenonStatus.INVALID_ARG, "result already closed");
        }
        return h;
    }

    public int rowCount() {
        return ZenonNative.resultRowCount(requireHandle());
    }

    public int colCount() {
        return ZenonNative.resultColCount(requireHandle());
    }

    public long rowsAffected() {
        return ZenonNative.resultRowsAffected(requireHandle());
    }

    public int chunkCount() {
        return ZenonNative.resultChunkCount(requireHandle());
    }

    public String colName(int col) {
        byte[] raw = ZenonNative.resultColName(requireHandle(), col);
        return raw == null ? null : new String(raw, StandardCharsets.UTF_8);
    }

    public ZenonColType colType(int col) {
        return ZenonColType.fromCode(ZenonNative.resultColType(requireHandle(), col));
    }

    public boolean isNull(int row, int col) {
        int v = ZenonNative.resultIsNull(requireHandle(), row, col);
        if (v < 0) {
            throw new ZenonException(ZenonStatus.INVALID_ARG, "invalid result cell index");
        }
        return v == 1;
    }

    public boolean getBool(int row, int col) {
        return ZenonNative.resultGetBool(requireHandle(), row, col);
    }

    public long getInt64(int row, int col) {
        return ZenonNative.resultGetI64(requireHandle(), row, col);
    }

    public double getFloat64(int row, int col) {
        return ZenonNative.resultGetF64(requireHandle(), row, col);
    }

    public byte[] getBytes(int row, int col) {
        return ZenonNative.resultGetBytes(requireHandle(), row, col);
    }

    public String getText(int row, int col) {
        byte[] raw = ZenonNative.resultGetBytes(requireHandle(), row, col);
        return raw == null ? null : new String(raw, StandardCharsets.UTF_8);
    }

    public Object getValue(int row, int col) {
        if (isNull(row, col)) {
            return null;
        }
        return switch (colType(col)) {
            case NULL -> null;
            case BOOL -> getBool(row, col);
            case INT64, TIMESTAMP -> getInt64(row, col);
            case FLOAT64 -> getFloat64(row, col);
            case TEXT, UUID, ULID -> getText(row, col);
            case BYTES -> getBytes(row, col);
        };
    }

    public RawChunk rawChunk(int chunkIdx) {
        boolean[] isCol = new boolean[1];
        byte[] data = ZenonNative.resultChunkRaw(requireHandle(), chunkIdx, isCol);
        return new RawChunk(data, isCol[0]);
    }

    @Override
    public void close() {
        long h = handle.getAndSet(0L);
        if (h != 0L) {
            ZenonNative.resultFree(h);
        }
    }
}
