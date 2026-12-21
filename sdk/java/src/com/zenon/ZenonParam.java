package com.zenon;

import java.nio.charset.StandardCharsets;

public final class ZenonParam {
    final byte tag;
    final long i64Val;
    final double f64Val;
    final byte[] bytesVal;

    private ZenonParam(ZenonColType type, long i64Val, double f64Val, byte[] bytesVal) {
        this.tag = (byte) type.code;
        this.i64Val = i64Val;
        this.f64Val = f64Val;
        this.bytesVal = bytesVal;
    }

    public static ZenonParam ofNull() {
        return new ZenonParam(ZenonColType.NULL, 0L, 0.0, null);
    }

    public static ZenonParam ofBool(boolean v) {
        return new ZenonParam(ZenonColType.BOOL, v ? 1L : 0L, 0.0, null);
    }

    public static ZenonParam ofInt64(long v) {
        return new ZenonParam(ZenonColType.INT64, v, 0.0, null);
    }

    public static ZenonParam ofFloat64(double v) {
        return new ZenonParam(ZenonColType.FLOAT64, 0L, v, null);
    }

    public static ZenonParam ofText(String v) {
        if (v == null) {
            return ofNull();
        }
        return new ZenonParam(ZenonColType.TEXT, 0L, 0.0, v.getBytes(StandardCharsets.UTF_8));
    }

    public static ZenonParam ofBytes(byte[] v) {
        if (v == null) {
            return ofNull();
        }
        return new ZenonParam(ZenonColType.BYTES, 0L, 0.0, v);
    }

    public static ZenonParam ofTimestamp(long v) {
        return new ZenonParam(ZenonColType.TIMESTAMP, v, 0.0, null);
    }

    public static ZenonParam ofUuid(String v) {
        if (v == null) {
            return ofNull();
        }
        return new ZenonParam(ZenonColType.UUID, 0L, 0.0, v.getBytes(StandardCharsets.UTF_8));
    }

    public static ZenonParam ofUuid(byte[] v) {
        if (v == null) {
            return ofNull();
        }
        return new ZenonParam(ZenonColType.UUID, 0L, 0.0, v);
    }

    public static ZenonParam ofUlid(String v) {
        if (v == null) {
            return ofNull();
        }
        return new ZenonParam(ZenonColType.ULID, 0L, 0.0, v.getBytes(StandardCharsets.UTF_8));
    }

    public static ZenonParam ofUlid(byte[] v) {
        if (v == null) {
            return ofNull();
        }
        return new ZenonParam(ZenonColType.ULID, 0L, 0.0, v);
    }
}
