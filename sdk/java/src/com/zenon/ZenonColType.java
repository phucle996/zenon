package com.zenon;

public enum ZenonColType {
    NULL(0),
    BOOL(1),
    INT64(2),
    FLOAT64(3),
    TEXT(4),
    BYTES(5),
    TIMESTAMP(6),
    UUID(7),
    ULID(8);

    public final int code;

    ZenonColType(int code) {
        this.code = code;
    }

    public static ZenonColType fromCode(int code) {
        for (ZenonColType t : values()) {
            if (t.code == code) {
                return t;
            }
        }
        return NULL;
    }
}
