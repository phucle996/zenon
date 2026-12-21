package com.zenon;

public enum ZenonStatus {
    OK(0),
    INVALID_ARG(1),
    IO(2),
    AUTH_FAILED(3),
    PERMISSION_DENIED(4),
    NOT_FOUND(5),
    CORRUPTION(6),
    INTERNAL(7);

    public final int code;

    ZenonStatus(int code) {
        this.code = code;
    }

    public static ZenonStatus fromCode(int code) {
        for (ZenonStatus s : values()) {
            if (s.code == code) {
                return s;
            }
        }
        return INTERNAL;
    }
}
