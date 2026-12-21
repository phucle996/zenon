package com.zenon;

public final class ZenonException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    public final int statusCode;
    public final ZenonStatus status;

    public ZenonException(int statusCode, String message) {
        super(message);
        this.statusCode = statusCode;
        this.status = ZenonStatus.fromCode(statusCode);
    }

    public ZenonException(ZenonStatus status, String message) {
        this(status.code, message);
    }
}
