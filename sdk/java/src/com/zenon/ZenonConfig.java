package com.zenon;

public final class ZenonConfig {
    public final String addr;
    public final String nsName;
    public final String user;
    public final String password;
    public final String producerId;
    public final String tlsCaPem;
    public final String tlsCertPem;
    public final String tlsKeyPem;
    public final String serverName;
    public final int maxConns;

    public ZenonConfig(
            String addr,
            String nsName,
            String user,
            String password,
            String producerId,
            String tlsCaPem,
            String tlsCertPem,
            String tlsKeyPem,
            String serverName,
            int maxConns) {
        this.addr = addr;
        this.nsName = nsName;
        this.user = user;
        this.password = password;
        this.producerId = producerId;
        this.tlsCaPem = tlsCaPem;
        this.tlsCertPem = tlsCertPem;
        this.tlsKeyPem = tlsKeyPem;
        this.serverName = serverName;
        this.maxConns = maxConns;
    }

    public ZenonConfig(String addr, String nsName, String user, String password, String producerId) {
        this(addr, nsName, user, password, producerId, null, null, null, null, 8);
    }

    public static Builder builder(String addr) {
        return new Builder(addr);
    }

    public static final class Builder {
        private final String addr;
        private String nsName = "default";
        private String user = "zenon";
        private String password;
        private String producerId;
        private String tlsCaPem;
        private String tlsCertPem;
        private String tlsKeyPem;
        private String serverName;
        private int maxConns = 8;

        private Builder(String addr) {
            this.addr = addr;
        }

        public Builder nsName(String v) { this.nsName = v; return this; }
        public Builder user(String v) { this.user = v; return this; }
        public Builder password(String v) { this.password = v; return this; }
        public Builder producerId(String v) { this.producerId = v; return this; }
        public Builder tlsCaPem(String v) { this.tlsCaPem = v; return this; }
        public Builder tlsCertPem(String v) { this.tlsCertPem = v; return this; }
        public Builder tlsKeyPem(String v) { this.tlsKeyPem = v; return this; }
        public Builder serverName(String v) { this.serverName = v; return this; }
        public Builder maxConns(int v) { this.maxConns = v; return this; }

        public ZenonConfig build() {
            return new ZenonConfig(addr, nsName, user, password, producerId, tlsCaPem, tlsCertPem, tlsKeyPem, serverName, maxConns);
        }
    }
}
