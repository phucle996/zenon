const std = @import("std");

pub const Status = enum(i32) {
    ok = 0,
    invalid_arg = 1,
    io = 2,
    auth_failed = 3,
    permission_denied = 4,
    not_found = 5,
    corruption = 6,
    internal = 7,
    _,
};

pub const ColType = enum(u8) {
    null = 0,
    boolean = 1,
    int64 = 2,
    float64 = 3,
    text = 4,
    bytes = 5,
    timestamp = 6,
    uuid = 7,
    ulid = 8,
    _,
};

pub const Error = error{
    InvalidArg,
    Io,
    AuthFailed,
    PermissionDenied,
    NotFound,
    Corruption,
    Internal,
    Closed,
    OutOfBounds,
    OutOfMemory,
};

pub const RawConfig = extern struct {
    addr: ?[*:0]const u8,
    ns_name: ?[*:0]const u8,
    user: ?[*:0]const u8,
    password: ?[*:0]const u8,
    producer_id: ?[*:0]const u8,
    tls_ca_pem: ?[*:0]const u8,
    tls_cert_pem: ?[*:0]const u8,
    tls_key_pem: ?[*:0]const u8,
    server_name: ?[*:0]const u8,
    max_conns: u32,
};

pub const Config = struct {
    addr: [:0]const u8,
    ns_name: [:0]const u8 = "default",
    user: [:0]const u8 = "zenon",
    password: ?[:0]const u8 = null,
    producer_id: [:0]const u8,
    tls_ca_pem: ?[:0]const u8 = null,
    tls_cert_pem: ?[:0]const u8 = null,
    tls_key_pem: ?[:0]const u8 = null,
    server_name: ?[:0]const u8 = null,
    max_conns: u32 = 8,
};

pub const Param = extern struct {
    tag: u8,
    _pad: [7]u8 = .{ 0, 0, 0, 0, 0, 0, 0 },
    i64_val: i64 = 0,
    f64_val: f64 = 0.0,
    bytes_ptr: ?[*]const u8 = null,
    bytes_len: usize = 0,

    pub fn nullVal() Param {
        return .{ .tag = @intFromEnum(ColType.null) };
    }

    pub fn boolean(v: bool) Param {
        return .{
            .tag = @intFromEnum(ColType.boolean),
            .i64_val = if (v) 1 else 0,
        };
    }

    pub fn i64Val(v: i64) Param {
        return .{
            .tag = @intFromEnum(ColType.int64),
            .i64_val = v,
        };
    }

    pub fn f64Val(v: f64) Param {
        return .{
            .tag = @intFromEnum(ColType.float64),
            .f64_val = v,
        };
    }

    pub fn text(s: []const u8) Param {
        return .{
            .tag = @intFromEnum(ColType.text),
            .bytes_ptr = if (s.len == 0) null else s.ptr,
            .bytes_len = s.len,
        };
    }

    pub fn bytes(b: []const u8) Param {
        return .{
            .tag = @intFromEnum(ColType.bytes),
            .bytes_ptr = if (b.len == 0) null else b.ptr,
            .bytes_len = b.len,
        };
    }

    pub fn timestamp(v: i64) Param {
        return .{
            .tag = @intFromEnum(ColType.timestamp),
            .i64_val = v,
        };
    }

    pub fn uuid(b: []const u8) Param {
        return .{
            .tag = @intFromEnum(ColType.uuid),
            .bytes_ptr = if (b.len == 0) null else b.ptr,
            .bytes_len = b.len,
        };
    }

    pub fn ulid(b: []const u8) Param {
        return .{
            .tag = @intFromEnum(ColType.ulid),
            .bytes_ptr = if (b.len == 0) null else b.ptr,
            .bytes_len = b.len,
        };
    }
};

comptime {
    if (@sizeOf(Param) != 40) @compileError("Param size mismatch");
    if (@offsetOf(Param, "i64_val") != 8) @compileError("Param.i64_val offset mismatch");
    if (@offsetOf(Param, "f64_val") != 16) @compileError("Param.f64_val offset mismatch");
    if (@offsetOf(Param, "bytes_ptr") != 24) @compileError("Param.bytes_ptr offset mismatch");
    if (@offsetOf(Param, "bytes_len") != 32) @compileError("Param.bytes_len offset mismatch");
}

pub const RawPool = opaque {};
pub const RawStmt = opaque {};
pub const RawTx = opaque {};
pub const RawResult = opaque {};

pub extern "c" fn zenon_sdk_version() [*:0]const u8;
pub extern "c" fn zenon_last_error() [*:0]const u8;

pub extern "c" fn zenon_pool_connect(cfg: ?*const RawConfig, out_pool: ?*?*RawPool) Status;
pub extern "c" fn zenon_pool_close(pool: ?*RawPool) void;
pub extern "c" fn zenon_pool_ping(pool: ?*RawPool) Status;

pub extern "c" fn zenon_query(pool: ?*RawPool, sql: ?[*:0]const u8, out_res: ?*?*RawResult) Status;
pub extern "c" fn zenon_query_params(
    pool: ?*RawPool,
    sql: ?[*:0]const u8,
    params: ?[*]const Param,
    param_count: usize,
    out_res: ?*?*RawResult,
) Status;
pub extern "c" fn zenon_prepare(pool: ?*RawPool, sql: ?[*:0]const u8, out_stmt: ?*?*RawStmt) Status;
pub extern "c" fn zenon_stmt_close(stmt: ?*RawStmt) void;
pub extern "c" fn zenon_exec_prepared(
    pool: ?*RawPool,
    stmt: ?*const RawStmt,
    params: ?[*]const Param,
    param_count: usize,
    out_res: ?*?*RawResult,
) Status;

pub extern "c" fn zenon_tx_begin(pool: ?*RawPool, out_tx: ?*?*RawTx) Status;
pub extern "c" fn zenon_tx_query(tx: ?*RawTx, sql: ?[*:0]const u8, out_res: ?*?*RawResult) Status;
pub extern "c" fn zenon_tx_query_params(
    tx: ?*RawTx,
    sql: ?[*:0]const u8,
    params: ?[*]const Param,
    param_count: usize,
    out_res: ?*?*RawResult,
) Status;
pub extern "c" fn zenon_tx_exec_prepared(
    tx: ?*RawTx,
    stmt: ?*const RawStmt,
    params: ?[*]const Param,
    param_count: usize,
    out_res: ?*?*RawResult,
) Status;
pub extern "c" fn zenon_tx_commit(tx: ?*RawTx) Status;
pub extern "c" fn zenon_tx_rollback(tx: ?*RawTx) Status;

pub extern "c" fn zenon_result_chunk_count(res: ?*const RawResult) usize;
pub extern "c" fn zenon_result_chunk_raw(
    res: ?*const RawResult,
    chunk_idx: usize,
    out_ptr: ?*?[*]const u8,
    out_len: ?*usize,
    out_is_columnar: ?*u8,
) Status;
pub extern "c" fn zenon_result_rows_affected(res: ?*const RawResult) u64;
pub extern "c" fn zenon_result_row_count(res: ?*const RawResult) usize;
pub extern "c" fn zenon_result_col_count(res: ?*const RawResult) usize;
pub extern "c" fn zenon_result_col_name(res: ?*const RawResult, col_idx: usize) ?[*:0]const u8;
pub extern "c" fn zenon_result_col_type(res: ?*const RawResult, col_idx: usize) u8;
pub extern "c" fn zenon_result_is_null(res: ?*const RawResult, row_idx: usize, col_idx: usize) i32;
pub extern "c" fn zenon_result_get_i64(res: ?*const RawResult, row_idx: usize, col_idx: usize, out_val: ?*i64) Status;
pub extern "c" fn zenon_result_get_f64(res: ?*const RawResult, row_idx: usize, col_idx: usize, out_val: ?*f64) Status;
pub extern "c" fn zenon_result_get_bool(res: ?*const RawResult, row_idx: usize, col_idx: usize, out_val: ?*u8) Status;
pub extern "c" fn zenon_result_get_bytes(
    res: ?*const RawResult,
    row_idx: usize,
    col_idx: usize,
    out_ptr: ?*?[*]const u8,
    out_len: ?*usize,
) Status;
pub extern "c" fn zenon_result_free(res: ?*RawResult) void;

pub fn checkStatus(st: Status) Error!void {
    return switch (st) {
        .ok => {},
        .invalid_arg => Error.InvalidArg,
        .io => Error.Io,
        .auth_failed => Error.AuthFailed,
        .permission_denied => Error.PermissionDenied,
        .not_found => Error.NotFound,
        .corruption => Error.Corruption,
        .internal, _ => Error.Internal,
    };
}

pub fn version() [:0]const u8 {
    return std.mem.span(zenon_sdk_version());
}

pub fn lastError() [:0]const u8 {
    return std.mem.span(zenon_last_error());
}

pub const RawChunk = struct {
    bytes: []const u8,
    is_columnar: bool,
};

pub const Result = struct {
    ptr: ?*RawResult,

    pub fn deinit(self: *Result) void {
        if (self.ptr) |p| {
            zenon_result_free(p);
            self.ptr = null;
        }
    }

    pub fn rowCount(self: Result) usize {
        return zenon_result_row_count(self.ptr);
    }

    pub fn colCount(self: Result) usize {
        return zenon_result_col_count(self.ptr);
    }

    pub fn rowsAffected(self: Result) u64 {
        return zenon_result_rows_affected(self.ptr);
    }

    pub fn chunkCount(self: Result) usize {
        return zenon_result_chunk_count(self.ptr);
    }

    pub fn colName(self: Result, col_idx: usize) ?[:0]const u8 {
        const name = zenon_result_col_name(self.ptr, col_idx) orelse return null;
        return std.mem.span(name);
    }

    pub fn colType(self: Result, col_idx: usize) ColType {
        return @enumFromInt(zenon_result_col_type(self.ptr, col_idx));
    }

    pub fn isNull(self: Result, row_idx: usize, col_idx: usize) Error!bool {
        const v = zenon_result_is_null(self.ptr, row_idx, col_idx);
        if (v < 0) return Error.OutOfBounds;
        return v != 0;
    }

    pub fn getI64(self: Result, row_idx: usize, col_idx: usize) Error!i64 {
        var out: i64 = 0;
        try checkStatus(zenon_result_get_i64(self.ptr, row_idx, col_idx, &out));
        return out;
    }

    pub fn getF64(self: Result, row_idx: usize, col_idx: usize) Error!f64 {
        var out: f64 = 0.0;
        try checkStatus(zenon_result_get_f64(self.ptr, row_idx, col_idx, &out));
        return out;
    }

    pub fn getBool(self: Result, row_idx: usize, col_idx: usize) Error!bool {
        var out: u8 = 0;
        try checkStatus(zenon_result_get_bool(self.ptr, row_idx, col_idx, &out));
        return out != 0;
    }

    pub fn getBytes(self: Result, row_idx: usize, col_idx: usize) Error![]const u8 {
        var out_ptr: ?[*]const u8 = null;
        var out_len: usize = 0;
        try checkStatus(zenon_result_get_bytes(self.ptr, row_idx, col_idx, &out_ptr, &out_len));
        if (out_len == 0) return &.{};
        const p = out_ptr orelse return Error.Corruption;
        return p[0..out_len];
    }

    pub fn rawChunk(self: Result, chunk_idx: usize) Error!RawChunk {
        var out_ptr: ?[*]const u8 = null;
        var out_len: usize = 0;
        var is_col: u8 = 0;
        try checkStatus(zenon_result_chunk_raw(self.ptr, chunk_idx, &out_ptr, &out_len, &is_col));
        const slice: []const u8 = if (out_len == 0) &.{} else (out_ptr orelse return Error.Corruption)[0..out_len];
        return .{
            .bytes = slice,
            .is_columnar = is_col != 0,
        };
    }
};

pub const Stmt = struct {
    ptr: ?*RawStmt,

    pub fn deinit(self: *Stmt) void {
        if (self.ptr) |p| {
            zenon_stmt_close(p);
            self.ptr = null;
        }
    }
};

pub const Tx = struct {
    ptr: ?*RawTx,

    pub fn deinit(self: *Tx) void {
        if (self.ptr) |p| {
            self.ptr = null;
            _ = zenon_tx_rollback(p);
        }
    }

    pub fn query(self: *Tx, sql: [:0]const u8) Error!Result {
        const p = self.ptr orelse return Error.Closed;
        var out: ?*RawResult = null;
        try checkStatus(zenon_tx_query(p, sql.ptr, &out));
        return .{ .ptr = out };
    }

    pub fn queryParams(self: *Tx, sql: [:0]const u8, params: []const Param) Error!Result {
        const p = self.ptr orelse return Error.Closed;
        var out: ?*RawResult = null;
        const p_ptr: ?[*]const Param = if (params.len == 0) null else params.ptr;
        try checkStatus(zenon_tx_query_params(p, sql.ptr, p_ptr, params.len, &out));
        return .{ .ptr = out };
    }

    pub fn execPrepared(self: *Tx, stmt: Stmt, params: []const Param) Error!Result {
        const p = self.ptr orelse return Error.Closed;
        var out: ?*RawResult = null;
        const p_ptr: ?[*]const Param = if (params.len == 0) null else params.ptr;
        try checkStatus(zenon_tx_exec_prepared(p, stmt.ptr, p_ptr, params.len, &out));
        return .{ .ptr = out };
    }

    pub fn commit(self: *Tx) Error!void {
        const p = self.ptr orelse return Error.Closed;
        self.ptr = null;
        try checkStatus(zenon_tx_commit(p));
    }

    pub fn rollback(self: *Tx) Error!void {
        const p = self.ptr orelse return Error.Closed;
        self.ptr = null;
        try checkStatus(zenon_tx_rollback(p));
    }
};

pub const Pool = struct {
    ptr: ?*RawPool,

    pub fn connect(cfg: Config) Error!Pool {
        const raw = RawConfig{
            .addr = cfg.addr.ptr,
            .ns_name = cfg.ns_name.ptr,
            .user = cfg.user.ptr,
            .password = if (cfg.password) |s| s.ptr else null,
            .producer_id = cfg.producer_id.ptr,
            .tls_ca_pem = if (cfg.tls_ca_pem) |s| s.ptr else null,
            .tls_cert_pem = if (cfg.tls_cert_pem) |s| s.ptr else null,
            .tls_key_pem = if (cfg.tls_key_pem) |s| s.ptr else null,
            .server_name = if (cfg.server_name) |s| s.ptr else null,
            .max_conns = cfg.max_conns,
        };
        var out: ?*RawPool = null;
        try checkStatus(zenon_pool_connect(&raw, &out));
        return .{ .ptr = out };
    }

    pub fn deinit(self: *Pool) void {
        if (self.ptr) |p| {
            zenon_pool_close(p);
            self.ptr = null;
        }
    }

    pub fn ping(self: Pool) Error!void {
        try checkStatus(zenon_pool_ping(self.ptr));
    }

    pub fn query(self: Pool, sql: [:0]const u8) Error!Result {
        var out: ?*RawResult = null;
        try checkStatus(zenon_query(self.ptr, sql.ptr, &out));
        return .{ .ptr = out };
    }

    pub fn queryParams(self: Pool, sql: [:0]const u8, params: []const Param) Error!Result {
        var out: ?*RawResult = null;
        const p_ptr: ?[*]const Param = if (params.len == 0) null else params.ptr;
        try checkStatus(zenon_query_params(self.ptr, sql.ptr, p_ptr, params.len, &out));
        return .{ .ptr = out };
    }

    pub fn prepare(self: Pool, sql: [:0]const u8) Error!Stmt {
        var out: ?*RawStmt = null;
        try checkStatus(zenon_prepare(self.ptr, sql.ptr, &out));
        return .{ .ptr = out };
    }

    pub fn execPrepared(self: Pool, stmt: Stmt, params: []const Param) Error!Result {
        var out: ?*RawResult = null;
        const p_ptr: ?[*]const Param = if (params.len == 0) null else params.ptr;
        try checkStatus(zenon_exec_prepared(self.ptr, stmt.ptr, p_ptr, params.len, &out));
        return .{ .ptr = out };
    }

    pub fn beginTx(self: Pool) Error!Tx {
        var out: ?*RawTx = null;
        try checkStatus(zenon_tx_begin(self.ptr, &out));
        return .{ .ptr = out };
    }
};
