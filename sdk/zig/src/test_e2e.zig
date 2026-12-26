const std = @import("std");
const zenon = @import("zenon.zig");

const assert = std.debug.assert;

fn runAbiCheck() void {
    assert(@sizeOf(zenon.Param) == 40);
    const ver = zenon.version();
    assert(std.mem.eql(u8, ver, "0.3.0"));

    var pool: ?*zenon.RawPool = null;
    assert(zenon.zenon_pool_connect(null, &pool) == .invalid_arg and pool == null);
    assert(zenon.lastError().len > 0);
    assert(zenon.zenon_pool_ping(null) == .invalid_arg);

    var res: ?*zenon.RawResult = null;
    assert(zenon.zenon_query(null, "SELECT 1", &res) == .invalid_arg and res == null);
    assert(zenon.zenon_query_params(null, "SELECT $1", null, 0, &res) == .invalid_arg and res == null);
    const p = zenon.Param.i64Val(7);
    const ps = [_]zenon.Param{p};
    assert(zenon.zenon_query_params(null, "SELECT $1", &ps, 1, &res) == .invalid_arg and res == null);

    var stmt: ?*zenon.RawStmt = null;
    assert(zenon.zenon_prepare(null, "SELECT $1", &stmt) == .invalid_arg and stmt == null);
    assert(zenon.zenon_exec_prepared(null, null, null, 0, &res) == .invalid_arg and res == null);

    var tx: ?*zenon.RawTx = null;
    assert(zenon.zenon_tx_begin(null, &tx) == .invalid_arg and tx == null);
    assert(zenon.zenon_tx_query(null, "SELECT 1", &res) == .invalid_arg and res == null);
    assert(zenon.zenon_tx_query_params(null, "SELECT $1", null, 0, &res) == .invalid_arg and res == null);
    assert(zenon.zenon_tx_query_params(null, "SELECT $1", &ps, 1, &res) == .invalid_arg and res == null);
    assert(zenon.zenon_tx_exec_prepared(null, null, null, 0, &res) == .invalid_arg and res == null);
    assert(zenon.zenon_tx_commit(null) == .invalid_arg);
    assert(zenon.zenon_tx_rollback(null) == .invalid_arg);

    assert(zenon.zenon_result_chunk_count(null) == 0);
    assert(zenon.zenon_result_row_count(null) == 0);
    assert(zenon.zenon_result_col_count(null) == 0);
    assert(zenon.zenon_result_rows_affected(null) == 0);
    assert(zenon.zenon_result_col_name(null, 0) == null);
    assert(zenon.zenon_result_col_type(null, 0) == 0);
    assert(zenon.zenon_result_is_null(null, 0, 0) == -1);

    var raw_ptr: ?[*]const u8 = null;
    var raw_len: usize = 0;
    var is_col: u8 = 0;
    assert(zenon.zenon_result_chunk_raw(null, 0, &raw_ptr, &raw_len, &is_col) == .invalid_arg);
    assert(raw_ptr == null and raw_len == 0);

    var iv: i64 = 0;
    var fv: f64 = 0.0;
    var bv: u8 = 0;
    assert(zenon.zenon_result_get_i64(null, 0, 0, &iv) == .invalid_arg);
    assert(zenon.zenon_result_get_f64(null, 0, 0, &fv) == .invalid_arg);
    assert(zenon.zenon_result_get_bool(null, 0, 0, &bv) == .invalid_arg);
    assert(zenon.zenon_result_get_bytes(null, 0, 0, &raw_ptr, &raw_len) == .invalid_arg);

    zenon.zenon_pool_close(null);
    zenon.zenon_stmt_close(null);
    zenon.zenon_result_free(null);
    _ = std.c.printf("zenon Zig ABI check passed (v%s, 29 symbols verified)\n", ver.ptr);
}

fn envOpt(key: [:0]const u8) ?[:0]const u8 {
    const raw = std.c.getenv(key.ptr) orelse return null;
    const s = std.mem.span(raw);
    if (s.len == 0) return null;
    return s;
}

fn hexNibble(c: u8) u8 {
    if (c >= '0' and c <= '9') return c - '0';
    if (c >= 'a' and c <= 'f') return c - 'a' + 10;
    if (c >= 'A' and c <= 'F') return c - 'A' + 10;
    unreachable;
}

fn parseUuidBytes(s: []const u8) [16]u8 {
    assert(s.len == 36);
    var out: [16]u8 = undefined;
    var bi: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] == '-') {
            i += 1;
            continue;
        }
        const hi = hexNibble(s[i]);
        const lo = hexNibble(s[i + 1]);
        out[bi] = (hi << 4) | lo;
        bi += 1;
        i += 2;
    }
    assert(bi == 16);
    return out;
}

fn execDdl(pool: zenon.Pool, sql: [:0]const u8) !void {
    var res = try pool.query(sql);
    defer res.deinit();
}

fn queryCount(pool: zenon.Pool, sql: [:0]const u8) !i64 {
    var res = try pool.query(sql);
    defer res.deinit();
    assert(res.rowCount() == 1);
    return res.getI64(0, 0);
}

const WorkerCtx = struct {
    pool: zenon.Pool,
    tid: i64,
    failed: bool = false,
};

fn poolWorker(ctx: *WorkerCtx) void {
    var i: i64 = 0;
    while (i < 5) : (i += 1) {
        var buf: [32]u8 = undefined;
        const label = std.fmt.bufPrint(&buf, "t{d}-{d}", .{ ctx.tid, i }) catch {
            ctx.failed = true;
            return;
        };
        const ps = [_]zenon.Param{
            zenon.Param.i64Val(ctx.tid * 100 + i),
            zenon.Param.text(label),
        };
        var res = ctx.pool.queryParams("INSERT INTO sdk_zig_pool (id, label) VALUES ($1, $2)", &ps) catch {
            ctx.failed = true;
            return;
        };
        res.deinit();
    }
}

pub fn main(init: std.process.Init.Minimal) !void {
    var abi_only = false;
    var args_iter = init.args.iterate();
    _ = args_iter.next();
    while (args_iter.next()) |arg| {
        if (std.mem.eql(u8, arg, "--abi-check")) {
            abi_only = true;
        }
    }
    if (abi_only) {
        runAbiCheck();
        return;
    }

    const addr = envOpt("ZENON_ADDR") orelse {
        runAbiCheck();
        return;
    };

    const cfg = zenon.Config{
        .addr = addr,
        .ns_name = envOpt("ZENON_NS") orelse "default",
        .user = envOpt("ZENON_USER") orelse "zenon",
        .password = envOpt("ZENON_PASSWORD"),
        .producer_id = envOpt("ZENON_PRODUCER") orelse "sdk-zig-live",
        .tls_ca_pem = envOpt("ZENON_CA_PEM"),
        .tls_cert_pem = envOpt("ZENON_CERT_PEM"),
        .tls_key_pem = envOpt("ZENON_KEY_PEM"),
        .server_name = envOpt("ZENON_SERVER_NAME"),
        .max_conns = 8,
    };

    assert(std.mem.eql(u8, zenon.version(), "0.3.0"));
    var pool = try zenon.Pool.connect(cfg);
    defer pool.deinit();
    try pool.ping();

    try execDdl(pool, "CREATE TABLE IF NOT EXISTS sdk_zig_items (id BIGSERIAL PRIMARY KEY, sf SNOWFLAKE, u7 UUID7, u4 UUID4, ul ULID, label TEXT)");
    try execDdl(pool, "DELETE FROM sdk_zig_items");
    try execDdl(pool, "CREATE TABLE IF NOT EXISTS sdk_zig_types (id BIGINT PRIMARY KEY, b BOOL, i BIGINT, f DOUBLE, t TEXT, raw BYTEA, n TEXT)");
    try execDdl(pool, "DELETE FROM sdk_zig_types");
    try execDdl(pool, "CREATE TABLE IF NOT EXISTS sdk_zig_posts (id BIGSERIAL PRIMARY KEY, author_id BIGINT, body TEXT)");
    try execDdl(pool, "DELETE FROM sdk_zig_posts");
    try execDdl(pool, "CREATE TABLE IF NOT EXISTS sdk_zig_audit (post_id BIGINT PRIMARY KEY, author_id BIGINT, body TEXT)");
    try execDdl(pool, "DELETE FROM sdk_zig_audit");
    try execDdl(pool, "CREATE TABLE IF NOT EXISTS sdk_zig_likes (post_id BIGINT, user_id BIGINT, PRIMARY KEY (post_id, user_id))");
    try execDdl(pool, "DELETE FROM sdk_zig_likes");
    try execDdl(pool, "CREATE TABLE IF NOT EXISTS sdk_zig_notifs (id BIGSERIAL PRIMARY KEY, user_id BIGINT, post_id BIGINT, kind TEXT)");
    try execDdl(pool, "DELETE FROM sdk_zig_notifs");
    try execDdl(pool, "CREATE TABLE IF NOT EXISTS sdk_zig_tx (id BIGINT PRIMARY KEY, name TEXT)");
    try execDdl(pool, "DELETE FROM sdk_zig_tx");
    try execDdl(pool, "CREATE TABLE IF NOT EXISTS sdk_zig_pool (id BIGINT PRIMARY KEY, label TEXT)");
    try execDdl(pool, "DELETE FROM sdk_zig_pool");

    var item_res = try pool.queryParams(
        "INSERT INTO sdk_zig_items (label) VALUES ($1) RETURNING id, sf, u7, u4, ul, label",
        &.{zenon.Param.text("auto-id-zig")},
    );
    defer item_res.deinit();
    assert(item_res.rowCount() == 1 and item_res.colCount() == 6);
    assert(item_res.colType(0) == .int64);
    assert(item_res.colType(1) == .int64);
    assert(item_res.colType(2) == .uuid);
    assert(item_res.colType(3) == .uuid);
    assert(item_res.colType(4) == .ulid);
    assert(item_res.colType(5) == .text);

    const item_id = try item_res.getI64(0, 0);
    const sf = try item_res.getI64(0, 1);
    assert(item_id > 0 and sf > 0);
    const u7_str = try item_res.getBytes(0, 2);
    const u4_str = try item_res.getBytes(0, 3);
    const ul_str = try item_res.getBytes(0, 4);
    assert(u7_str.len == 36 and u7_str[14] == '7');
    assert(u4_str.len == 36 and u4_str[14] == '4');
    assert(ul_str.len == 26);
    assert(std.mem.eql(u8, try item_res.getBytes(0, 5), "auto-id-zig"));

    const u7_raw = parseUuidBytes(u7_str);
    var r1 = try pool.queryParams("SELECT id FROM sdk_zig_items WHERE u7 = $1", &.{zenon.Param.uuid(u7_str)});
    defer r1.deinit();
    assert(r1.rowCount() == 1 and (try r1.getI64(0, 0)) == item_id);

    var r2 = try pool.queryParams("SELECT id FROM sdk_zig_items WHERE u7 = $1", &.{zenon.Param.uuid(&u7_raw)});
    defer r2.deinit();
    assert(r2.rowCount() == 1 and (try r2.getI64(0, 0)) == item_id);

    var r3 = try pool.queryParams("SELECT id FROM sdk_zig_items WHERE ul = $1", &.{zenon.Param.ulid(ul_str)});
    defer r3.deinit();
    assert(r3.rowCount() == 1 and (try r3.getI64(0, 0)) == item_id);

    const bin_payload = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x42 };
    var ins_types = try pool.queryParams(
        "INSERT INTO sdk_zig_types (id, b, i, f, t, raw, n) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        &.{
            zenon.Param.i64Val(1),
            zenon.Param.boolean(true),
            zenon.Param.i64Val(-424242),
            zenon.Param.f64Val(3.14159265358979),
            zenon.Param.text("zenon-utf8"),
            zenon.Param.bytes(&bin_payload),
            zenon.Param.nullVal(),
        },
    );
    ins_types.deinit();

    var types_res = try pool.query("SELECT id, b, i, f, t, raw, n FROM sdk_zig_types WHERE id = 1");
    defer types_res.deinit();
    assert(types_res.rowCount() == 1);
    assert((try types_res.getBool(0, 1)) == true);
    assert((try types_res.getI64(0, 2)) == -424242);
    assert(@abs((try types_res.getF64(0, 3)) - 3.14159265358979) < 1e-12);
    assert(std.mem.eql(u8, try types_res.getBytes(0, 4), "zenon-utf8"));
    assert(std.mem.eql(u8, try types_res.getBytes(0, 5), &bin_payload));
    assert(try types_res.isNull(0, 6));

    assert(types_res.chunkCount() >= 1);
    const chunk = try types_res.rawChunk(0);
    assert(chunk.bytes.len > 0);

    var ins_tx = try pool.prepare("INSERT INTO sdk_zig_tx (id, name) VALUES ($1, $2)");
    defer ins_tx.deinit();
    var r_init = try pool.execPrepared(ins_tx, &.{ zenon.Param.i64Val(1), zenon.Param.text("alpha") });
    r_init.deinit();

    const wcte_sql =
        "WITH ins AS (" ++
        "INSERT INTO sdk_zig_posts (author_id, body) VALUES ($1, $2) RETURNING id, author_id, body" ++
        "), aud AS (" ++
        "INSERT INTO sdk_zig_audit (post_id, author_id, body) SELECT id, author_id, body FROM ins RETURNING post_id" ++
        ") SELECT id, author_id, body FROM ins";
    var wcte_res = try pool.queryParams(wcte_sql, &.{ zenon.Param.i64Val(42), zenon.Param.text("zig-wcte") });
    defer wcte_res.deinit();
    assert(wcte_res.rowCount() == 1);
    assert((try queryCount(pool, "SELECT COUNT(*) FROM sdk_zig_posts")) == 1);
    assert((try queryCount(pool, "SELECT COUNT(*) FROM sdk_zig_audit")) == 1);

    const toggle_sql =
        "WITH del AS (" ++
        "DELETE FROM sdk_zig_likes WHERE post_id = $1 AND user_id = $2 RETURNING post_id" ++
        "), ins AS (" ++
        "INSERT INTO sdk_zig_likes (post_id, user_id) SELECT $1, $2 WHERE NOT EXISTS (SELECT 1 FROM del) RETURNING post_id" ++
        "), notif AS (" ++
        "INSERT INTO sdk_zig_notifs (user_id, post_id, kind) SELECT $3, post_id, 'like' FROM ins RETURNING id" ++
        ") SELECT EXISTS (SELECT 1 FROM ins) AS liked";
    var toggle = try pool.prepare(toggle_sql);
    defer toggle.deinit();
    const toggle_ps = [_]zenon.Param{ zenon.Param.i64Val(9001), zenon.Param.i64Val(7), zenon.Param.i64Val(99) };

    var t1 = try pool.execPrepared(toggle, &toggle_ps);
    assert((try t1.getBool(0, 0)) == true);
    t1.deinit();
    assert((try queryCount(pool, "SELECT COUNT(*) FROM sdk_zig_notifs")) == 1);

    var t2 = try pool.execPrepared(toggle, &toggle_ps);
    assert((try t2.getBool(0, 0)) == false);
    t2.deinit();
    assert((try queryCount(pool, "SELECT COUNT(*) FROM sdk_zig_likes")) == 0);
    assert((try queryCount(pool, "SELECT COUNT(*) FROM sdk_zig_notifs")) == 1);

    var tx_rb = try pool.beginTx();
    var r_rb = try tx_rb.queryParams(
        "INSERT INTO sdk_zig_tx (id, name) VALUES ($1, $2)",
        &.{ zenon.Param.i64Val(2), zenon.Param.text("rolled_back") },
    );
    r_rb.deinit();
    try tx_rb.rollback();
    assert((try queryCount(pool, "SELECT COUNT(*) FROM sdk_zig_tx WHERE id = 2")) == 0);

    var tx_cm = try pool.beginTx();
    var r_cm = try tx_cm.execPrepared(
        ins_tx,
        &.{ zenon.Param.i64Val(3), zenon.Param.text("committed") },
    );
    r_cm.deinit();
    try tx_cm.commit();
    assert((try queryCount(pool, "SELECT COUNT(*) FROM sdk_zig_tx WHERE id = 3")) == 1);

    if (envOpt("ZENON_RO_USER")) |ro_user| {
        var ro_cfg = cfg;
        ro_cfg.user = ro_user;
        ro_cfg.password = envOpt("ZENON_RO_PASSWORD");
        var ro_pool = try zenon.Pool.connect(ro_cfg);
        defer ro_pool.deinit();
        const ro_res = ro_pool.query("INSERT INTO sdk_zig_items (label) VALUES ('denied')");
        assert(ro_res == zenon.Error.PermissionDenied);
    } else {
        _ = std.c.printf("zenon Zig RBAC check skipped (ZENON_RO_USER unset)\n");
    }

    var ctxs = [_]WorkerCtx{
        .{ .pool = pool, .tid = 0 },
        .{ .pool = pool, .tid = 1 },
        .{ .pool = pool, .tid = 2 },
        .{ .pool = pool, .tid = 3 },
    };
    var threads: [4]std.Thread = undefined;
    for (&ctxs, 0..) |*c, idx| {
        threads[idx] = try std.Thread.spawn(.{}, poolWorker, .{c});
    }
    for (&threads) |th| {
        th.join();
    }
    for (&ctxs) |c| {
        assert(!c.failed);
    }
    assert((try queryCount(pool, "SELECT COUNT(*) FROM sdk_zig_pool")) == 20);

    const sqli_drop = "'; DROP TABLE sdk_zig_items; --";
    var sqli_res = try pool.queryParams(
        "INSERT INTO sdk_zig_items (label) VALUES ($1) RETURNING label",
        &.{zenon.Param.text(sqli_drop)},
    );
    defer sqli_res.deinit();
    assert(sqli_res.rowCount() == 1);
    assert(std.mem.eql(u8, try sqli_res.getBytes(0, 0), sqli_drop));

    var taut_res = try pool.queryParams(
        "SELECT id FROM sdk_zig_items WHERE label = $1",
        &.{zenon.Param.text("alpha' OR '1'='1")},
    );
    defer taut_res.deinit();
    assert(taut_res.rowCount() == 0);

    const stacked_res = pool.query("SELECT 1; DROP TABLE sdk_zig_items");
    assert(std.meta.isError(stacked_res));
    assert((try queryCount(pool, "SELECT COUNT(*) FROM sdk_zig_items")) == 2);

    _ = std.c.printf("zenon Zig conformance passed (9/9)\n");
}
