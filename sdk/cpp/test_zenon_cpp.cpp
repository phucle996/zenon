#include <array>
#include <atomic>
#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "zenon.hpp"

static void run_abi_check() {
    static_assert(sizeof(ZenonParam) == 40);
    static_assert(sizeof(zenon::Param) == 40);
    assert(zenon::version() == "0.3.0");

    ZenonPool *pool = nullptr;
    assert(::zenon_pool_connect(nullptr, &pool) == ZENON_INVALID_ARG && pool == nullptr);
    assert(!zenon::last_error().empty());
    assert(::zenon_pool_ping(nullptr) == ZENON_INVALID_ARG);

    ZenonResult *res = nullptr;
    assert(::zenon_query(nullptr, "SELECT 1", &res) == ZENON_INVALID_ARG && res == nullptr);
    assert(::zenon_query_params(nullptr, "SELECT $1", nullptr, 0, &res) == ZENON_INVALID_ARG && res == nullptr);
    auto p = zenon::Param::i64(7);
    assert(::zenon_query_params(nullptr, "SELECT $1", &p.raw(), 1, &res) == ZENON_INVALID_ARG && res == nullptr);

    ZenonStmt *stmt = nullptr;
    assert(::zenon_prepare(nullptr, "SELECT $1", &stmt) == ZENON_INVALID_ARG && stmt == nullptr);
    assert(::zenon_exec_prepared(nullptr, nullptr, nullptr, 0, &res) == ZENON_INVALID_ARG && res == nullptr);

    ZenonTx *tx = nullptr;
    assert(::zenon_tx_begin(nullptr, &tx) == ZENON_INVALID_ARG && tx == nullptr);
    assert(::zenon_tx_query(nullptr, "SELECT 1", &res) == ZENON_INVALID_ARG && res == nullptr);
    assert(::zenon_tx_query_params(nullptr, "SELECT $1", nullptr, 0, &res) == ZENON_INVALID_ARG && res == nullptr);
    assert(::zenon_tx_query_params(nullptr, "SELECT $1", &p.raw(), 1, &res) == ZENON_INVALID_ARG && res == nullptr);
    assert(::zenon_tx_exec_prepared(nullptr, nullptr, nullptr, 0, &res) == ZENON_INVALID_ARG && res == nullptr);
    assert(::zenon_tx_commit(nullptr) == ZENON_INVALID_ARG);
    assert(::zenon_tx_rollback(nullptr) == ZENON_INVALID_ARG);

    zenon::Result empty_res;
    assert(empty_res.chunk_count() == 0);
    assert(empty_res.row_count() == 0);
    assert(empty_res.col_count() == 0);
    assert(empty_res.rows_affected() == 0);
    assert(empty_res.col_name(0).empty());
    assert(empty_res.col_type(0) == ZENON_COL_NULL);
    assert(::zenon_result_is_null(nullptr, 0, 0) == -1);

    const uint8_t *ptr = nullptr;
    size_t len = 0;
    uint8_t is_col = 0;
    assert(::zenon_result_chunk_raw(nullptr, 0, &ptr, &len, &is_col) == ZENON_INVALID_ARG);
    int64_t iv = 0;
    double fv = 0.0;
    uint8_t bv = 0;
    assert(::zenon_result_get_i64(nullptr, 0, 0, &iv) == ZENON_INVALID_ARG);
    assert(::zenon_result_get_f64(nullptr, 0, 0, &fv) == ZENON_INVALID_ARG);
    assert(::zenon_result_get_bool(nullptr, 0, 0, &bv) == ZENON_INVALID_ARG);
    assert(::zenon_result_get_bytes(nullptr, 0, 0, &ptr, &len) == ZENON_INVALID_ARG);

    ::zenon_pool_close(nullptr);
    ::zenon_stmt_close(nullptr);
    ::zenon_result_free(nullptr);
    std::cout << "zenon C++20 ABI check passed (v" << zenon::version() << ", 29 symbols verified)\n";
}

static std::string env_or(const char *key, const char *fallback) {
    const char *v = std::getenv(key);
    return (v && v[0] != '\0') ? std::string(v) : std::string(fallback);
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static std::array<uint8_t, 16> parse_uuid_bytes(std::string_view s) {
    assert(s.size() == 36);
    std::array<uint8_t, 16> out{};
    size_t bi = 0;
    for (size_t i = 0; i < s.size();) {
        if (s[i] == '-') {
            ++i;
            continue;
        }
        int hi = hex_nibble(s[i]);
        int lo = hex_nibble(s[i + 1]);
        assert(hi >= 0 && lo >= 0 && bi < 16);
        out[bi++] = static_cast<uint8_t>((hi << 4) | lo);
        i += 2;
    }
    assert(bi == 16);
    return out;
}

static int64_t query_count(const zenon::Pool &pool, std::string_view sql) {
    auto res = pool.query(sql);
    assert(res.row_count() == 1);
    return res.get_i64(0, 0);
}

int main(int argc, char **argv) {
    if (argc > 1 && std::string_view(argv[1]) == "--abi-check") {
        run_abi_check();
        return 0;
    }

    std::string addr = env_or("ZENON_ADDR", "");
    if (addr.empty()) {
        run_abi_check();
        return 0;
    }

    zenon::Config cfg;
    cfg.addr = addr;
    cfg.ns_name = env_or("ZENON_NS", "default");
    cfg.user = env_or("ZENON_USER", "zenon");
    cfg.password = env_or("ZENON_PASSWORD", "");
    cfg.producer_id = env_or("ZENON_PRODUCER", "sdk-cpp-live");
    cfg.tls_ca_pem = env_or("ZENON_CA_PEM", "");
    cfg.tls_cert_pem = env_or("ZENON_CERT_PEM", "");
    cfg.tls_key_pem = env_or("ZENON_KEY_PEM", "");
    cfg.server_name = env_or("ZENON_SERVER_NAME", "");
    cfg.max_conns = 8;

    assert(zenon::version() == "0.3.0");
    auto pool = zenon::Pool::connect(cfg);
    pool.ping();

    pool.query("CREATE TABLE IF NOT EXISTS sdk_cpp_items (id BIGSERIAL PRIMARY KEY, sf SNOWFLAKE, u7 UUID7, u4 UUID4, ul ULID, label TEXT)");
    pool.query("DELETE FROM sdk_cpp_items");
    pool.query("CREATE TABLE IF NOT EXISTS sdk_cpp_types (id BIGINT PRIMARY KEY, b BOOL, i BIGINT, f DOUBLE, t TEXT, raw BYTEA, n TEXT)");
    pool.query("DELETE FROM sdk_cpp_types");
    pool.query("CREATE TABLE IF NOT EXISTS sdk_cpp_posts (id BIGSERIAL PRIMARY KEY, author_id BIGINT, body TEXT)");
    pool.query("DELETE FROM sdk_cpp_posts");
    pool.query("CREATE TABLE IF NOT EXISTS sdk_cpp_audit (post_id BIGINT PRIMARY KEY, author_id BIGINT, body TEXT)");
    pool.query("DELETE FROM sdk_cpp_audit");
    pool.query("CREATE TABLE IF NOT EXISTS sdk_cpp_likes (post_id BIGINT, user_id BIGINT, PRIMARY KEY (post_id, user_id))");
    pool.query("DELETE FROM sdk_cpp_likes");
    pool.query("CREATE TABLE IF NOT EXISTS sdk_cpp_notifs (id BIGSERIAL PRIMARY KEY, user_id BIGINT, post_id BIGINT, kind TEXT)");
    pool.query("DELETE FROM sdk_cpp_notifs");
    pool.query("CREATE TABLE IF NOT EXISTS sdk_cpp_tx (id BIGINT PRIMARY KEY, name TEXT)");
    pool.query("DELETE FROM sdk_cpp_tx");
    pool.query("CREATE TABLE IF NOT EXISTS sdk_cpp_pool (id BIGINT PRIMARY KEY, label TEXT)");
    pool.query("DELETE FROM sdk_cpp_pool");

    std::string_view item_label = "auto-id-cpp";
    auto item_p = std::array{ zenon::Param::text(item_label) };
    auto item_res = pool.query_params(
        "INSERT INTO sdk_cpp_items (label) VALUES ($1) RETURNING id, sf, u7, u4, ul, label",
        item_p
    );
    assert(item_res.row_count() == 1 && item_res.col_count() == 6);
    assert(item_res.col_type(0) == ZENON_COL_INT64);
    assert(item_res.col_type(1) == ZENON_COL_INT64);
    assert(item_res.col_type(2) == ZENON_COL_UUID);
    assert(item_res.col_type(3) == ZENON_COL_UUID);
    assert(item_res.col_type(4) == ZENON_COL_ULID);
    assert(item_res.col_type(5) == ZENON_COL_TEXT);

    int64_t item_id = item_res.get_i64(0, 0);
    int64_t sf = item_res.get_i64(0, 1);
    assert(item_id > 0 && sf > 0);
    std::string u7_str(item_res.get_str(0, 2));
    std::string u4_str(item_res.get_str(0, 3));
    std::string ul_str(item_res.get_str(0, 4));
    assert(u7_str.size() == 36 && u7_str[14] == '7');
    assert(u4_str.size() == 36 && u4_str[14] == '4');
    assert(ul_str.size() == 26);
    assert(item_res.get_str(0, 5) == item_label);

    auto u7_raw = parse_uuid_bytes(u7_str);
    auto r1 = pool.query_params("SELECT id FROM sdk_cpp_items WHERE u7 = $1", std::array{ zenon::Param::uuid(u7_str) });
    assert(r1.row_count() == 1 && r1.get_i64(0, 0) == item_id);
    auto r2 = pool.query_params("SELECT id FROM sdk_cpp_items WHERE u7 = $1", std::array{ zenon::Param::uuid(std::span<const uint8_t>(u7_raw)) });
    assert(r2.row_count() == 1 && r2.get_i64(0, 0) == item_id);
    auto r3 = pool.query_params("SELECT id FROM sdk_cpp_items WHERE ul = $1", std::array{ zenon::Param::ulid(ul_str) });
    assert(r3.row_count() == 1 && r3.get_i64(0, 0) == item_id);

    const std::array<uint8_t, 6> bin{ 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x42 };
    auto types_ps = std::array{
        zenon::Param::i64(1),
        zenon::Param::boolean(true),
        zenon::Param::i64(-424242),
        zenon::Param::f64(3.14159265358979),
        zenon::Param::text("zenon-utf8"),
        zenon::Param::bytes(bin),
        zenon::Param::null(),
    };
    pool.query_params(
        "INSERT INTO sdk_cpp_types (id, b, i, f, t, raw, n) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        types_ps
    );

    auto types_res = pool.query("SELECT id, b, i, f, t, raw, n FROM sdk_cpp_types WHERE id = 1");
    assert(types_res.row_count() == 1);
    assert(types_res.get_bool(0, 1) == true);
    assert(types_res.get_i64(0, 2) == -424242);
    assert(std::fabs(types_res.get_f64(0, 3) - 3.14159265358979) < 1e-12);
    assert(types_res.get_str(0, 4) == "zenon-utf8");
    auto got_raw = types_res.get_bytes(0, 5);
    assert(got_raw.size() == bin.size() && std::memcmp(got_raw.data(), bin.data(), bin.size()) == 0);
    assert(types_res.is_null(0, 6));

    assert(types_res.chunk_count() >= 1);
    auto chunk = types_res.raw_chunk(0);
    assert(chunk.ptr != nullptr && chunk.len > 0);

    auto ins_tx = pool.prepare("INSERT INTO sdk_cpp_tx (id, name) VALUES ($1, $2)");
    pool.exec_prepared(ins_tx, std::array{ zenon::Param::i64(1), zenon::Param::text("alpha") });

    const char *wcte_sql =
        "WITH ins AS ("
        "INSERT INTO sdk_cpp_posts (author_id, body) VALUES ($1, $2) RETURNING id, author_id, body"
        "), aud AS ("
        "INSERT INTO sdk_cpp_audit (post_id, author_id, body) SELECT id, author_id, body FROM ins RETURNING post_id"
        ") SELECT id, author_id, body FROM ins";
    auto wcte_res = pool.query_params(wcte_sql, std::array{ zenon::Param::i64(42), zenon::Param::text("cpp-wcte") });
    assert(wcte_res.row_count() == 1);
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_cpp_posts") == 1);
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_cpp_audit") == 1);

    const char *toggle_sql =
        "WITH del AS ("
        "DELETE FROM sdk_cpp_likes WHERE post_id = $1 AND user_id = $2 RETURNING post_id"
        "), ins AS ("
        "INSERT INTO sdk_cpp_likes (post_id, user_id) SELECT $1, $2 WHERE NOT EXISTS (SELECT 1 FROM del) RETURNING post_id"
        "), notif AS ("
        "INSERT INTO sdk_cpp_notifs (user_id, post_id, kind) SELECT $3, post_id, 'like' FROM ins RETURNING id"
        ") SELECT EXISTS (SELECT 1 FROM ins) AS liked";
    auto toggle = pool.prepare(toggle_sql);
    auto toggle_ps = std::array{ zenon::Param::i64(9001), zenon::Param::i64(7), zenon::Param::i64(99) };
    assert(pool.exec_prepared(toggle, toggle_ps).get_bool(0, 0) == true);
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_cpp_notifs") == 1);
    assert(pool.exec_prepared(toggle, toggle_ps).get_bool(0, 0) == false);
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_cpp_likes") == 0);
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_cpp_notifs") == 1);

    {
        auto tx_rb = pool.begin_tx();
        tx_rb.query_params(
            "INSERT INTO sdk_cpp_tx (id, name) VALUES ($1, $2)",
            std::array{ zenon::Param::i64(2), zenon::Param::text("rolled_back") }
        );
        tx_rb.rollback();
    }
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_cpp_tx WHERE id = 2") == 0);

    {
        auto tx_auto_rb = pool.begin_tx();
        tx_auto_rb.query_params(
            "INSERT INTO sdk_cpp_tx (id, name) VALUES ($1, $2)",
            std::array{ zenon::Param::i64(4), zenon::Param::text("raii_rb") }
        );
    }
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_cpp_tx WHERE id = 4") == 0);

    {
        auto tx_cm = pool.begin_tx();
        tx_cm.exec_prepared(
            ins_tx,
            std::array{ zenon::Param::i64(3), zenon::Param::text("committed") }
        );
        tx_cm.commit();
    }
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_cpp_tx WHERE id = 3") == 1);

    std::string ro_user = env_or("ZENON_RO_USER", "");
    std::string ro_pw = env_or("ZENON_RO_PASSWORD", "");
    if (!ro_user.empty()) {
        auto ro_cfg = cfg;
        ro_cfg.user = ro_user;
        ro_cfg.password = ro_pw;
        auto ro_pool = zenon::Pool::connect(ro_cfg);
        bool denied = false;
        try {
            (void)ro_pool.query("INSERT INTO sdk_cpp_items (label) VALUES ('denied')");
        } catch (const zenon::Error &e) {
            denied = (e.status() == ZENON_PERMISSION_DENIED);
        }
        assert(denied);
    } else {
        std::cout << "zenon C++20 RBAC check skipped (ZENON_RO_USER unset)\n";
    }

    std::atomic<bool> failed{false};
    std::vector<std::thread> threads;
    threads.reserve(4);
    for (int64_t t = 0; t < 4; ++t) {
        threads.emplace_back([&pool, &failed, t]() {
            try {
                for (int64_t i = 0; i < 5; ++i) {
                    std::string label = "t" + std::to_string(t) + "-" + std::to_string(i);
                    auto ps = std::array{ zenon::Param::i64(t * 100 + i), zenon::Param::text(label) };
                    (void)pool.query_params("INSERT INTO sdk_cpp_pool (id, label) VALUES ($1, $2)", ps);
                }
            } catch (const std::exception &e) {
                std::cerr << "thread " << t << " failed: " << e.what() << "\n";
                failed.store(true);
            }
        });
    }
    for (auto &th : threads) {
        th.join();
    }
    assert(!failed.load());
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_cpp_pool") == 20);

    constexpr std::string_view sqli_drop = "'; DROP TABLE sdk_cpp_items; --";
    auto sqli_res = pool.query_params(
        "INSERT INTO sdk_cpp_items (label) VALUES ($1) RETURNING label",
        std::array{ zenon::Param::text(sqli_drop) }
    );
    assert(sqli_res.row_count() == 1);
    assert(sqli_res.get_str(0, 0) == sqli_drop);

    auto taut_res = pool.query_params(
        "SELECT id FROM sdk_cpp_items WHERE label = $1",
        std::array{ zenon::Param::text("alpha' OR '1'='1") }
    );
    assert(taut_res.row_count() == 0);

    bool stacked_rejected = false;
    try {
        (void)pool.query("SELECT 1; DROP TABLE sdk_cpp_items");
    } catch (const zenon::Error &) {
        stacked_rejected = true;
    }
    assert(stacked_rejected);
    assert(query_count(pool, "SELECT COUNT(*) FROM sdk_cpp_items") == 2);

    std::cout << "zenon C++20 conformance passed (9/9)\n";
    return 0;
}
