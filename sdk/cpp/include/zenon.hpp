#ifndef ZENON_HPP
#define ZENON_HPP

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

#include "zenon.h"

namespace zenon {

inline std::string_view version() noexcept {
    const char *v = ::zenon_sdk_version();
    return v ? std::string_view(v) : std::string_view();
}

inline std::string last_error() {
    const char *e = ::zenon_last_error();
    return e ? std::string(e) : std::string();
}

class Error : public std::runtime_error {
public:
    Error(ZenonStatus status, std::string msg)
        : std::runtime_error(std::move(msg)), status_(status) {}

    ZenonStatus status() const noexcept { return status_; }

private:
    ZenonStatus status_;
};

inline void throw_if_err(ZenonStatus st) {
    if (st != ZENON_OK) {
        throw Error(st, last_error());
    }
}

struct Config {
    std::string addr;
    std::string ns_name = "default";
    std::string user = "zenon";
    std::string password;
    std::string producer_id;
    std::string tls_ca_pem;
    std::string tls_cert_pem;
    std::string tls_key_pem;
    std::string server_name;
    uint32_t max_conns = 8;
};

struct RawChunk {
    const uint8_t *ptr = nullptr;
    size_t len = 0;
    bool is_columnar = false;
};

class Param {
public:
    Param() noexcept : raw_{} {}

    static Param null() noexcept {
        Param p;
        p.raw_.tag = ZENON_COL_NULL;
        return p;
    }

    static Param boolean(bool v) noexcept {
        Param p;
        p.raw_.tag = ZENON_COL_BOOL;
        p.raw_.i64_val = v ? 1 : 0;
        return p;
    }

    static Param i64(int64_t v) noexcept {
        Param p;
        p.raw_.tag = ZENON_COL_INT64;
        p.raw_.i64_val = v;
        return p;
    }

    static Param f64(double v) noexcept {
        Param p;
        p.raw_.tag = ZENON_COL_FLOAT64;
        p.raw_.f64_val = v;
        return p;
    }

    static Param text(std::string_view s) noexcept {
        Param p;
        p.raw_.tag = ZENON_COL_TEXT;
        p.raw_.bytes_ptr = s.empty() ? nullptr : reinterpret_cast<const uint8_t *>(s.data());
        p.raw_.bytes_len = s.size();
        return p;
    }

    static Param bytes(std::span<const uint8_t> b) noexcept {
        Param p;
        p.raw_.tag = ZENON_COL_BYTES;
        p.raw_.bytes_ptr = b.empty() ? nullptr : b.data();
        p.raw_.bytes_len = b.size();
        return p;
    }

    static Param timestamp(int64_t v) noexcept {
        Param p;
        p.raw_.tag = ZENON_COL_TIMESTAMP;
        p.raw_.i64_val = v;
        return p;
    }

    static Param uuid(std::string_view s) noexcept {
        Param p;
        p.raw_.tag = ZENON_COL_UUID;
        p.raw_.bytes_ptr = s.empty() ? nullptr : reinterpret_cast<const uint8_t *>(s.data());
        p.raw_.bytes_len = s.size();
        return p;
    }

    static Param uuid(std::span<const uint8_t> b) noexcept {
        Param p;
        p.raw_.tag = ZENON_COL_UUID;
        p.raw_.bytes_ptr = b.empty() ? nullptr : b.data();
        p.raw_.bytes_len = b.size();
        return p;
    }

    static Param ulid(std::string_view s) noexcept {
        Param p;
        p.raw_.tag = ZENON_COL_ULID;
        p.raw_.bytes_ptr = s.empty() ? nullptr : reinterpret_cast<const uint8_t *>(s.data());
        p.raw_.bytes_len = s.size();
        return p;
    }

    static Param ulid(std::span<const uint8_t> b) noexcept {
        Param p;
        p.raw_.tag = ZENON_COL_ULID;
        p.raw_.bytes_ptr = b.empty() ? nullptr : b.data();
        p.raw_.bytes_len = b.size();
        return p;
    }

    const ZenonParam &raw() const noexcept { return raw_; }

private:
    ZenonParam raw_;
};

static_assert(sizeof(Param) == sizeof(ZenonParam));
static_assert(sizeof(ZenonParam) == 40);

class Result {
public:
    explicit Result(ZenonResult *res = nullptr) noexcept : res_(res) {}
    ~Result() { ::zenon_result_free(res_); }

    Result(const Result &) = delete;
    Result &operator=(const Result &) = delete;

    Result(Result &&other) noexcept : res_(std::exchange(other.res_, nullptr)) {}
    Result &operator=(Result &&other) noexcept {
        if (this != &other) {
            ::zenon_result_free(res_);
            res_ = std::exchange(other.res_, nullptr);
        }
        return *this;
    }

    size_t row_count() const noexcept { return ::zenon_result_row_count(res_); }
    size_t col_count() const noexcept { return ::zenon_result_col_count(res_); }
    uint64_t rows_affected() const noexcept { return ::zenon_result_rows_affected(res_); }
    size_t chunk_count() const noexcept { return ::zenon_result_chunk_count(res_); }

    std::string_view col_name(size_t col_idx) const noexcept {
        const char *name = ::zenon_result_col_name(res_, col_idx);
        return name ? std::string_view(name) : std::string_view();
    }

    ZenonColType col_type(size_t col_idx) const noexcept {
        return static_cast<ZenonColType>(::zenon_result_col_type(res_, col_idx));
    }

    bool is_null(size_t row_idx, size_t col_idx) const {
        int32_t v = ::zenon_result_is_null(res_, row_idx, col_idx);
        if (v < 0) {
            throw Error(ZENON_INVALID_ARG, "result cell out of bounds");
        }
        return v != 0;
    }

    int64_t get_i64(size_t row_idx, size_t col_idx) const {
        int64_t out = 0;
        throw_if_err(::zenon_result_get_i64(res_, row_idx, col_idx, &out));
        return out;
    }

    double get_f64(size_t row_idx, size_t col_idx) const {
        double out = 0.0;
        throw_if_err(::zenon_result_get_f64(res_, row_idx, col_idx, &out));
        return out;
    }

    bool get_bool(size_t row_idx, size_t col_idx) const {
        uint8_t out = 0;
        throw_if_err(::zenon_result_get_bool(res_, row_idx, col_idx, &out));
        return out != 0;
    }

    std::span<const uint8_t> get_bytes(size_t row_idx, size_t col_idx) const {
        const uint8_t *ptr = nullptr;
        size_t len = 0;
        throw_if_err(::zenon_result_get_bytes(res_, row_idx, col_idx, &ptr, &len));
        return {ptr, len};
    }

    std::string_view get_str(size_t row_idx, size_t col_idx) const {
        auto b = get_bytes(row_idx, col_idx);
        return {reinterpret_cast<const char *>(b.data()), b.size()};
    }

    RawChunk raw_chunk(size_t chunk_idx) const {
        RawChunk out;
        uint8_t is_col = 0;
        throw_if_err(::zenon_result_chunk_raw(res_, chunk_idx, &out.ptr, &out.len, &is_col));
        out.is_columnar = is_col != 0;
        return out;
    }

    const ZenonResult *raw() const noexcept { return res_; }

private:
    ZenonResult *res_;
};

class Stmt {
public:
    explicit Stmt(ZenonStmt *stmt = nullptr) noexcept : stmt_(stmt) {}
    ~Stmt() { ::zenon_stmt_close(stmt_); }

    Stmt(const Stmt &) = delete;
    Stmt &operator=(const Stmt &) = delete;

    Stmt(Stmt &&other) noexcept : stmt_(std::exchange(other.stmt_, nullptr)) {}
    Stmt &operator=(Stmt &&other) noexcept {
        if (this != &other) {
            ::zenon_stmt_close(stmt_);
            stmt_ = std::exchange(other.stmt_, nullptr);
        }
        return *this;
    }

    const ZenonStmt *raw() const noexcept { return stmt_; }

private:
    ZenonStmt *stmt_;
};

class Tx {
public:
    explicit Tx(ZenonTx *tx = nullptr) noexcept : tx_(tx) {}
    ~Tx() {
        if (tx_ != nullptr) {
            ::zenon_tx_rollback(std::exchange(tx_, nullptr));
        }
    }

    Tx(const Tx &) = delete;
    Tx &operator=(const Tx &) = delete;

    Tx(Tx &&other) noexcept : tx_(std::exchange(other.tx_, nullptr)) {}
    Tx &operator=(Tx &&other) noexcept {
        if (this != &other) {
            if (tx_ != nullptr) {
                ::zenon_tx_rollback(tx_);
            }
            tx_ = std::exchange(other.tx_, nullptr);
        }
        return *this;
    }

    Result query(std::string_view sql) {
        std::string sql_z(sql);
        ZenonResult *out = nullptr;
        throw_if_err(::zenon_tx_query(tx_, sql_z.c_str(), &out));
        return Result(out);
    }

    Result query_params(std::string_view sql, std::span<const Param> params) {
        std::string sql_z(sql);
        ZenonResult *out = nullptr;
        const ZenonParam *ptr = params.empty() ? nullptr : &params.data()->raw();
        throw_if_err(::zenon_tx_query_params(tx_, sql_z.c_str(), ptr, params.size(), &out));
        return Result(out);
    }

    Result exec_prepared(const Stmt &stmt, std::span<const Param> params) {
        ZenonResult *out = nullptr;
        const ZenonParam *ptr = params.empty() ? nullptr : &params.data()->raw();
        throw_if_err(::zenon_tx_exec_prepared(tx_, stmt.raw(), ptr, params.size(), &out));
        return Result(out);
    }

    void commit() {
        if (tx_ == nullptr) {
            throw Error(ZENON_INVALID_ARG, "transaction already closed");
        }
        throw_if_err(::zenon_tx_commit(std::exchange(tx_, nullptr)));
    }

    void rollback() {
        if (tx_ == nullptr) {
            throw Error(ZENON_INVALID_ARG, "transaction already closed");
        }
        throw_if_err(::zenon_tx_rollback(std::exchange(tx_, nullptr)));
    }

    ZenonTx *raw() const noexcept { return tx_; }

private:
    ZenonTx *tx_;
};

class Pool {
public:
    explicit Pool(ZenonPool *pool = nullptr) noexcept : pool_(pool) {}
    ~Pool() { close(); }

    Pool(const Pool &) = delete;
    Pool &operator=(const Pool &) = delete;

    Pool(Pool &&other) noexcept : pool_(std::exchange(other.pool_, nullptr)) {}
    Pool &operator=(Pool &&other) noexcept {
        if (this != &other) {
            close();
            pool_ = std::exchange(other.pool_, nullptr);
        }
        return *this;
    }

    static Pool connect(const Config &cfg) {
        ZenonConfig c{};
        c.addr = cfg.addr.c_str();
        c.ns_name = cfg.ns_name.c_str();
        c.user = cfg.user.c_str();
        c.password = cfg.password.empty() ? nullptr : cfg.password.c_str();
        c.producer_id = cfg.producer_id.empty() ? nullptr : cfg.producer_id.c_str();
        c.tls_ca_pem = cfg.tls_ca_pem.empty() ? nullptr : cfg.tls_ca_pem.c_str();
        c.tls_cert_pem = cfg.tls_cert_pem.empty() ? nullptr : cfg.tls_cert_pem.c_str();
        c.tls_key_pem = cfg.tls_key_pem.empty() ? nullptr : cfg.tls_key_pem.c_str();
        c.server_name = cfg.server_name.empty() ? nullptr : cfg.server_name.c_str();
        c.max_conns = cfg.max_conns;
        ZenonPool *out = nullptr;
        throw_if_err(::zenon_pool_connect(&c, &out));
        return Pool(out);
    }

    void ping() const {
        throw_if_err(::zenon_pool_ping(pool_));
    }

    Result query(std::string_view sql) const {
        std::string sql_z(sql);
        ZenonResult *out = nullptr;
        throw_if_err(::zenon_query(pool_, sql_z.c_str(), &out));
        return Result(out);
    }

    Result query_params(std::string_view sql, std::span<const Param> params) const {
        std::string sql_z(sql);
        ZenonResult *out = nullptr;
        const ZenonParam *ptr = params.empty() ? nullptr : &params.data()->raw();
        throw_if_err(::zenon_query_params(pool_, sql_z.c_str(), ptr, params.size(), &out));
        return Result(out);
    }

    Stmt prepare(std::string_view sql) const {
        std::string sql_z(sql);
        ZenonStmt *out = nullptr;
        throw_if_err(::zenon_prepare(pool_, sql_z.c_str(), &out));
        return Stmt(out);
    }

    Result exec_prepared(const Stmt &stmt, std::span<const Param> params) const {
        ZenonResult *out = nullptr;
        const ZenonParam *ptr = params.empty() ? nullptr : &params.data()->raw();
        throw_if_err(::zenon_exec_prepared(pool_, stmt.raw(), ptr, params.size(), &out));
        return Result(out);
    }

    Tx begin_tx() const {
        ZenonTx *out = nullptr;
        throw_if_err(::zenon_tx_begin(pool_, &out));
        return Tx(out);
    }

    void close() noexcept {
        if (pool_ != nullptr) {
            ::zenon_pool_close(std::exchange(pool_, nullptr));
        }
    }

    ZenonPool *raw() const noexcept { return pool_; }

private:
    ZenonPool *pool_;
};

}

#endif
