package zenon

/*
#cgo CFLAGS: -I${SRCDIR}
#cgo LDFLAGS: -L${SRCDIR}/../target/release -L/usr/local/lib -lzenon -Wl,-rpath,${SRCDIR}/../target/release -Wl,-rpath,/usr/local/lib
#include <stdlib.h>
#include "zenon.h"
*/
import "C"

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"
)

type Status int32

const (
	StatusOK               Status = C.ZENON_OK
	StatusInvalidArg       Status = C.ZENON_INVALID_ARG
	StatusIO               Status = C.ZENON_IO
	StatusAuthFailed       Status = C.ZENON_AUTH_FAILED
	StatusPermissionDenied Status = C.ZENON_PERMISSION_DENIED
	StatusNotFound         Status = C.ZENON_NOT_FOUND
	StatusCorruption       Status = C.ZENON_CORRUPTION
	StatusInternal         Status = C.ZENON_INTERNAL
)

type ColType uint8

const (
	ColNull      ColType = C.ZENON_COL_NULL
	ColBool      ColType = C.ZENON_COL_BOOL
	ColInt64     ColType = C.ZENON_COL_INT64
	ColFloat64   ColType = C.ZENON_COL_FLOAT64
	ColText      ColType = C.ZENON_COL_TEXT
	ColBytes     ColType = C.ZENON_COL_BYTES
	ColTimestamp ColType = C.ZENON_COL_TIMESTAMP
	ColUUID      ColType = C.ZENON_COL_UUID
	ColULID      ColType = C.ZENON_COL_ULID
)

type Error struct {
	Status  Status
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("zenon error (%d): %s", e.Status, e.Message)
}

func Version() string {
	return C.GoString(C.zenon_sdk_version())
}

func statusErr(st C.ZenonStatus) error {
	if st == C.ZENON_OK {
		return nil
	}
	msg := C.GoString(C.zenon_last_error())
	return &Error{Status: Status(st), Message: msg}
}

type Config struct {
	Addr       string
	NsName     string
	User       string
	Password   string
	TLSCaPEM   string
	TLSCertPEM string
	TLSKeyPEM  string
	ServerName string
	MaxConns   uint32
}

type Pool struct {
	ptr *C.ZenonPool
}

type Stmt struct {
	pool *Pool
	ptr  *C.ZenonStmt
}

type Tx struct {
	ptr *C.ZenonTx
}

type Result struct {
	ptr *C.ZenonResult
}

func optCString(s string, cleanup *[]unsafe.Pointer) *C.char {
	if s == "" {
		return nil
	}
	cs := C.CString(s)
	*cleanup = append(*cleanup, unsafe.Pointer(cs))
	return cs
}

func Open(cfg Config) (*Pool, error) {
	var cleanup []unsafe.Pointer
	defer func() {
		for _, p := range cleanup {
			C.free(p)
		}
	}()

	var cCfg C.ZenonConfig
	cCfg.addr = optCString(cfg.Addr, &cleanup)
	cCfg.ns_name = optCString(cfg.NsName, &cleanup)
	cCfg.user = optCString(cfg.User, &cleanup)
	cCfg.password = optCString(cfg.Password, &cleanup)
	cCfg.tls_ca_pem = optCString(cfg.TLSCaPEM, &cleanup)
	cCfg.tls_cert_pem = optCString(cfg.TLSCertPEM, &cleanup)
	cCfg.tls_key_pem = optCString(cfg.TLSKeyPEM, &cleanup)
	cCfg.server_name = optCString(cfg.ServerName, &cleanup)
	cCfg.max_conns = C.uint32_t(cfg.MaxConns)

	var out *C.ZenonPool
	if err := statusErr(C.zenon_pool_connect(&cCfg, &out)); err != nil {
		return nil, err
	}
	return &Pool{ptr: out}, nil
}

func (p *Pool) Close() {
	if p == nil || p.ptr == nil {
		return
	}
	C.zenon_pool_close(p.ptr)
	p.ptr = nil
}

func (p *Pool) Ping() error {
	if p == nil || p.ptr == nil {
		return errors.New("zenon: pool is closed")
	}
	return statusErr(C.zenon_pool_ping(p.ptr))
}

func (p *Pool) Query(sql string) (*Result, error) {
	if p == nil || p.ptr == nil {
		return nil, errors.New("zenon: pool is closed")
	}
	cs := C.CString(sql)
	defer C.free(unsafe.Pointer(cs))

	var out *C.ZenonResult
	if err := statusErr(C.zenon_query(p.ptr, cs, &out)); err != nil {
		return nil, err
	}
	return &Result{ptr: out}, nil
}

func (p *Pool) Exec(sql string) (uint64, error) {
	res, err := p.Query(sql)
	if err != nil {
		return 0, err
	}
	defer res.Close()
	return res.RowsAffected(), nil
}

func (p *Pool) QueryParams(sql string, args ...any) (*Result, error) {
	if p == nil || p.ptr == nil {
		return nil, errors.New("zenon: pool is closed")
	}
	cs := C.CString(sql)
	defer C.free(unsafe.Pointer(cs))

	var pinner runtime.Pinner
	defer pinner.Unpin()
	params, err := buildParams(args, &pinner)
	if err != nil {
		return nil, err
	}
	var paramPtr *C.ZenonParam
	if len(params) > 0 {
		paramPtr = &params[0]
	}
	var out *C.ZenonResult
	if err := statusErr(C.zenon_query_params(p.ptr, cs, paramPtr, C.size_t(len(params)), &out)); err != nil {
		return nil, err
	}
	return &Result{ptr: out}, nil
}

func (p *Pool) ExecParams(sql string, args ...any) (uint64, error) {
	res, err := p.QueryParams(sql, args...)
	if err != nil {
		return 0, err
	}
	defer res.Close()
	return res.RowsAffected(), nil
}

func (p *Pool) Prepare(sql string) (*Stmt, error) {
	if p == nil || p.ptr == nil {
		return nil, errors.New("zenon: pool is closed")
	}
	cs := C.CString(sql)
	defer C.free(unsafe.Pointer(cs))

	var out *C.ZenonStmt
	if err := statusErr(C.zenon_prepare(p.ptr, cs, &out)); err != nil {
		return nil, err
	}
	return &Stmt{pool: p, ptr: out}, nil
}

func (p *Pool) BeginTx() (*Tx, error) {
	if p == nil || p.ptr == nil {
		return nil, errors.New("zenon: pool is closed")
	}
	var out *C.ZenonTx
	if err := statusErr(C.zenon_tx_begin(p.ptr, &out)); err != nil {
		return nil, err
	}
	return &Tx{ptr: out}, nil
}

type Timestamp int64
type UUID string
type ULID string
type UUIDBytes [16]byte
type ULIDBytes [16]byte

func buildParams(args []any, pinner *runtime.Pinner) ([]C.ZenonParam, error) {
	if len(args) == 0 {
		return nil, nil
	}
	params := make([]C.ZenonParam, len(args))
	for i, arg := range args {
		switch v := arg.(type) {
		case nil:
			params[i].tag = C.uint8_t(ColNull)
		case bool:
			params[i].tag = C.uint8_t(ColBool)
			if v {
				params[i].i64_val = 1
			}
		case int:
			params[i].tag = C.uint8_t(ColInt64)
			params[i].i64_val = C.int64_t(v)
		case int32:
			params[i].tag = C.uint8_t(ColInt64)
			params[i].i64_val = C.int64_t(v)
		case int64:
			params[i].tag = C.uint8_t(ColInt64)
			params[i].i64_val = C.int64_t(v)
		case float64:
			params[i].tag = C.uint8_t(ColFloat64)
			params[i].f64_val = C.double(v)
		case Timestamp:
			params[i].tag = C.uint8_t(ColTimestamp)
			params[i].i64_val = C.int64_t(v)
		case UUID:
			params[i].tag = C.uint8_t(ColUUID)
			if len(v) > 0 {
				b := []byte(v)
				pinner.Pin(&b[0])
				params[i].bytes_ptr = (*C.uint8_t)(unsafe.Pointer(&b[0]))
				params[i].bytes_len = C.size_t(len(b))
			}
		case ULID:
			params[i].tag = C.uint8_t(ColULID)
			if len(v) > 0 {
				b := []byte(v)
				pinner.Pin(&b[0])
				params[i].bytes_ptr = (*C.uint8_t)(unsafe.Pointer(&b[0]))
				params[i].bytes_len = C.size_t(len(b))
			}
		case UUIDBytes:
			params[i].tag = C.uint8_t(ColUUID)
			b := make([]byte, 16)
			copy(b, v[:])
			pinner.Pin(&b[0])
			params[i].bytes_ptr = (*C.uint8_t)(unsafe.Pointer(&b[0]))
			params[i].bytes_len = C.size_t(16)
		case ULIDBytes:
			params[i].tag = C.uint8_t(ColULID)
			b := make([]byte, 16)
			copy(b, v[:])
			pinner.Pin(&b[0])
			params[i].bytes_ptr = (*C.uint8_t)(unsafe.Pointer(&b[0]))
			params[i].bytes_len = C.size_t(16)
		case string:
			params[i].tag = C.uint8_t(ColText)
			if len(v) > 0 {
				b := []byte(v)
				pinner.Pin(&b[0])
				params[i].bytes_ptr = (*C.uint8_t)(unsafe.Pointer(&b[0]))
				params[i].bytes_len = C.size_t(len(b))
			}
		case []byte:
			params[i].tag = C.uint8_t(ColBytes)
			if len(v) > 0 {
				pinner.Pin(&v[0])
				params[i].bytes_ptr = (*C.uint8_t)(unsafe.Pointer(&v[0]))
				params[i].bytes_len = C.size_t(len(v))
			}
		default:
			return nil, fmt.Errorf("zenon: unsupported param type %T at index %d", arg, i)
		}
	}
	return params, nil
}

func (s *Stmt) Close() {
	if s == nil || s.ptr == nil {
		return
	}
	C.zenon_stmt_close(s.ptr)
	s.ptr = nil
}

func (s *Stmt) Query(args ...any) (*Result, error) {
	if s == nil || s.ptr == nil || s.pool == nil || s.pool.ptr == nil {
		return nil, errors.New("zenon: statement or pool is closed")
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	params, err := buildParams(args, &pinner)
	if err != nil {
		return nil, err
	}
	var paramPtr *C.ZenonParam
	if len(params) > 0 {
		paramPtr = &params[0]
	}
	var out *C.ZenonResult
	if err := statusErr(C.zenon_exec_prepared(s.pool.ptr, s.ptr, paramPtr, C.size_t(len(params)), &out)); err != nil {
		return nil, err
	}
	return &Result{ptr: out}, nil
}

func (s *Stmt) Exec(args ...any) (uint64, error) {
	res, err := s.Query(args...)
	if err != nil {
		return 0, err
	}
	defer res.Close()
	return res.RowsAffected(), nil
}

func (t *Tx) Query(sql string) (*Result, error) {
	if t == nil || t.ptr == nil {
		return nil, errors.New("zenon: tx is closed")
	}
	cs := C.CString(sql)
	defer C.free(unsafe.Pointer(cs))
	var out *C.ZenonResult
	if err := statusErr(C.zenon_tx_query(t.ptr, cs, &out)); err != nil {
		return nil, err
	}
	return &Result{ptr: out}, nil
}

func (t *Tx) Exec(sql string) (uint64, error) {
	res, err := t.Query(sql)
	if err != nil {
		return 0, err
	}
	defer res.Close()
	return res.RowsAffected(), nil
}

func (t *Tx) QueryParams(sql string, args ...any) (*Result, error) {
	if t == nil || t.ptr == nil {
		return nil, errors.New("zenon: tx is closed")
	}
	cs := C.CString(sql)
	defer C.free(unsafe.Pointer(cs))

	var pinner runtime.Pinner
	defer pinner.Unpin()
	params, err := buildParams(args, &pinner)
	if err != nil {
		return nil, err
	}
	var paramPtr *C.ZenonParam
	if len(params) > 0 {
		paramPtr = &params[0]
	}
	var out *C.ZenonResult
	if err := statusErr(C.zenon_tx_query_params(t.ptr, cs, paramPtr, C.size_t(len(params)), &out)); err != nil {
		return nil, err
	}
	return &Result{ptr: out}, nil
}

func (t *Tx) ExecParams(sql string, args ...any) (uint64, error) {
	res, err := t.QueryParams(sql, args...)
	if err != nil {
		return 0, err
	}
	defer res.Close()
	return res.RowsAffected(), nil
}

func (t *Tx) ExecPrepared(stmt *Stmt, args ...any) (*Result, error) {
	if t == nil || t.ptr == nil {
		return nil, errors.New("zenon: tx is closed")
	}
	if stmt == nil || stmt.ptr == nil {
		return nil, errors.New("zenon: statement is closed")
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	params, err := buildParams(args, &pinner)
	if err != nil {
		return nil, err
	}
	var paramPtr *C.ZenonParam
	if len(params) > 0 {
		paramPtr = &params[0]
	}
	var out *C.ZenonResult
	if err := statusErr(C.zenon_tx_exec_prepared(t.ptr, stmt.ptr, paramPtr, C.size_t(len(params)), &out)); err != nil {
		return nil, err
	}
	return &Result{ptr: out}, nil
}

func (t *Tx) Commit() error {
	if t == nil || t.ptr == nil {
		return errors.New("zenon: tx is closed")
	}
	ptr := t.ptr
	t.ptr = nil
	return statusErr(C.zenon_tx_commit(ptr))
}

func (t *Tx) Rollback() error {
	if t == nil || t.ptr == nil {
		return nil
	}
	ptr := t.ptr
	t.ptr = nil
	return statusErr(C.zenon_tx_rollback(ptr))
}

func (r *Result) Close() {
	if r == nil || r.ptr == nil {
		return
	}
	C.zenon_result_free(r.ptr)
	r.ptr = nil
}

func (r *Result) RowsAffected() uint64 {
	if r == nil || r.ptr == nil {
		return 0
	}
	return uint64(C.zenon_result_rows_affected(r.ptr))
}

func (r *Result) RowCount() int {
	if r == nil || r.ptr == nil {
		return 0
	}
	return int(C.zenon_result_row_count(r.ptr))
}

func (r *Result) ColCount() int {
	if r == nil || r.ptr == nil {
		return 0
	}
	return int(C.zenon_result_col_count(r.ptr))
}

func (r *Result) ColName(col int) string {
	if r == nil || r.ptr == nil || col < 0 {
		return ""
	}
	cs := C.zenon_result_col_name(r.ptr, C.size_t(col))
	if cs == nil {
		return ""
	}
	return C.GoString(cs)
}

func (r *Result) ColType(col int) ColType {
	if r == nil || r.ptr == nil || col < 0 {
		return ColNull
	}
	return ColType(C.zenon_result_col_type(r.ptr, C.size_t(col)))
}

func (r *Result) IsNull(row, col int) bool {
	if r == nil || r.ptr == nil || row < 0 || col < 0 {
		return true
	}
	return C.zenon_result_is_null(r.ptr, C.size_t(row), C.size_t(col)) == 1
}

func (r *Result) GetInt64(row, col int) (int64, error) {
	if r == nil || r.ptr == nil {
		return 0, errors.New("zenon: result is closed")
	}
	var out C.int64_t
	if err := statusErr(C.zenon_result_get_i64(r.ptr, C.size_t(row), C.size_t(col), &out)); err != nil {
		return 0, err
	}
	return int64(out), nil
}

func (r *Result) GetFloat64(row, col int) (float64, error) {
	if r == nil || r.ptr == nil {
		return 0, errors.New("zenon: result is closed")
	}
	var out C.double
	if err := statusErr(C.zenon_result_get_f64(r.ptr, C.size_t(row), C.size_t(col), &out)); err != nil {
		return 0, err
	}
	return float64(out), nil
}

func (r *Result) GetBool(row, col int) (bool, error) {
	if r == nil || r.ptr == nil {
		return false, errors.New("zenon: result is closed")
	}
	var out C.uint8_t
	if err := statusErr(C.zenon_result_get_bool(r.ptr, C.size_t(row), C.size_t(col), &out)); err != nil {
		return false, err
	}
	return out != 0, nil
}

func (r *Result) GetBytes(row, col int) ([]byte, error) {
	if r == nil || r.ptr == nil {
		return nil, errors.New("zenon: result is closed")
	}
	var ptr *C.uint8_t
	var n C.size_t
	if err := statusErr(C.zenon_result_get_bytes(r.ptr, C.size_t(row), C.size_t(col), &ptr, &n)); err != nil {
		return nil, err
	}
	if n == 0 || ptr == nil {
		return []byte{}, nil
	}
	return C.GoBytes(unsafe.Pointer(ptr), C.int(n)), nil
}

func (r *Result) GetString(row, col int) (string, error) {
	b, err := r.GetBytes(row, col)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (r *Result) ChunkCount() int {
	if r == nil || r.ptr == nil {
		return 0
	}
	return int(C.zenon_result_chunk_count(r.ptr))
}

func (r *Result) RawChunk(chunkIdx int) ([]byte, bool, error) {
	if r == nil || r.ptr == nil {
		return nil, false, errors.New("zenon: result is closed")
	}
	var ptr *C.uint8_t
	var n C.size_t
	var colFlag C.uint8_t
	if err := statusErr(C.zenon_result_chunk_raw(r.ptr, C.size_t(chunkIdx), &ptr, &n, &colFlag)); err != nil {
		return nil, false, err
	}
	if n == 0 || ptr == nil {
		return nil, colFlag != 0, nil
	}
	// SAFETY: `ptr` points into `ZenonResult`'s owned raw chunk valid until `r.Close()`.
	view := unsafe.Slice((*byte)(unsafe.Pointer(ptr)), int(n))
	return view, colFlag != 0, nil
}
