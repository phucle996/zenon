from __future__ import annotations

import ctypes
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional, Sequence, Tuple, Union

ZENON_OK = 0
ZENON_INVALID_ARG = 1
ZENON_IO = 2
ZENON_AUTH_FAILED = 3
ZENON_PERMISSION_DENIED = 4
ZENON_NOT_FOUND = 5
ZENON_CORRUPTION = 6
ZENON_INTERNAL = 7

COL_NULL = 0
COL_BOOL = 1
COL_INT64 = 2
COL_FLOAT64 = 3
COL_TEXT = 4
COL_BYTES = 5
COL_TIMESTAMP = 6
COL_UUID = 7
COL_ULID = 8


class ZenonError(RuntimeError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"zenon error ({status}): {message}")
        self.status = status
        self.message = message


@dataclass(frozen=True)
class UUID:
    value: Union[str, bytes]


@dataclass(frozen=True)
class ULID:
    value: Union[str, bytes]


class _CZenonConfig(ctypes.Structure):
    _fields_ = [
        ("addr", ctypes.c_char_p),
        ("ns_name", ctypes.c_char_p),
        ("user", ctypes.c_char_p),
        ("password", ctypes.c_char_p),
        ("producer_id", ctypes.c_char_p),
        ("tls_ca_pem", ctypes.c_char_p),
        ("tls_cert_pem", ctypes.c_char_p),
        ("tls_key_pem", ctypes.c_char_p),
        ("server_name", ctypes.c_char_p),
        ("max_conns", ctypes.c_uint32),
    ]


class _CZenonParam(ctypes.Structure):
    _fields_ = [
        ("tag", ctypes.c_uint8),
        ("_pad", ctypes.c_uint8 * 7),
        ("i64_val", ctypes.c_int64),
        ("f64_val", ctypes.c_double),
        ("bytes_ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("bytes_len", ctypes.c_size_t),
    ]


_LIB: Optional[ctypes.CDLL] = None


def _load_library() -> ctypes.CDLL:
    global _LIB
    if _LIB is not None:
        return _LIB

    candidates = []
    env_path = os.environ.get("ZENON_LIB_PATH")
    if env_path:
        candidates.append(env_path)
    sdk_root = Path(__file__).resolve().parents[2]
    candidates.append(str(sdk_root / "target" / "release" / "libzenon.so"))
    candidates.append(str(sdk_root / "target" / "debug" / "libzenon.so"))
    candidates.append("libzenon.so")

    last_err: Optional[OSError] = None
    lib: Optional[ctypes.CDLL] = None
    for path in candidates:
        try:
            lib = ctypes.CDLL(path)
            break
        except OSError as exc:
            last_err = exc
    if lib is None:
        raise OSError(f"unable to load libzenon.so: {last_err}")

    lib.zenon_sdk_version.argtypes = []
    lib.zenon_sdk_version.restype = ctypes.c_char_p
    lib.zenon_last_error.argtypes = []
    lib.zenon_last_error.restype = ctypes.c_char_p

    lib.zenon_pool_connect.argtypes = [ctypes.POINTER(_CZenonConfig), ctypes.POINTER(ctypes.c_void_p)]
    lib.zenon_pool_connect.restype = ctypes.c_int32
    lib.zenon_pool_close.argtypes = [ctypes.c_void_p]
    lib.zenon_pool_close.restype = None
    lib.zenon_pool_ping.argtypes = [ctypes.c_void_p]
    lib.zenon_pool_ping.restype = ctypes.c_int32

    lib.zenon_query.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.zenon_query.restype = ctypes.c_int32
    lib.zenon_query_params.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(_CZenonParam),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.zenon_query_params.restype = ctypes.c_int32
    lib.zenon_prepare.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.zenon_prepare.restype = ctypes.c_int32
    lib.zenon_stmt_close.argtypes = [ctypes.c_void_p]
    lib.zenon_stmt_close.restype = None
    lib.zenon_exec_prepared.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(_CZenonParam),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.zenon_exec_prepared.restype = ctypes.c_int32

    lib.zenon_tx_begin.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.zenon_tx_begin.restype = ctypes.c_int32
    lib.zenon_tx_query.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.zenon_tx_query.restype = ctypes.c_int32
    lib.zenon_tx_query_params.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(_CZenonParam),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.zenon_tx_query_params.restype = ctypes.c_int32
    lib.zenon_tx_exec_prepared.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(_CZenonParam),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.zenon_tx_exec_prepared.restype = ctypes.c_int32
    lib.zenon_tx_commit.argtypes = [ctypes.c_void_p]
    lib.zenon_tx_commit.restype = ctypes.c_int32
    lib.zenon_tx_rollback.argtypes = [ctypes.c_void_p]
    lib.zenon_tx_rollback.restype = ctypes.c_int32

    lib.zenon_result_chunk_count.argtypes = [ctypes.c_void_p]
    lib.zenon_result_chunk_count.restype = ctypes.c_size_t
    lib.zenon_result_chunk_raw.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)),
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.zenon_result_chunk_raw.restype = ctypes.c_int32

    lib.zenon_result_rows_affected.argtypes = [ctypes.c_void_p]
    lib.zenon_result_rows_affected.restype = ctypes.c_uint64
    lib.zenon_result_row_count.argtypes = [ctypes.c_void_p]
    lib.zenon_result_row_count.restype = ctypes.c_size_t
    lib.zenon_result_col_count.argtypes = [ctypes.c_void_p]
    lib.zenon_result_col_count.restype = ctypes.c_size_t
    lib.zenon_result_col_name.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.zenon_result_col_name.restype = ctypes.c_char_p
    lib.zenon_result_col_type.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.zenon_result_col_type.restype = ctypes.c_uint8
    lib.zenon_result_is_null.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t]
    lib.zenon_result_is_null.restype = ctypes.c_int32

    lib.zenon_result_get_i64.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_int64),
    ]
    lib.zenon_result_get_i64.restype = ctypes.c_int32
    lib.zenon_result_get_f64.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_double),
    ]
    lib.zenon_result_get_f64.restype = ctypes.c_int32
    lib.zenon_result_get_bool.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.zenon_result_get_bool.restype = ctypes.c_int32
    lib.zenon_result_get_bytes.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)),
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.zenon_result_get_bytes.restype = ctypes.c_int32
    lib.zenon_result_free.argtypes = [ctypes.c_void_p]
    lib.zenon_result_free.restype = None

    _LIB = lib
    return lib


def version() -> str:
    raw = _load_library().zenon_sdk_version()
    return raw.decode("utf-8") if raw else ""


def _check_status(lib: ctypes.CDLL, status: int) -> None:
    if status != ZENON_OK:
        raw = lib.zenon_last_error()
        msg = raw.decode("utf-8", errors="replace") if raw else ""
        raise ZenonError(status, msg)


def _opt_bytes(val: Optional[str]) -> Optional[bytes]:
    return None if not val else val.encode("utf-8")


def _encode_params(params: Sequence[Any]) -> Tuple[Any, int, list]:
    n = len(params)
    if n == 0:
        return None, 0, []
    arr = (_CZenonParam * n)()
    keepalive: list = []
    for idx, val in enumerate(params):
        p = arr[idx]
        if val is None:
            p.tag = COL_NULL
        elif isinstance(val, bool):
            p.tag = COL_BOOL
            p.i64_val = 1 if val else 0
        elif isinstance(val, int):
            p.tag = COL_INT64
            p.i64_val = val
        elif isinstance(val, float):
            p.tag = COL_FLOAT64
            p.f64_val = val
        elif isinstance(val, UUID):
            raw = val.value.encode("utf-8") if isinstance(val.value, str) else bytes(val.value)
            buf = (ctypes.c_uint8 * len(raw)).from_buffer_copy(raw) if raw else None
            p.tag = COL_UUID
            p.bytes_ptr = buf
            p.bytes_len = len(raw)
            keepalive.append(buf)
        elif isinstance(val, ULID):
            raw = val.value.encode("utf-8") if isinstance(val.value, str) else bytes(val.value)
            buf = (ctypes.c_uint8 * len(raw)).from_buffer_copy(raw) if raw else None
            p.tag = COL_ULID
            p.bytes_ptr = buf
            p.bytes_len = len(raw)
            keepalive.append(buf)
        elif isinstance(val, str):
            raw = val.encode("utf-8")
            buf = (ctypes.c_uint8 * len(raw)).from_buffer_copy(raw) if raw else None
            p.tag = COL_TEXT
            p.bytes_ptr = buf
            p.bytes_len = len(raw)
            keepalive.append(buf)
        elif isinstance(val, (bytes, bytearray)):
            raw = bytes(val)
            buf = (ctypes.c_uint8 * len(raw)).from_buffer_copy(raw) if raw else None
            p.tag = COL_BYTES
            p.bytes_ptr = buf
            p.bytes_len = len(raw)
            keepalive.append(buf)
        else:
            raise TypeError(f"unsupported param type {type(val).__name__} at index {idx}")
    return arr, n, keepalive


@dataclass
class Config:
    addr: str = "127.0.0.1:5434"
    ns_name: str = "default"
    user: str = "zenon"
    password: Optional[str] = None
    producer_id: str = ""
    tls_ca_pem: Optional[str] = None
    tls_cert_pem: Optional[str] = None
    tls_key_pem: Optional[str] = None
    server_name: Optional[str] = None
    max_conns: int = 8


class Result:
    def __init__(self, lib: ctypes.CDLL, ptr: ctypes.c_void_p) -> None:
        self._lib = lib
        self._ptr = ptr

    def close(self) -> None:
        if self._ptr:
            self._lib.zenon_result_free(self._ptr)
            self._ptr = None

    def __enter__(self) -> Result:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    @property
    def rows_affected(self) -> int:
        return int(self._lib.zenon_result_rows_affected(self._ptr))

    @property
    def row_count(self) -> int:
        return int(self._lib.zenon_result_row_count(self._ptr))

    @property
    def col_count(self) -> int:
        return int(self._lib.zenon_result_col_count(self._ptr))

    @property
    def chunk_count(self) -> int:
        return int(self._lib.zenon_result_chunk_count(self._ptr))

    def col_name(self, col_idx: int) -> Optional[str]:
        raw = self._lib.zenon_result_col_name(self._ptr, col_idx)
        return raw.decode("utf-8") if raw else None

    def col_type(self, col_idx: int) -> int:
        return int(self._lib.zenon_result_col_type(self._ptr, col_idx))

    def is_null(self, row_idx: int, col_idx: int) -> bool:
        return self._lib.zenon_result_is_null(self._ptr, row_idx, col_idx) == 1

    def get_i64(self, row_idx: int, col_idx: int) -> int:
        out = ctypes.c_int64()
        _check_status(self._lib, self._lib.zenon_result_get_i64(self._ptr, row_idx, col_idx, ctypes.byref(out)))
        return int(out.value)

    def get_f64(self, row_idx: int, col_idx: int) -> float:
        out = ctypes.c_double()
        _check_status(self._lib, self._lib.zenon_result_get_f64(self._ptr, row_idx, col_idx, ctypes.byref(out)))
        return float(out.value)

    def get_bool(self, row_idx: int, col_idx: int) -> bool:
        out = ctypes.c_uint8()
        _check_status(self._lib, self._lib.zenon_result_get_bool(self._ptr, row_idx, col_idx, ctypes.byref(out)))
        return bool(out.value)

    def get_bytes(self, row_idx: int, col_idx: int) -> bytes:
        ptr = ctypes.POINTER(ctypes.c_uint8)()
        length = ctypes.c_size_t()
        _check_status(
            self._lib,
            self._lib.zenon_result_get_bytes(self._ptr, row_idx, col_idx, ctypes.byref(ptr), ctypes.byref(length)),
        )
        if length.value == 0 or not ptr:
            return b""
        return ctypes.string_at(ptr, length.value)

    def get_str(self, row_idx: int, col_idx: int) -> str:
        return self.get_bytes(row_idx, col_idx).decode("utf-8")

    def get_value(self, row_idx: int, col_idx: int) -> Any:
        if self.is_null(row_idx, col_idx):
            return None
        col_type = self.col_type(col_idx)
        if col_type == COL_NULL:
            return None
        if col_type == COL_BOOL:
            return self.get_bool(row_idx, col_idx)
        if col_type in (COL_INT64, COL_TIMESTAMP):
            return self.get_i64(row_idx, col_idx)
        if col_type == COL_FLOAT64:
            return self.get_f64(row_idx, col_idx)
        if col_type in (COL_TEXT, COL_UUID, COL_ULID):
            return self.get_str(row_idx, col_idx)
        return self.get_bytes(row_idx, col_idx)

    def fetchall(self) -> list[tuple[Any, ...]]:
        ncols = self.col_count
        return [
            tuple(self.get_value(r, c) for c in range(ncols))
            for r in range(self.row_count)
        ]

    def rows(self) -> list[dict[str, Any]]:
        ncols = self.col_count
        names = [self.col_name(c) or f"col_{c}" for c in range(ncols)]
        return [
            {names[c]: self.get_value(r, c) for c in range(ncols)}
            for r in range(self.row_count)
        ]

    def raw_chunk(self, chunk_idx: int) -> Tuple[bytes, bool]:
        ptr = ctypes.POINTER(ctypes.c_uint8)()
        length = ctypes.c_size_t()
        is_col = ctypes.c_uint8()
        _check_status(
            self._lib,
            self._lib.zenon_result_chunk_raw(
                self._ptr,
                chunk_idx,
                ctypes.byref(ptr),
                ctypes.byref(length),
                ctypes.byref(is_col),
            ),
        )
        data = b"" if (length.value == 0 or not ptr) else ctypes.string_at(ptr, length.value)
        return data, bool(is_col.value)


class Stmt:
    def __init__(self, lib: ctypes.CDLL, pool: Pool, ptr: ctypes.c_void_p) -> None:
        self._lib = lib
        self._pool = pool
        self._ptr = ptr

    def close(self) -> None:
        if self._ptr:
            self._lib.zenon_stmt_close(self._ptr)
            self._ptr = None

    def __enter__(self) -> Stmt:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def exec(self, params: Sequence[Any] = ()) -> Result:
        arr, n, _keep = _encode_params(params)
        out = ctypes.c_void_p()
        _check_status(
            self._lib,
            self._lib.zenon_exec_prepared(self._pool._ptr, self._ptr, arr, n, ctypes.byref(out)),
        )
        return Result(self._lib, out)


class Tx:
    def __init__(self, lib: ctypes.CDLL, ptr: ctypes.c_void_p) -> None:
        self._lib = lib
        self._ptr = ptr

    def query(self, sql: str, params: Optional[Sequence[Any]] = None) -> Result:
        if params is not None:
            return self.query_params(sql, params)
        out = ctypes.c_void_p()
        _check_status(
            self._lib,
            self._lib.zenon_tx_query(self._ptr, sql.encode("utf-8"), ctypes.byref(out)),
        )
        return Result(self._lib, out)

    def query_params(self, sql: str, params: Sequence[Any]) -> Result:
        arr, n, _keep = _encode_params(params)
        out = ctypes.c_void_p()
        _check_status(
            self._lib,
            self._lib.zenon_tx_query_params(self._ptr, sql.encode("utf-8"), arr, n, ctypes.byref(out)),
        )
        return Result(self._lib, out)

    def exec_prepared(self, stmt: Stmt, params: Sequence[Any] = ()) -> Result:
        arr, n, _keep = _encode_params(params)
        out = ctypes.c_void_p()
        _check_status(
            self._lib,
            self._lib.zenon_tx_exec_prepared(self._ptr, stmt._ptr, arr, n, ctypes.byref(out)),
        )
        return Result(self._lib, out)

    def commit(self) -> None:
        if not self._ptr:
            raise ZenonError(ZENON_INVALID_ARG, "tx already closed")
        ptr = self._ptr
        self._ptr = None
        _check_status(self._lib, self._lib.zenon_tx_commit(ptr))

    def rollback(self) -> None:
        if not self._ptr:
            return
        ptr = self._ptr
        self._ptr = None
        _check_status(self._lib, self._lib.zenon_tx_rollback(ptr))

    def __enter__(self) -> Tx:
        return self

    def __exit__(self, exc_type: object, _exc_val: object, _exc_tb: object) -> None:
        if self._ptr:
            self.rollback()

    def __del__(self) -> None:
        if self._ptr:
            ptr = self._ptr
            self._ptr = None
            self._lib.zenon_tx_rollback(ptr)


class Pool:
    def __init__(self, cfg: Config) -> None:
        self._lib = _load_library()
        c_cfg = _CZenonConfig(
            addr=cfg.addr.encode("utf-8"),
            ns_name=cfg.ns_name.encode("utf-8"),
            user=cfg.user.encode("utf-8"),
            password=_opt_bytes(cfg.password),
            producer_id=_opt_bytes(cfg.producer_id),
            tls_ca_pem=_opt_bytes(cfg.tls_ca_pem),
            tls_cert_pem=_opt_bytes(cfg.tls_cert_pem),
            tls_key_pem=_opt_bytes(cfg.tls_key_pem),
            server_name=_opt_bytes(cfg.server_name),
            max_conns=cfg.max_conns,
        )
        out = ctypes.c_void_p()
        _check_status(self._lib, self._lib.zenon_pool_connect(ctypes.byref(c_cfg), ctypes.byref(out)))
        self._ptr: Optional[ctypes.c_void_p] = out

    def close(self) -> None:
        if self._ptr:
            self._lib.zenon_pool_close(self._ptr)
            self._ptr = None

    def __enter__(self) -> Pool:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def ping(self) -> None:
        _check_status(self._lib, self._lib.zenon_pool_ping(self._ptr))

    def query(self, sql: str, params: Optional[Sequence[Any]] = None) -> Result:
        if params is not None:
            return self.query_params(sql, params)
        out = ctypes.c_void_p()
        _check_status(
            self._lib,
            self._lib.zenon_query(self._ptr, sql.encode("utf-8"), ctypes.byref(out)),
        )
        return Result(self._lib, out)

    def query_params(self, sql: str, params: Sequence[Any]) -> Result:
        arr, n, _keep = _encode_params(params)
        out = ctypes.c_void_p()
        _check_status(
            self._lib,
            self._lib.zenon_query_params(self._ptr, sql.encode("utf-8"), arr, n, ctypes.byref(out)),
        )
        return Result(self._lib, out)

    def prepare(self, sql: str) -> Stmt:
        out = ctypes.c_void_p()
        _check_status(
            self._lib,
            self._lib.zenon_prepare(self._ptr, sql.encode("utf-8"), ctypes.byref(out)),
        )
        return Stmt(self._lib, self, out)

    def begin_tx(self) -> Tx:
        out = ctypes.c_void_p()
        _check_status(self._lib, self._lib.zenon_tx_begin(self._ptr, ctypes.byref(out)))
        return Tx(self._lib, out)


__all__ = [
    "COL_BOOL",
    "COL_BYTES",
    "COL_FLOAT64",
    "COL_INT64",
    "COL_NULL",
    "COL_TEXT",
    "COL_TIMESTAMP",
    "COL_ULID",
    "COL_UUID",
    "Config",
    "Pool",
    "Result",
    "Stmt",
    "Tx",
    "ULID",
    "UUID",
    "ZENON_AUTH_FAILED",
    "ZENON_CORRUPTION",
    "ZENON_INTERNAL",
    "ZENON_INVALID_ARG",
    "ZENON_IO",
    "ZENON_NOT_FOUND",
    "ZENON_OK",
    "ZENON_PERMISSION_DENIED",
    "ZenonError",
    "version",
]
