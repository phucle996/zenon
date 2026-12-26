import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const require = createRequire(import.meta.url);
const __dirname = dirname(fileURLToPath(import.meta.url));
const addon = require(join(__dirname, 'build', 'zenon_node.node'));

export const Status = Object.freeze({
  OK: 0,
  INVALID_ARG: 1,
  IO: 2,
  AUTH_FAILED: 3,
  PERMISSION_DENIED: 4,
  NOT_FOUND: 5,
  CORRUPTION: 6,
  INTERNAL: 7,
});

export const ColType = Object.freeze({
  NULL: 0,
  BOOL: 1,
  INT64: 2,
  FLOAT64: 3,
  TEXT: 4,
  BYTES: 5,
  TIMESTAMP: 6,
  UUID: 7,
  ULID: 8,
});

export class ZenonError extends Error {
  constructor(message, status = Status.INTERNAL) {
    super(message);
    this.name = 'ZenonError';
    this.status = status;
  }
}

function wrapCall(fn, ...args) {
  try {
    return fn(...args);
  } catch (err) {
    if (err && typeof err.status === 'number') {
      throw new ZenonError(err.message, err.status);
    }
    throw err;
  }
}

export function version() {
  return addon.sdkVersion();
}

export function uuid(value) {
  return { type: 'uuid', value };
}

export function ulid(value) {
  return { type: 'ulid', value };
}

export class Config {
  constructor({
    addr,
    nsName = 'default',
    user = 'zenon',
    password = null,
    producerId,
    tlsCaPem = null,
    tlsCertPem = null,
    tlsKeyPem = null,
    serverName = null,
    maxConns = 8,
  }) {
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
}

export class Result {
  #handle;
  #meta;

  constructor(handle) {
    this.#handle = handle;
    this.#meta = wrapCall(addon.resultMeta, handle);
  }

  get rowCount() {
    return this.#meta.rowCount;
  }

  get colCount() {
    return this.#meta.colCount;
  }

  get rowsAffected() {
    return this.#meta.rowsAffected;
  }

  get chunkCount() {
    return this.#meta.chunkCount;
  }

  get columns() {
    return this.#meta.columns;
  }

  isNull(row, col) {
    return wrapCall(addon.resultIsNull, this.#handle, row, col);
  }

  getValue(row, col) {
    return wrapCall(addon.resultGetValue, this.#handle, row, col);
  }

  rows() {
    const out = new Array(this.#meta.rowCount);
    const cols = this.#meta.columns;
    for (let r = 0; r < this.#meta.rowCount; r++) {
      const rowObj = {};
      for (let c = 0; c < cols.length; c++) {
        rowObj[cols[c].name] = wrapCall(addon.resultGetValue, this.#handle, r, c);
      }
      out[r] = rowObj;
    }
    return out;
  }

  rawChunk(index) {
    return wrapCall(addon.resultRawChunk, this.#handle, index);
  }

  close() {
    if (this.#handle !== null) {
      wrapCall(addon.resultFree, this.#handle);
      this.#handle = null;
    }
  }

  [Symbol.dispose]() {
    this.close();
  }
}

export class Stmt {
  #poolHandle;
  #handle;

  constructor(poolHandle, handle) {
    this.#poolHandle = poolHandle;
    this.#handle = handle;
  }

  get _handle() {
    return this.#handle;
  }

  exec(params = []) {
    const res = wrapCall(addon.stmtExec, this.#poolHandle, this.#handle, params);
    return new Result(res);
  }

  close() {
    if (this.#handle !== null) {
      wrapCall(addon.stmtClose, this.#handle);
      this.#handle = null;
    }
  }

  [Symbol.dispose]() {
    this.close();
  }
}

export class Tx {
  #handle;
  #finished = false;

  constructor(handle) {
    this.#handle = handle;
  }

  query(sql) {
    const res = wrapCall(addon.txQuery, this.#handle, sql);
    return new Result(res);
  }

  queryParams(sql, params = []) {
    const res = wrapCall(addon.txQueryParams, this.#handle, sql, params);
    return new Result(res);
  }

  execPrepared(stmt, params = []) {
    const stmtHandle = stmt instanceof Stmt ? stmt._handle : stmt;
    const res = wrapCall(addon.txExecPrepared, this.#handle, stmtHandle, params);
    return new Result(res);
  }

  commit() {
    if (this.#finished) {
      throw new ZenonError('transaction already closed', Status.INVALID_ARG);
    }
    this.#finished = true;
    wrapCall(addon.txCommit, this.#handle);
    this.#handle = null;
  }

  rollback() {
    if (this.#finished) {
      return;
    }
    this.#finished = true;
    wrapCall(addon.txRollback, this.#handle);
    this.#handle = null;
  }

  close() {
    if (!this.#finished && this.#handle !== null) {
      try {
        this.rollback();
      } catch {
      }
    }
  }

  [Symbol.dispose]() {
    this.close();
  }
}

export class Pool {
  #handle;

  constructor(handle) {
    this.#handle = handle;
  }

  static connect(cfg) {
    const handle = wrapCall(addon.poolConnect, cfg);
    return new Pool(handle);
  }

  ping() {
    wrapCall(addon.poolPing, this.#handle);
  }

  query(sql) {
    const res = wrapCall(addon.poolQuery, this.#handle, sql);
    return new Result(res);
  }

  queryParams(sql, params = []) {
    const res = wrapCall(addon.poolQueryParams, this.#handle, sql, params);
    return new Result(res);
  }

  prepare(sql) {
    const stmt = wrapCall(addon.poolPrepare, this.#handle, sql);
    return new Stmt(this.#handle, stmt);
  }

  execPrepared(stmt, params = []) {
    const stmtHandle = stmt instanceof Stmt ? stmt._handle : stmt;
    const res = wrapCall(addon.stmtExec, this.#handle, stmtHandle, params);
    return new Result(res);
  }

  beginTx() {
    const tx = wrapCall(addon.txBegin, this.#handle);
    return new Tx(tx);
  }

  close() {
    if (this.#handle !== null) {
      wrapCall(addon.poolClose, this.#handle);
      this.#handle = null;
    }
  }

  [Symbol.dispose]() {
    this.close();
  }
}

export { addon as native };
