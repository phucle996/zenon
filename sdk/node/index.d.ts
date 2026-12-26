export declare const Status: Readonly<{
  OK: 0;
  INVALID_ARG: 1;
  IO: 2;
  AUTH_FAILED: 3;
  PERMISSION_DENIED: 4;
  NOT_FOUND: 5;
  CORRUPTION: 6;
  INTERNAL: 7;
}>;

export type StatusCode = (typeof Status)[keyof typeof Status];

export declare const ColType: Readonly<{
  NULL: 0;
  BOOL: 1;
  INT64: 2;
  FLOAT64: 3;
  TEXT: 4;
  BYTES: 5;
  TIMESTAMP: 6;
  UUID: 7;
  ULID: 8;
}>;

export type ColTypeCode = (typeof ColType)[keyof typeof ColType];

export interface RawParam {
  tag: ColTypeCode;
  i64?: number | bigint | boolean;
  f64?: number;
  bytes?: string | Buffer | Uint8Array;
}

export interface TypedIdParam {
  type: 'uuid' | 'ulid';
  value: string | Buffer | Uint8Array;
}

export interface TimestampParam {
  type: 'timestamp';
  value: number | bigint;
}

export type ZenonParam =
  | null
  | undefined
  | boolean
  | number
  | bigint
  | string
  | Buffer
  | Uint8Array
  | RawParam
  | TypedIdParam
  | TimestampParam;

export type ZenonValue = null | boolean | bigint | number | string | Buffer;

export interface ColumnMeta {
  name: string;
  type: ColTypeCode;
}

export interface ResultMeta {
  rowCount: number;
  colCount: number;
  rowsAffected: number;
  chunkCount: number;
  columns: ColumnMeta[];
}

export interface RawChunk {
  data: Buffer;
  isColumnar: boolean;
}

export interface ConfigOptions {
  addr: string;
  nsName?: string;
  user?: string;
  password?: string | null;
  producerId: string;
  tlsCaPem?: string | null;
  tlsCertPem?: string | null;
  tlsKeyPem?: string | null;
  serverName?: string | null;
  maxConns?: number;
}

export declare class ZenonError extends Error {
  status: number;
  constructor(message: string, status?: number);
}

export declare function version(): string;
export declare function uuid(value: string | Buffer | Uint8Array): TypedIdParam;
export declare function ulid(value: string | Buffer | Uint8Array): TypedIdParam;

export declare class Config implements ConfigOptions {
  addr: string;
  nsName: string;
  user: string;
  password: string | null;
  producerId: string;
  tlsCaPem: string | null;
  tlsCertPem: string | null;
  tlsKeyPem: string | null;
  serverName: string | null;
  maxConns: number;
  constructor(options: ConfigOptions);
}

export declare class Result {
  readonly rowCount: number;
  readonly colCount: number;
  readonly rowsAffected: number;
  readonly chunkCount: number;
  readonly columns: ColumnMeta[];
  isNull(row: number, col: number): boolean;
  getValue(row: number, col: number): ZenonValue;
  rows(): Record<string, ZenonValue>[];
  rawChunk(index: number): RawChunk;
  close(): void;
  [Symbol.dispose](): void;
}

export declare class Stmt {
  exec(params?: ZenonParam[]): Result;
  close(): void;
  [Symbol.dispose](): void;
}

export declare class Tx {
  query(sql: string): Result;
  queryParams(sql: string, params?: ZenonParam[]): Result;
  execPrepared(stmt: Stmt, params?: ZenonParam[]): Result;
  commit(): void;
  rollback(): void;
  close(): void;
  [Symbol.dispose](): void;
}

export declare class Pool {
  static connect(cfg: Config | ConfigOptions): Pool;
  ping(): void;
  query(sql: string): Result;
  queryParams(sql: string, params?: ZenonParam[]): Result;
  prepare(sql: string): Stmt;
  execPrepared(stmt: Stmt, params?: ZenonParam[]): Result;
  beginTx(): Tx;
  close(): void;
  [Symbol.dispose](): void;
}

export declare const native: {
  sdkVersion(): string;
  poolConnect(cfg: ConfigOptions | null): unknown;
  poolClose(pool: unknown): void;
  poolPing(pool: unknown): void;
  poolQuery(pool: unknown, sql: string): unknown;
  poolQueryParams(pool: unknown, sql: string, params?: ZenonParam[]): unknown;
  poolPrepare(pool: unknown, sql: string): unknown;
  stmtClose(stmt: unknown): void;
  stmtExec(pool: unknown, stmt: unknown, params?: ZenonParam[]): unknown;
  txBegin(pool: unknown): unknown;
  txQuery(tx: unknown, sql: string): unknown;
  txQueryParams(tx: unknown, sql: string, params?: ZenonParam[]): unknown;
  txExecPrepared(tx: unknown, stmt: unknown, params?: ZenonParam[]): unknown;
  txCommit(tx: unknown): void;
  txRollback(tx: unknown): void;
  resultFree(res: unknown): void;
  resultMeta(res: unknown): ResultMeta;
  resultGetValue(res: unknown, row: number, col: number): ZenonValue;
  resultIsNull(res: unknown, row: number, col: number): boolean;
  resultRawChunk(res: unknown, idx: number): RawChunk;
};
