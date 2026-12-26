import assert from 'node:assert/strict';
import {
  ColType,
  Config,
  Pool,
  Status,
  ZenonError,
  native,
  ulid,
  uuid,
  version,
} from '../index.js';

function runAbiCheck() {
  assert.equal(version(), '0.3.0');
  assert.equal(native.sdkVersion(), '0.3.0');

  assert.throws(
    () => native.poolConnect(null),
    (err) => err && err.status === Status.INVALID_ARG,
  );
  assert.throws(
    () => Pool.connect({}),
    (err) => err instanceof ZenonError && err.status === Status.INVALID_ARG,
  );
  assert.throws(
    () => native.poolPing(null),
    (err) => err && err.status === Status.INVALID_ARG,
  );
  assert.throws(
    () => native.poolQuery(null, 'SELECT 1'),
    (err) => err && err.status === Status.INVALID_ARG,
  );
  assert.throws(
    () => native.resultRawChunk(null, 0),
    (err) => err && err.status === Status.INVALID_ARG,
  );

  assert.equal(ColType.UUID, 7);
  assert.equal(ColType.ULID, 8);
  assert.equal(Status.PERMISSION_DENIED, 4);
  console.log('zenon Node.js ABI check passed (version=0.3.0)');
}

async function runIntegration(addr) {
  const cfg = new Config({
    addr,
    nsName: process.env.ZENON_NS || 'default',
    user: process.env.ZENON_USER || 'zenon',
    password: process.env.ZENON_PASSWORD || null,
    producerId: process.env.ZENON_PRODUCER || 'sdk-node-live',
    tlsCaPem: process.env.ZENON_CA_PEM || null,
    tlsCertPem: process.env.ZENON_CERT_PEM || null,
    tlsKeyPem: process.env.ZENON_KEY_PEM || null,
    serverName: process.env.ZENON_SERVER_NAME || null,
    maxConns: 8,
  });

  const pool = Pool.connect(cfg);
  try {
    pool.ping();

    pool.query('DROP TABLE IF EXISTS sdk_node_likes').close();
    pool.query('DROP TABLE IF EXISTS sdk_node_posts').close();
    pool.query('DROP TABLE IF EXISTS sdk_node_ids').close();
    pool.query('DROP TABLE IF EXISTS sdk_node_items').close();

    pool
      .query(
        'CREATE TABLE sdk_node_ids (seq BIGSERIAL PRIMARY KEY, sf BIGINT DEFAULT SNOWFLAKE(), u7 UUID DEFAULT UUID7(), u4 UUID DEFAULT UUID4(), ul ULID DEFAULT ULID(), label TEXT)',
      )
      .close();

    const idIns = pool.queryParams(
      'INSERT INTO sdk_node_ids (label) VALUES ($1) RETURNING seq, sf, u7, u4, ul, label',
      ['alpha'],
    );
    const idRows = idIns.rows();
    assert.equal(idRows.length, 1);
    assert.equal(typeof idRows[0].seq, 'bigint');
    assert.equal(typeof idRows[0].sf, 'bigint');
    assert.ok(idRows[0].seq >= 1n);
    assert.ok(idRows[0].sf > 0n);
    assert.equal(typeof idRows[0].u7, 'string');
    assert.equal(typeof idRows[0].u4, 'string');
    assert.equal(typeof idRows[0].ul, 'string');
    assert.equal(idRows[0].u7.length, 36);
    assert.equal(idRows[0].u4.length, 36);
    assert.equal(idRows[0].ul.length, 26);
    assert.equal(idRows[0].label, 'alpha');
    const savedU7 = idRows[0].u7;
    const savedUl = idRows[0].ul;
    idIns.close();

    const idLookup = pool.queryParams(
      'SELECT label, u7, ul FROM sdk_node_ids WHERE u7 = $1 AND ul = $2',
      [uuid(savedU7), ulid(savedUl)],
    );
    assert.equal(idLookup.rowCount, 1);
    assert.equal(idLookup.getValue(0, 0), 'alpha');
    idLookup.close();

    pool
      .query('CREATE TABLE sdk_node_items (id INT PRIMARY KEY, name TEXT, score DOUBLE, active BOOLEAN, payload BYTES)')
      .close();
    const ins = pool.prepare('INSERT INTO sdk_node_items (id, name, score, active, payload) VALUES ($1, $2, $3, $4, $5)');
    ins.exec([1, 'item-1', { tag: ColType.FLOAT64, f64: 3.5 }, true, Buffer.from([1, 2, 3, 4])]).close();
    ins.exec([2, null, { tag: ColType.FLOAT64, f64: 1.25 }, false, Buffer.from([5, 6])]).close();

    const sel = pool.query('SELECT id, name, score, active, payload FROM sdk_node_items ORDER BY id');
    assert.equal(sel.rowCount, 2);
    assert.equal(sel.colCount, 5);
    assert.equal(sel.isNull(1, 1), true);
    assert.equal(sel.getValue(0, 1), 'item-1');
    assert.equal(sel.getValue(0, 2), 3.5);
    assert.equal(sel.getValue(0, 3), true);
    assert.deepEqual(sel.getValue(0, 4), Buffer.from([1, 2, 3, 4]));
    assert.ok(sel.chunkCount >= 1);
    const chunk = sel.rawChunk(0);
    assert.ok(Buffer.isBuffer(chunk.data) && chunk.data.length >= 7);
    sel.close();

    pool.query('CREATE TABLE sdk_node_posts (id INT PRIMARY KEY, like_count INT)').close();
    pool.query('CREATE TABLE sdk_node_likes (post_id INT, user_id INT, PRIMARY KEY (post_id, user_id))').close();
    pool.query('CREATE TABLE sdk_node_audit (id BIGSERIAL PRIMARY KEY, post_id INT NOT NULL, kind TEXT NOT NULL)').close();
    pool.query('INSERT INTO sdk_node_posts (id, like_count) VALUES (1, 0)').close();

    const toggleSql =
      'WITH del AS (DELETE FROM sdk_node_likes WHERE post_id = $1 AND user_id = $2 RETURNING post_id), ' +
      'ins AS (INSERT INTO sdk_node_likes (post_id, user_id) SELECT $1, $2 WHERE NOT EXISTS (SELECT 1 FROM del) RETURNING post_id), ' +
      "aud AS (INSERT INTO sdk_node_audit (post_id, kind) SELECT post_id, 'like' FROM ins RETURNING id) " +
      'SELECT EXISTS (SELECT 1 FROM ins) AS liked';
    const t1 = pool.queryParams(toggleSql, [1, 42]);
    assert.equal(t1.getValue(0, 0), true);
    t1.close();
    const t2 = pool.queryParams(toggleSql, [1, 42]);
    assert.equal(t2.getValue(0, 0), false);
    t2.close();

    const likesRes = pool.query('SELECT COUNT(*) FROM sdk_node_audit WHERE post_id = 1');
    assert.equal(likesRes.getValue(0, 0), 1n);
    likesRes.close();

    const txRb = pool.beginTx();
    txRb.execPrepared(ins, [10, 'rb', { tag: ColType.FLOAT64, f64: 0.0 }, false, Buffer.alloc(0)]).close();
    txRb.rollback();

    const txCm = pool.beginTx();
    txCm.queryParams('INSERT INTO sdk_node_items (id, name, score, active, payload) VALUES ($1, $2, $3, $4, $5)', [
      11,
      'cm',
      { tag: ColType.FLOAT64, f64: 9.0 },
      true,
      Buffer.from([9]),
    ]).close();
    txCm.commit();

    const txCheck = pool.query('SELECT id FROM sdk_node_items WHERE id IN (10, 11) ORDER BY id');
    assert.equal(txCheck.rowCount, 1);
    assert.equal(txCheck.getValue(0, 0), 11n);
    txCheck.close();

    const concurrent = await Promise.all(
      Array.from({ length: 10 }, (_, idx) =>
        Promise.resolve().then(() => {
          const r = pool.queryParams(
            'INSERT INTO sdk_node_items (id, name, score, active, payload) VALUES ($1, $2, $3, $4, $5)',
            [100 + idx, `c-${idx}`, { tag: ColType.FLOAT64, f64: idx + 0.5 }, idx % 2 === 0, Buffer.from([idx])],
          );
          r.close();
          return idx;
        }),
      ),
    );
    assert.equal(concurrent.length, 10);

    const cntRes = pool.query('SELECT COUNT(*) FROM sdk_node_items WHERE id >= 100');
    assert.equal(cntRes.getValue(0, 0), 10n);
    cntRes.close();

    const sqliPayload = "'; DROP TABLE sdk_node_items; --";
    pool.queryParams(
      'INSERT INTO sdk_node_items (id, name, score, active, payload) VALUES ($1, $2, $3, $4, $5)',
      [900, sqliPayload, { tag: ColType.FLOAT64, f64: 0.0 }, true, Buffer.alloc(0)],
    ).close();
    const sqliRead = pool.queryParams('SELECT name FROM sdk_node_items WHERE id = $1', [900]);
    assert.equal(sqliRead.rowCount, 1);
    assert.equal(sqliRead.getValue(0, 0), sqliPayload);
    sqliRead.close();

    const tautologyRes = pool.queryParams(
      'SELECT id FROM sdk_node_items WHERE name = $1',
      ["alpha' OR '1'='1"],
    );
    assert.equal(tautologyRes.rowCount, 0);
    tautologyRes.close();

    assert.throws(
      () => pool.query('SELECT 1; DROP TABLE sdk_node_items'),
      (err) => err instanceof ZenonError,
    );
    const intactRes = pool.query('SELECT COUNT(*) FROM sdk_node_items');
    assert.ok(intactRes.getValue(0, 0) >= 14n);
    intactRes.close();

    ins.close();

    if (process.env.ZENON_RO_USER) {
      const roPool = Pool.connect({
        addr,
        nsName: process.env.ZENON_NS || 'default',
        user: process.env.ZENON_RO_USER,
        password: process.env.ZENON_RO_PASSWORD || null,
        producerId: 'sdk-node-live-ro',
        tlsCaPem: process.env.ZENON_CA_PEM || null,
        serverName: process.env.ZENON_SERVER_NAME || null,
        maxConns: 2,
      });
      try {
        assert.throws(
          () => roPool.query('INSERT INTO sdk_node_items (id, name) VALUES (999, \'denied\')'),
          (err) => err instanceof ZenonError && err.status === Status.PERMISSION_DENIED,
        );
      } finally {
        roPool.close();
      }
    }

    pool.query('DROP TABLE IF EXISTS sdk_node_likes').close();
    pool.query('DROP TABLE IF EXISTS sdk_node_posts').close();
    pool.query('DROP TABLE IF EXISTS sdk_node_ids').close();
    pool.query('DROP TABLE IF EXISTS sdk_node_items').close();
    console.log('zenon Node.js integration test passed');
  } finally {
    pool.close();
  }
}

runAbiCheck();
const addr = process.env.ZENON_ADDR;
if (addr) {
  await runIntegration(addr);
}
