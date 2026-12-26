import os
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

import zenon


class ZenonSDKTest(unittest.TestCase):
    def test_abi(self) -> None:
        self.assertEqual(zenon.version(), "0.3.0")

        u_str = "01950000-0000-7000-8000-000000000001"
        l_str = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
        u_raw = b"\x01" * 16
        l_raw = b"\x02" * 16

        arr, count, keep = zenon._encode_params(
            [
                None,
                True,
                42,
                3.5,
                zenon.UUID(u_str),
                zenon.ULID(l_str),
                zenon.UUID(u_raw),
                zenon.ULID(l_raw),
                "hello",
                b"\x01\x02\x03",
            ]
        )
        self.assertEqual(count, 10)
        self.assertEqual(
            [arr[i].tag for i in range(count)],
            [
                zenon.COL_NULL,
                zenon.COL_BOOL,
                zenon.COL_INT64,
                zenon.COL_FLOAT64,
                zenon.COL_UUID,
                zenon.COL_ULID,
                zenon.COL_UUID,
                zenon.COL_ULID,
                zenon.COL_TEXT,
                zenon.COL_BYTES,
            ],
        )
        self.assertEqual(arr[1].i64_val, 1)
        self.assertEqual(arr[2].i64_val, 42)
        self.assertEqual(arr[3].f64_val, 3.5)
        self.assertEqual(arr[4].bytes_len, len(u_str))
        self.assertEqual(arr[5].bytes_len, len(l_str))
        self.assertEqual(arr[6].bytes_len, 16)
        self.assertEqual(arr[7].bytes_len, 16)
        self.assertTrue(len(keep) == 6)

        with self.assertRaises(TypeError):
            zenon._encode_params([object()])

        lib = zenon._load_library()
        with self.assertRaises(zenon.ZenonError) as ctx:
            zenon._check_status(lib, lib.zenon_pool_ping(None))
        self.assertEqual(ctx.exception.status, zenon.ZENON_INVALID_ARG)
        self.assertTrue(len(ctx.exception.message) > 0)

    def test_live_e2e(self) -> None:
        addr = os.environ.get("ZENON_ADDR")
        if not addr:
            self.skipTest("ZENON_ADDR unset")

        self.assertEqual(zenon.version(), "0.3.0")
        ns = os.environ.get("ZENON_NS") or "default"
        user = os.environ.get("ZENON_USER") or "zenon"
        password = os.environ.get("ZENON_PASSWORD") or None

        with zenon.Pool(
            zenon.Config(
                addr=addr,
                ns_name=ns,
                user=user,
                password=password,
                producer_id="sdk-py-live",
                max_conns=8,
            )
        ) as pool:
            pool.ping()

            for ddl in (
                """CREATE TABLE IF NOT EXISTS sdk_py_items (
                    id BIGSERIAL PRIMARY KEY,
                    sf SNOWFLAKE NOT NULL,
                    u7 UUID7 NOT NULL,
                    u4 UUID4 NOT NULL,
                    ul ULID NOT NULL,
                    active BOOLEAN NOT NULL,
                    score DOUBLE PRECISION,
                    label TEXT NOT NULL,
                    raw BYTEA
                )""",
                """CREATE TABLE IF NOT EXISTS sdk_py_audit (
                    id BIGSERIAL PRIMARY KEY,
                    item_id BIGINT NOT NULL,
                    kind TEXT NOT NULL
                )""",
                """CREATE TABLE IF NOT EXISTS sdk_py_likes (
                    item_id BIGINT NOT NULL,
                    username TEXT NOT NULL,
                    PRIMARY KEY (item_id, username)
                )""",
            ):
                with pool.query(ddl):
                    pass

            run_tag = str(time.time_ns())
            u7_in = "01950000-0000-7000-8000-000000000001"
            ul_in = "01ARZ3NDEKTSV4RRFFQ69G5FAV"
            with pool.query(
                """INSERT INTO sdk_py_items (sf, u7, u4, ul, active, score, label, raw)
                   VALUES (SNOWFLAKE(), $1, UUID4(), $2, $3, $4, $5, $6)
                   RETURNING id, sf, u7, u4, ul, active, score, label, raw""",
                [zenon.UUID(u7_in), zenon.ULID(ul_in), True, 42.5, "alpha", b"\x01\x02\x03"],
            ) as res:
                self.assertEqual(res.row_count, 1)
                rows = res.rows()
                self.assertEqual(len(rows), 1)
                row = rows[0]
                item_id = row["id"]
                self.assertGreaterEqual(item_id, 1)
                self.assertGreater(row["sf"], 0)
                self.assertEqual(row["u7"], u7_in)
                self.assertEqual(len(row["u4"]), 36)
                self.assertEqual(row["ul"], ul_in)
                self.assertIs(row["active"], True)
                self.assertEqual(row["score"], 42.5)
                self.assertEqual(row["label"], "alpha")
                self.assertEqual(row["raw"], b"\x01\x02\x03")
                self.assertGreaterEqual(res.chunk_count, 1)
                chunk, _is_col = res.raw_chunk(0)
                self.assertGreater(len(chunk), 0)

            with pool.query_params(
                """INSERT INTO sdk_py_items (sf, u7, u4, ul, active, score, label, raw)
                   VALUES (SNOWFLAKE(), UUID7(), UUID4(), ULID(), FALSE, $1, $2, $3)
                   RETURNING id, score, raw""",
                [None, "nullable", None],
            ) as null_res:
                self.assertTrue(null_res.is_null(0, 1))
                self.assertTrue(null_res.is_null(0, 2))
                self.assertEqual(null_res.fetchall()[0][1:], (None, None))

            with pool.prepare(
                "SELECT id, label, score FROM sdk_py_items WHERE id = $1"
            ) as stmt:
                with stmt.exec([item_id]) as sel:
                    self.assertEqual(sel.get_str(0, 1), "alpha")

            with pool.query_params(
                """WITH ins AS (
                    INSERT INTO sdk_py_items (sf, u7, u4, ul, active, score, label, raw)
                    VALUES (SNOWFLAKE(), UUID7(), UUID4(), ULID(), TRUE, 9.5, $1, NULL)
                    RETURNING id, label
                ), aud AS (
                    INSERT INTO sdk_py_audit (item_id, kind)
                    SELECT id, 'created' FROM ins RETURNING id
                )
                SELECT id, label FROM ins""",
                ["wcte_post"],
            ) as wcte:
                wcte_id = wcte.get_i64(0, 0)
                self.assertEqual(wcte.get_str(0, 1), "wcte_post")
            self.assertEqual(
                _count(pool, "SELECT COUNT(*) FROM sdk_py_audit WHERE item_id = $1", [wcte_id]),
                1,
            )

            toggle_sql = """WITH del AS (
                DELETE FROM sdk_py_likes WHERE item_id = $1 AND username = $2 RETURNING item_id
            ), ins AS (
                INSERT INTO sdk_py_likes (item_id, username)
                SELECT $1, $2 WHERE NOT EXISTS (SELECT 1 FROM del) RETURNING item_id
            ), aud AS (
                INSERT INTO sdk_py_audit (item_id, kind)
                SELECT item_id, 'like' FROM ins RETURNING id
            )
            SELECT EXISTS (SELECT 1 FROM ins) AS liked"""
            with pool.query_params(toggle_sql, [wcte_id, "alice"]) as t1:
                self.assertIs(t1.get_bool(0, 0), True)
            with pool.query_params(toggle_sql, [wcte_id, "alice"]) as t2:
                self.assertIs(t2.get_bool(0, 0), False)
            self.assertEqual(
                _count(
                    pool,
                    "SELECT COUNT(*) FROM sdk_py_audit WHERE item_id = $1 AND kind = 'like'",
                    [wcte_id],
                ),
                1,
            )

            rb_kind = f"rb_{run_tag}"
            with pool.begin_tx() as tx:
                with tx.query(
                    "INSERT INTO sdk_py_audit (item_id, kind) VALUES ($1, $2) RETURNING id",
                    [wcte_id, rb_kind],
                ) as rb_res:
                    self.assertEqual(rb_res.row_count, 1)
                tx.rollback()
            self.assertEqual(
                _count(pool, "SELECT COUNT(*) FROM sdk_py_audit WHERE kind = $1", [rb_kind]),
                0,
            )

            cm_kind = f"cm_{run_tag}"
            with pool.begin_tx() as tx:
                with tx.query_params(
                    "INSERT INTO sdk_py_audit (item_id, kind) VALUES ($1, $2)",
                    [wcte_id, cm_kind],
                ):
                    pass
                tx.commit()
            self.assertEqual(
                _count(pool, "SELECT COUNT(*) FROM sdk_py_audit WHERE kind = $1", [cm_kind]),
                1,
            )

            ro_user = os.environ.get("ZENON_RO_USER")
            ro_pass = os.environ.get("ZENON_RO_PASSWORD")
            if ro_user and ro_pass:
                with zenon.Pool(
                    zenon.Config(
                        addr=addr,
                        ns_name=ns,
                        user=ro_user,
                        password=ro_pass,
                        producer_id="sdk-py-live-ro",
                        max_conns=2,
                    )
                ) as ro_pool:
                    with self.assertRaises(zenon.ZenonError) as ctx:
                        ro_pool.query("INSERT INTO sdk_py_audit (item_id, kind) VALUES (1, 'deny')")
                    self.assertEqual(ctx.exception.status, zenon.ZENON_PERMISSION_DENIED)

            conc_kind = f"conc_{run_tag}"

            def worker(wid: int) -> None:
                for i in range(5):
                    with pool.query_params(
                        "INSERT INTO sdk_py_audit (item_id, kind) VALUES ($1, $2) RETURNING id",
                        [wid * 100 + i, conc_kind],
                    ) as r:
                        self.assertEqual(r.row_count, 1)

            with ThreadPoolExecutor(max_workers=4) as ex:
                list(ex.map(worker, range(4)))
            self.assertEqual(
                _count(pool, "SELECT COUNT(*) FROM sdk_py_audit WHERE kind = $1", [conc_kind]),
                20,
            )

            sqli_payload = "'; DROP TABLE sdk_py_items; --"
            with pool.query(
                """INSERT INTO sdk_py_items (sf, u7, u4, ul, active, score, label, raw)
                   VALUES (SNOWFLAKE(), UUID7(), UUID4(), ULID(), TRUE, 1.0, $1, NULL)
                   RETURNING label""",
                [sqli_payload],
            ) as sqli_res:
                self.assertEqual(sqli_res.get_str(0, 0), sqli_payload)
            with pool.query(
                "SELECT id FROM sdk_py_items WHERE label = $1",
                ["alpha' OR '1'='1"],
            ) as taut_res:
                self.assertEqual(taut_res.row_count, 0)
            with self.assertRaises(zenon.ZenonError):
                pool.query("SELECT 1; DROP TABLE sdk_py_items")
            with pool.query("SELECT COUNT(*) FROM sdk_py_items") as intact_res:
                self.assertGreaterEqual(intact_res.get_i64(0, 0), 1)


def _count(pool: zenon.Pool, sql: str, params: list) -> int:
    with pool.query_params(sql, params) as res:
        return res.get_i64(0, 0)


if __name__ == "__main__":
    unittest.main()
