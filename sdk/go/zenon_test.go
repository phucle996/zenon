package zenon

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"
)

func TestABI(t *testing.T) {
	if got := Version(); got != "0.3.0" {
		t.Fatalf("Version() = %q, want %q", got, "0.3.0")
	}

	uStr := UUID("01950000-0000-7000-8000-000000000001")
	lStr := ULID("01ARZ3NDEKTSV4RRFFQ69G5FAV")
	var uRaw UUIDBytes
	var lRaw ULIDBytes
	uRaw[0] = 0x01
	lRaw[15] = 0x7f
	rawBytes := []byte{1, 2, 3}
	encoded, err := encodeParams(nil, []any{
		nil,
		true,
		int(1),
		int32(2),
		int64(3),
		float64(4.5),
		Timestamp(5),
		uStr,
		lStr,
		uRaw,
		lRaw,
		"hello",
		rawBytes,
	})
	if err != nil {
		t.Fatalf("encodeParams failed: %v", err)
	}
	if len(encoded) == 0 {
		t.Fatal("expected non-empty encoded params")
	}
	if raw, ok := parseUUID(string(uStr)); !ok || formatUUID(raw) != string(uStr) {
		t.Fatalf("UUID roundtrip failed: %q", uStr)
	}
	if raw, ok := parseULID(string(lStr)); !ok || formatULID(raw) != string(lStr) {
		t.Fatalf("ULID roundtrip failed: %q", lStr)
	}
	if _, err := encodeParams(nil, []any{struct{}{}}); err == nil {
		t.Fatal("expected error for unsupported param type")
	}

	if _, err := Open(Config{Addr: "127.0.0.1:5434", NsName: "default", User: "zenon"}); err == nil {
		t.Fatal("expected error when ProducerID is omitted")
	} else {
		var zerr *Error
		if !errors.As(err, &zerr) || zerr.Status != StatusInvalidArg {
			t.Fatalf("expected StatusInvalidArg for missing ProducerID, got %v", err)
		}
	}

	var nilPool *Pool
	nilPool.Close()
	if err := nilPool.Ping(); err == nil {
		t.Fatal("expected error from nil Pool.Ping")
	}
	if _, err := nilPool.Query("SELECT 1"); err == nil {
		t.Fatal("expected error from nil Pool.Query")
	}
	if _, err := nilPool.QueryParams("SELECT $1", 1); err == nil {
		t.Fatal("expected error from nil Pool.QueryParams")
	}
	if _, err := nilPool.ExecParams("SELECT $1", 1); err == nil {
		t.Fatal("expected error from nil Pool.ExecParams")
	}
	if _, err := nilPool.Prepare("SELECT $1"); err == nil {
		t.Fatal("expected error from nil Pool.Prepare")
	}
	if _, err := nilPool.BeginTx(); err == nil {
		t.Fatal("expected error from nil Pool.BeginTx")
	}

	var nilStmt *Stmt
	nilStmt.Close()
	if _, err := nilStmt.Query(1); err == nil {
		t.Fatal("expected error from nil Stmt.Query")
	}

	var nilTx *Tx
	if err := nilTx.Rollback(); err != nil {
		t.Fatalf("nil Tx.Rollback = %v", err)
	}
	if err := nilTx.Commit(); err == nil {
		t.Fatal("expected error from nil Tx.Commit")
	}
	if _, err := nilTx.Query("SELECT 1"); err == nil {
		t.Fatal("expected error from nil Tx.Query")
	}
	if _, err := nilTx.QueryParams("SELECT $1", 1); err == nil {
		t.Fatal("expected error from nil Tx.QueryParams")
	}
	if _, err := nilTx.ExecParams("SELECT $1", 1); err == nil {
		t.Fatal("expected error from nil Tx.ExecParams")
	}
	if _, err := nilTx.ExecPrepared(nil, 1); err == nil {
		t.Fatal("expected error from nil Tx.ExecPrepared")
	}

	var nilRes *Result
	nilRes.Close()
	if nilRes.RowCount() != 0 || nilRes.ColCount() != 0 || nilRes.RowsAffected() != 0 || nilRes.ChunkCount() != 0 {
		t.Fatal("expected zero counts for nil Result")
	}
	if nilRes.ColName(0) != "" || nilRes.ColType(0) != ColNull || !nilRes.IsNull(0, 0) || nilRes.Tag() != "" {
		t.Fatal("unexpected metadata for nil Result")
	}
	if _, _, err := nilRes.RawChunk(0); err == nil {
		t.Fatal("expected error from nil Result.RawChunk")
	}

	makeErrPayload := func(sqlstate string, code uint16, msg string) []byte {
		b := make([]byte, 0, 9+len(msg))
		b = append(b, sqlstate...)
		b = append(b, byte(code), byte(code>>8), byte(len(msg)), byte(len(msg)>>8))
		return append(b, msg...)
	}
	for _, tc := range []struct {
		sqlstate string
		code     uint16
		sentinel error
		status   Status
	}{
		{CodeUniqueViolation, 409, ErrUniqueViolation, StatusDuplicateKey},
		{CodeSerializationFailure, 409, ErrSerializationFailure, StatusTxConflict},
		{CodeInFailedTransaction, 400, ErrTxAborted, StatusTxAborted},
		{CodeInsufficientPrivilege, 403, ErrPermissionDenied, StatusPermissionDenied},
		{CodeInvalidPassword, 401, ErrAuthFailed, StatusAuthFailed},
		{CodeUndefinedTable, 404, ErrNotFound, StatusNotFound},
		{CodeTooManyConnections, 429, ErrQuotaExceeded, StatusQuotaExceeded},
		{CodeQueryCanceled, 408, ErrTimeout, StatusTimeout},
	} {
		err := decodeServerError(makeErrPayload(tc.sqlstate, tc.code, "boom"))
		var zerr *Error
		if !errors.As(err, &zerr) || zerr.Code != tc.sqlstate || zerr.Status != tc.status || ErrorCode(err) != tc.sqlstate || !errors.Is(err, tc.sentinel) {
			t.Fatalf("decodeServerError(%s) = %#v, want status=%d sentinel=%v", tc.sqlstate, err, tc.status, tc.sentinel)
		}
	}
}

func TestIsRetriableFailoverErr(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "status_io", err: &Error{Status: StatusIO, Message: "connection reset"}, want: true},
		{name: "status_timeout", err: &Error{Status: StatusTimeout, Code: CodeQueryCanceled, Message: "timeout"}, want: true},
		{name: "shard_unavailable", err: ErrShardUnavailable, want: true},
		{name: "shard_unavailable_wrapped", err: fmt.Errorf("%w: shard 0 circuit open", ErrShardUnavailable), want: true},
		{name: "status_duplicate_key", err: &Error{Status: StatusDuplicateKey, Code: CodeUniqueViolation, Message: "duplicate"}, want: false},
		{name: "status_internal", err: &Error{Status: StatusInternal, Code: CodeInternalError, Message: "internal"}, want: false},
		{name: "other_error", err: errors.New("plain error"), want: false},

		{name: "40001_not_raft_leader", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "tx conflict: not raft leader"}, want: true},
		{name: "40001_not_leader", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "NOT LEADER"}, want: true},
		{name: "40001_leadership_lost", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "tx conflict: leadership lost before commit"}, want: true},
		{name: "40001_leader_read_index", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "tx conflict: leader read index failed"}, want: true},
		{name: "40001_no_raft_leader", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "tx conflict: no raft leader available for forwarding"}, want: true},
		{name: "40001_no_meta_raft_leader", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "tx conflict: no meta-raft leader available"}, want: true},
		{name: "40001_no_known_raft_leader", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "tx conflict: no known raft leader"}, want: true},
		{name: "40001_explicit_tx_require_leader", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "tx conflict: explicit transactions require raft leader"}, want: true},
		{name: "40001_leader_transfer", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "tx conflict: leader transfer in progress"}, want: true},
		{name: "40001_shard_unavailable", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "shard unavailable"}, want: true},
		{name: "40001_quorum_lost", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "quorum lost"}, want: true},

		{name: "40001_first_committer_wins", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "tx conflict: first-committer-wins conflict against tx 42"}, want: false},
		{name: "40001_in_flight_write_conflict", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "tx conflict: concurrent in-flight write conflict"}, want: false},
		{name: "40001_2pc_prepare_aborted", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "tx conflict: cross-shard 2PC prepare aborted"}, want: false},
		{name: "40001_serialize_concurrent_update", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "tx conflict: could not serialize access due to concurrent update"}, want: false},
		{name: "40001_write_write_conflict", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: "tx conflict: write-write conflict with active intent tx 7"}, want: false},
		{name: "40001_empty_msg", err: &Error{Status: StatusTxConflict, Code: CodeSerializationFailure, Message: ""}, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRetriableFailoverErr(tc.err); got != tc.want {
				t.Fatalf("isRetriableFailoverErr(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestLiveE2E(t *testing.T) {
	addr := os.Getenv("ZENON_ADDR")
	if addr == "" {
		t.Skip("ZENON_ADDR unset")
	}
	if got := Version(); got != "0.3.0" {
		t.Fatalf("Version() = %q, want 0.3.0", got)
	}

	ns := os.Getenv("ZENON_NS")
	if ns == "" {
		ns = "default"
	}
	user := os.Getenv("ZENON_USER")
	if user == "" {
		user = "zenon"
	}
	pool, err := Open(Config{
		Addr:       addr,
		NsName:     ns,
		User:       user,
		Password:   os.Getenv("ZENON_PASSWORD"),
		ProducerID: "sdk-go-live",
		MaxConns:   8,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer pool.Close()

	if err := pool.Ping(); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	ddls := []string{
		`CREATE TABLE IF NOT EXISTS sdk_go_items (
			id BIGSERIAL PRIMARY KEY,
			sf SNOWFLAKE NOT NULL,
			u7 UUID7 NOT NULL,
			u4 UUID4 NOT NULL,
			ul ULID NOT NULL,
			active BOOLEAN NOT NULL,
			score DOUBLE PRECISION,
			label TEXT NOT NULL,
			raw BYTEA
		)`,
		`CREATE TABLE IF NOT EXISTS sdk_go_audit (
			id BIGSERIAL PRIMARY KEY,
			item_id BIGINT NOT NULL,
			kind TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sdk_go_likes (
			item_id BIGINT NOT NULL,
			username TEXT NOT NULL,
			PRIMARY KEY (item_id, username)
		)`,
	}
	for _, ddl := range ddls {
		if _, err := pool.Exec(ddl); err != nil {
			t.Fatalf("DDL failed: %v", err)
		}
	}

	runTag := fmt.Sprintf("%d", time.Now().UnixNano())
	u7In := UUID("01950000-0000-7000-8000-000000000001")
	ulIn := ULID("01ARZ3NDEKTSV4RRFFQ69G5FAV")
	rawIn := []byte{1, 2, 3}

	insRes, err := pool.QueryParams(
		`INSERT INTO sdk_go_items (sf, u7, u4, ul, active, score, label, raw)
		 VALUES (SNOWFLAKE(), $1, UUID4(), $2, $3, $4, $5, $6)
		 RETURNING id, sf, u7, u4, ul, active, score, label, raw`,
		u7In, ulIn, true, 42.5, "alpha", rawIn,
	)
	if err != nil {
		t.Fatalf("QueryParams insert: %v", err)
	}
	defer insRes.Close()

	if insRes.RowCount() != 1 {
		t.Fatalf("RowCount = %d, want 1", insRes.RowCount())
	}
	itemID, err := insRes.GetInt64(0, 0)
	if err != nil || itemID < 1 {
		t.Fatalf("itemID = %d, err = %v", itemID, err)
	}
	sf, err := insRes.GetInt64(0, 1)
	if err != nil || sf <= 0 {
		t.Fatalf("sf = %d, err = %v", sf, err)
	}
	gotU7, err := insRes.GetString(0, 2)
	if err != nil || gotU7 != string(u7In) {
		t.Fatalf("u7 = %q, want %q, err = %v", gotU7, u7In, err)
	}
	gotU4, err := insRes.GetString(0, 3)
	if err != nil || len(gotU4) != 36 {
		t.Fatalf("u4 = %q, err = %v", gotU4, err)
	}
	gotUL, err := insRes.GetString(0, 4)
	if err != nil || gotUL != string(ulIn) {
		t.Fatalf("ul = %q, want %q, err = %v", gotUL, ulIn, err)
	}
	gotActive, err := insRes.GetBool(0, 5)
	if err != nil || !gotActive {
		t.Fatalf("active = %v, err = %v", gotActive, err)
	}
	gotScore, err := insRes.GetFloat64(0, 6)
	if err != nil || gotScore != 42.5 {
		t.Fatalf("score = %v, err = %v", gotScore, err)
	}
	gotLabel, err := insRes.GetString(0, 7)
	if err != nil || gotLabel != "alpha" {
		t.Fatalf("label = %q, err = %v", gotLabel, err)
	}
	gotRaw, err := insRes.GetBytes(0, 8)
	if err != nil || !bytes.Equal(gotRaw, rawIn) {
		t.Fatalf("raw = %v, err = %v", gotRaw, err)
	}
	if insRes.ChunkCount() < 1 {
		t.Fatalf("ChunkCount = %d, want >= 1", insRes.ChunkCount())
	}
	chunk, _, err := insRes.RawChunk(0)
	if err != nil || len(chunk) == 0 {
		t.Fatalf("RawChunk len = %d, err = %v", len(chunk), err)
	}

	nullRes, err := pool.QueryParams(
		`INSERT INTO sdk_go_items (sf, u7, u4, ul, active, score, label, raw)
		 VALUES (SNOWFLAKE(), UUID7(), UUID4(), ULID(), FALSE, $1, $2, $3)
		 RETURNING id, score, raw`,
		nil, "nullable", nil,
	)
	if err != nil {
		t.Fatalf("QueryParams null insert: %v", err)
	}
	if !nullRes.IsNull(0, 1) || !nullRes.IsNull(0, 2) {
		nullRes.Close()
		t.Fatal("expected NULL score and raw")
	}
	nullRes.Close()

	stmt, err := pool.Prepare("SELECT id, label, score FROM sdk_go_items WHERE id = $1")
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	defer stmt.Close()
	selRes, err := stmt.Query(itemID)
	if err != nil {
		t.Fatalf("Stmt.Query: %v", err)
	}
	selLabel, err := selRes.GetString(0, 1)
	selRes.Close()
	if err != nil || selLabel != "alpha" {
		t.Fatalf("selLabel = %q, err = %v", selLabel, err)
	}

	wcteRes, err := pool.QueryParams(
		`WITH ins AS (
			INSERT INTO sdk_go_items (sf, u7, u4, ul, active, score, label, raw)
			VALUES (SNOWFLAKE(), UUID7(), UUID4(), ULID(), TRUE, 9.5, $1, NULL)
			RETURNING id, label
		 ), aud AS (
			INSERT INTO sdk_go_audit (item_id, kind)
			SELECT id, 'created' FROM ins RETURNING id
		 )
		 SELECT id, label FROM ins`,
		"wcte_post",
	)
	if err != nil {
		t.Fatalf("wCTE: %v", err)
	}
	wcteID, err := wcteRes.GetInt64(0, 0)
	if err != nil {
		wcteRes.Close()
		t.Fatalf("wcteID: %v", err)
	}
	wcteLabel, err := wcteRes.GetString(0, 1)
	wcteRes.Close()
	if err != nil || wcteLabel != "wcte_post" {
		t.Fatalf("wcteLabel = %q, err = %v", wcteLabel, err)
	}
	audCnt := queryCount(t, pool, "SELECT COUNT(*) FROM sdk_go_audit WHERE item_id = $1", wcteID)
	if audCnt != 1 {
		t.Fatalf("wCTE audit count = %d, want 1", audCnt)
	}

	toggleSQL := `WITH del AS (
			DELETE FROM sdk_go_likes WHERE item_id = $1 AND username = $2 RETURNING item_id
		), ins AS (
			INSERT INTO sdk_go_likes (item_id, username)
			SELECT $1, $2 WHERE NOT EXISTS (SELECT 1 FROM del) RETURNING item_id
		), aud AS (
			INSERT INTO sdk_go_audit (item_id, kind)
			SELECT item_id, 'like' FROM ins RETURNING id
		)
		SELECT EXISTS (SELECT 1 FROM ins) AS liked`
	t1, err := pool.QueryParams(toggleSQL, wcteID, "alice")
	if err != nil {
		t.Fatalf("toggle 1: %v", err)
	}
	liked1, err := t1.GetBool(0, 0)
	t1.Close()
	if err != nil || !liked1 {
		t.Fatalf("liked1 = %v, err = %v", liked1, err)
	}
	t2, err := pool.QueryParams(toggleSQL, wcteID, "alice")
	if err != nil {
		t.Fatalf("toggle 2: %v", err)
	}
	liked2, err := t2.GetBool(0, 0)
	t2.Close()
	if err != nil || liked2 {
		t.Fatalf("liked2 = %v, err = %v", liked2, err)
	}
	if got := queryCount(t, pool, "SELECT COUNT(*) FROM sdk_go_audit WHERE item_id = $1 AND kind = 'like'", wcteID); got != 1 {
		t.Fatalf("like audit count = %d, want 1", got)
	}

	rbKind := "rb_" + runTag
	txRB, err := pool.BeginTx()
	if err != nil {
		t.Fatalf("BeginTx rb: %v", err)
	}
	rbRes, err := txRB.QueryParams("INSERT INTO sdk_go_audit (item_id, kind) VALUES ($1, $2) RETURNING id", wcteID, rbKind)
	if err != nil {
		_ = txRB.Rollback()
		t.Fatalf("txRB.QueryParams: %v", err)
	}
	rbRes.Close()
	if err := txRB.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if got := queryCount(t, pool, "SELECT COUNT(*) FROM sdk_go_audit WHERE kind = $1", rbKind); got != 0 {
		t.Fatalf("rolled back count = %d, want 0", got)
	}

	cmKind := "cm_" + runTag
	txCM, err := pool.BeginTx()
	if err != nil {
		t.Fatalf("BeginTx cm: %v", err)
	}
	if _, err := txCM.ExecParams("INSERT INTO sdk_go_audit (item_id, kind) VALUES ($1, $2)", wcteID, cmKind); err != nil {
		_ = txCM.Rollback()
		t.Fatalf("txCM.ExecParams: %v", err)
	}
	if err := txCM.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if got := queryCount(t, pool, "SELECT COUNT(*) FROM sdk_go_audit WHERE kind = $1", cmKind); got != 1 {
		t.Fatalf("committed count = %d, want 1", got)
	}

	if _, err := pool.ExecParams("INSERT INTO sdk_go_likes (item_id, username) VALUES ($1, $2)", wcteID, "dup_user"); err != nil {
		t.Fatalf("insert dup_user 1: %v", err)
	}
	_, dupErr := pool.ExecParams("INSERT INTO sdk_go_likes (item_id, username) VALUES ($1, $2)", wcteID, "dup_user")
	if ErrorCode(dupErr) != CodeUniqueViolation || !errors.Is(dupErr, ErrUniqueViolation) {
		t.Fatalf("expected 23505/ErrUniqueViolation, got %v", dupErr)
	}
	updRows, err := pool.ExecParams("UPDATE sdk_go_items SET label = $1 WHERE id = $2", "alpha", itemID)
	if err != nil || updRows != 1 {
		t.Fatalf("UPDATE RowsAffected = %d, err = %v", updRows, err)
	}
	delRows, err := pool.ExecParams("DELETE FROM sdk_go_likes WHERE item_id = $1 AND username = $2", wcteID, "dup_user")
	if err != nil || delRows != 1 {
		t.Fatalf("DELETE RowsAffected = %d, err = %v", delRows, err)
	}

	roUser := os.Getenv("ZENON_RO_USER")
	roPass := os.Getenv("ZENON_RO_PASSWORD")
	if roUser != "" && roPass != "" {
		roPool, err := Open(Config{
			Addr:       addr,
			NsName:     ns,
			User:       roUser,
			Password:   roPass,
			ProducerID: "sdk-go-live-ro",
			MaxConns:   2,
		})
		if err != nil {
			t.Fatalf("Open RO: %v", err)
		}
		defer roPool.Close()
		_, err = roPool.Query("INSERT INTO sdk_go_audit (item_id, kind) VALUES (1, 'deny')")
		var zerr *Error
		if !errors.As(err, &zerr) || zerr.Status != StatusPermissionDenied || zerr.Code != CodeInsufficientPrivilege || !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("expected 42501/StatusPermissionDenied, got %v", err)
		}
	}

	concKind := "conc_" + runTag
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for g := range 8 {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := range 5 {
				r, err := pool.QueryParams(
					"INSERT INTO sdk_go_audit (item_id, kind) VALUES ($1, $2) RETURNING id",
					int64(gid*100+i), concKind,
				)
				if err != nil {
					errCh <- err
					return
				}
				rc := r.RowCount()
				r.Close()
				if rc != 1 {
					errCh <- fmt.Errorf("row count = %d, want 1", rc)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent insert failed: %v", err)
	}
	if got := queryCount(t, pool, "SELECT COUNT(*) FROM sdk_go_audit WHERE kind = $1", concKind); got != 40 {
		t.Fatalf("concurrent count = %d, want 40", got)
	}

	sqliPayload := "'; DROP TABLE sdk_go_items; --"
	sqliRes, err := pool.QueryParams(
		`INSERT INTO sdk_go_items (sf, u7, u4, ul, active, score, label, raw)
		 VALUES (SNOWFLAKE(), UUID7(), UUID4(), ULID(), TRUE, 1.0, $1, NULL)
		 RETURNING label`,
		sqliPayload,
	)
	if err != nil {
		t.Fatalf("SQLi payload insert failed: %v", err)
	}
	gotSQLiLabel, err := sqliRes.GetString(0, 0)
	sqliRes.Close()
	if err != nil || gotSQLiLabel != sqliPayload {
		t.Fatalf("SQLi roundtrip = %q, want %q, err = %v", gotSQLiLabel, sqliPayload, err)
	}
	tautRes, err := pool.QueryParams(
		"SELECT id FROM sdk_go_items WHERE label = $1",
		"alpha' OR '1'='1",
	)
	if err != nil {
		t.Fatalf("tautology query failed: %v", err)
	}
	tautCount := tautRes.RowCount()
	tautRes.Close()
	if tautCount != 0 {
		t.Fatalf("tautology row count = %d, want 0", tautCount)
	}
	if _, err := pool.Query("SELECT 1; DROP TABLE sdk_go_items"); err == nil {
		t.Fatal("expected stacked multi-statement query to return error")
	}
	if got := queryCount(t, pool, "SELECT COUNT(*) FROM sdk_go_items"); got < 1 {
		t.Fatalf("sdk_go_items count = %d, want >= 1", got)
	}

	var scanID int64
	var scanLabel string
	var scanScore float64
	if err := pool.QueryRow(context.Background(), "SELECT id, label, score FROM sdk_go_items WHERE id = $1", itemID).
		Scan(&scanID, &scanLabel, &scanScore); err != nil {
		t.Fatalf("QueryRow.Scan: %v", err)
	}
	if scanID != itemID || scanLabel != "alpha" || scanScore != 42.5 {
		t.Fatalf("QueryRow got (%d, %q, %v)", scanID, scanLabel, scanScore)
	}
	if err := pool.QueryRow(context.Background(), "SELECT id FROM sdk_go_items WHERE id = $1", int64(-999999)).Scan(&scanID); !errors.Is(err, ErrNoRows) {
		t.Fatalf("expected ErrNoRows, got %v", err)
	}
	var nullScore *float64
	var nullLabel sql.NullString
	if err := pool.QueryRow(context.Background(), "SELECT score, label FROM sdk_go_items WHERE label = $1", "nullable").
		Scan(&nullScore, &nullLabel); err != nil {
		t.Fatalf("QueryRow nullable: %v", err)
	}
	if nullScore != nil || !nullLabel.Valid || nullLabel.String != "nullable" {
		t.Fatalf("nullable scan got (%v, %+v)", nullScore, nullLabel)
	}

	capPool, err := Open(Config{
		Addr:       addr,
		NsName:     ns,
		User:       user,
		Password:   os.Getenv("ZENON_PASSWORD"),
		ProducerID: "sdk-go-live-cap",
		MaxConns:   1,
	})
	if err != nil {
		t.Fatalf("Open capPool: %v", err)
	}
	defer capPool.Close()
	heldTx, err := capPool.BeginTx()
	if err != nil {
		t.Fatalf("capPool BeginTx: %v", err)
	}
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	_, capErr := capPool.QueryContext(shortCtx, "SELECT 1")
	shortCancel()
	_ = heldTx.Rollback()
	if !errors.Is(capErr, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded at MaxConns=1, got %v", capErr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	watch, err := pool.Watch(ctx, WatchOptions{
		Table:         "sdk_go_items",
		AutoReconnect: true,
	})
	if err != nil {
		t.Fatalf("Watch by table name: %v", err)
	}
	defer watch.Close()
	if watch.TableID() == 0 {
		t.Fatal("expected resolved non-zero TableID")
	}
	if _, err := pool.ExecParams(
		`INSERT INTO sdk_go_items (sf, u7, u4, ul, active, score, label, raw)
		 VALUES (SNOWFLAKE(), UUID7(), UUID4(), ULID(), TRUE, 3.0, $1, NULL)`,
		"watch_before_drop",
	); err != nil {
		t.Fatalf("insert watch_before_drop: %v", err)
	}
	var firstLSN uint64
	select {
	case ev, ok := <-watch.Events():
		if !ok || ev.Kind != WatchEventCommit {
			t.Fatalf("unexpected watch event 1: ok=%v ev=%+v", ok, ev)
		}
		firstLSN = ev.LSN
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for watch event 1")
	}
	if err := watch.Ack(ctx, firstLSN); err != nil {
		t.Fatalf("watch.Ack: %v", err)
	}
	watch.writeMu.Lock()
	_ = watch.conn.raw.Close()
	watch.writeMu.Unlock()
	time.Sleep(120 * time.Millisecond)
	if _, err := pool.ExecParams(
		`INSERT INTO sdk_go_items (sf, u7, u4, ul, active, score, label, raw)
		 VALUES (SNOWFLAKE(), UUID7(), UUID4(), ULID(), TRUE, 4.0, $1, NULL)`,
		"watch_after_drop",
	); err != nil {
		t.Fatalf("insert watch_after_drop: %v", err)
	}
	select {
	case ev, ok := <-watch.Events():
		if !ok || ev.Kind != WatchEventCommit || ev.LSN <= firstLSN {
			t.Fatalf("unexpected watch event after AutoReconnect: ok=%v ev=%+v", ok, ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for watch event after AutoReconnect")
	}

	listener, err := pool.Listen(ctx, ListenOptions{Channel: "go_sdk_ch_" + runTag})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()

	txNotifyRB, err := pool.BeginTxContext(ctx)
	if err != nil {
		t.Fatalf("BeginTx notify rb: %v", err)
	}
	if err := txNotifyRB.NotifyContext(ctx, "go_sdk_ch_"+runTag, []byte("aborted")); err != nil {
		t.Fatalf("tx Notify rb: %v", err)
	}
	if err := txNotifyRB.Rollback(); err != nil {
		t.Fatalf("Rollback notify rb: %v", err)
	}

	txNotifyCM, err := pool.BeginTxContext(ctx)
	if err != nil {
		t.Fatalf("BeginTx notify cm: %v", err)
	}
	if err := txNotifyCM.NotifyContext(ctx, "go_sdk_ch_"+runTag, []byte("committed_ok")); err != nil {
		t.Fatalf("tx Notify cm: %v", err)
	}
	if err := txNotifyCM.Commit(); err != nil {
		t.Fatalf("Commit notify cm: %v", err)
	}

	select {
	case ev, ok := <-listener.Events():
		if !ok {
			t.Fatal("listen stream closed early")
		}
		if ev.Kind != NotifyEventPush || string(ev.Payload) != "committed_ok" {
			t.Fatalf("unexpected notify event: %+v", ev)
		}
		if ev.Producer != pool.ProducerID() {
			t.Fatalf("notify producer = %q, want %q", ev.Producer, pool.ProducerID())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for transactional NotifyEvent")
	}
}

func queryCount(t *testing.T, pool *Pool, sql string, args ...any) int64 {
	t.Helper()
	res, err := pool.QueryParams(sql, args...)
	if err != nil {
		t.Fatalf("queryCount %q: %v", sql, err)
	}
	defer res.Close()
	n, err := res.GetInt64(0, 0)
	if err != nil {
		t.Fatalf("queryCount GetInt64: %v", err)
	}
	return n
}
