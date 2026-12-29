package zenon

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	sdkVersion       = "0.3.0"
	idleTimeout      = 300 * time.Second
	maxConnLifetime  = 3600 * time.Second
	defaultPoolConns = 8
)

type Status int32

const (
	StatusOK               Status = 0
	StatusInvalidArg       Status = 1
	StatusIO               Status = 2
	StatusAuthFailed       Status = 3
	StatusPermissionDenied Status = 4
	StatusNotFound         Status = 5
	StatusCorruption       Status = 6
	StatusInternal         Status = 7
	StatusDuplicateKey     Status = 8
	StatusTxConflict       Status = 9
	StatusTxAborted        Status = 10
	StatusQuotaExceeded    Status = 11
	StatusTimeout          Status = 12
)

const (
	CodeUniqueViolation       = "23505"
	CodeSerializationFailure  = "40001"
	CodeInFailedTransaction   = "25P02"
	CodeInsufficientPrivilege = "42501"
	CodeInvalidPassword       = "28P01"
	CodeInvalidAuthSpec       = "28000"
	CodeUndefinedTable        = "42P01"
	CodeSyntaxError           = "42601"
	CodeDataException         = "22000"
	CodeInvalidParameter      = "22023"
	CodeTooManyConnections    = "53300"
	CodeProtocolViolation     = "08P01"
	CodeQueryCanceled         = "57014"
	CodeInternalError         = "XX000"
)

var (
	ErrUniqueViolation      = errors.New("zenon: duplicate key value violates unique constraint")
	ErrSerializationFailure = errors.New("zenon: could not serialize access due to concurrent update")
	ErrTxAborted            = errors.New("zenon: current transaction is aborted")
	ErrPermissionDenied     = errors.New("zenon: permission denied")
	ErrAuthFailed           = errors.New("zenon: authentication failed")
	ErrNotFound             = errors.New("zenon: resource not found")
	ErrQuotaExceeded        = errors.New("zenon: quota or connection limit exceeded")
	ErrTimeout              = errors.New("zenon: query timed out")
)

type ColType uint8

const (
	ColNull      ColType = 0
	ColBool      ColType = 1
	ColInt64     ColType = 2
	ColFloat64   ColType = 3
	ColText      ColType = 4
	ColBytes     ColType = 5
	ColTimestamp ColType = 6
	ColUUID       ColType = 7
	ColULID       ColType = 8
	ColDecimal64  ColType = 9
	ColDecimal128 ColType = 10
)

type Error struct {
	Status     Status
	Code       string
	ServerCode uint16
	Message    string
}

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("zenon error [%s]: %s", e.Code, e.Message)
	}
	return fmt.Sprintf("zenon error (%d): %s", e.Status, e.Message)
}

func (e *Error) Is(target error) bool {
	if e == nil {
		return false
	}
	switch target {
	case ErrUniqueViolation:
		return e.Code == CodeUniqueViolation || e.Status == StatusDuplicateKey
	case ErrSerializationFailure:
		return e.Code == CodeSerializationFailure || e.Status == StatusTxConflict
	case ErrTxAborted:
		return e.Code == CodeInFailedTransaction || e.Status == StatusTxAborted
	case ErrPermissionDenied:
		return e.Code == CodeInsufficientPrivilege || e.Status == StatusPermissionDenied
	case ErrAuthFailed:
		return e.Code == CodeInvalidPassword || e.Code == CodeInvalidAuthSpec || e.Status == StatusAuthFailed
	case ErrNotFound:
		return e.Code == CodeUndefinedTable || e.Status == StatusNotFound
	case ErrQuotaExceeded:
		return e.Code == CodeTooManyConnections || e.Status == StatusQuotaExceeded
	case ErrTimeout:
		return e.Code == CodeQueryCanceled || e.Status == StatusTimeout
	default:
		return false
	}
}

func ErrorCode(err error) string {
	var zerr *Error
	if errors.As(err, &zerr) {
		return zerr.Code
	}
	return ""
}

func Version() string {
	return sdkVersion
}

type Timestamp int64
type UUID string
type ULID string
type UUIDBytes [16]byte
type ULIDBytes [16]byte

type Config struct {
	Addr       string
	NsName     string
	User       string
	Password   string
	ProducerID string
	TLSCaPEM   string
	TLSCertPEM string
	TLSKeyPEM  string
	ServerName string
	MaxConns   uint32
}

type Pool struct {
	baseCfg    Config
	producerID string
	maxConns   int
	sem        chan struct{}
	idle       chan *wireConn

	closed        atomic.Bool
	topologyEpoch atomic.Uint64
	identityEpoch atomic.Uint64
	nextIdempSeq  atomic.Uint64

	refreshMu  sync.Mutex
	mu         sync.RWMutex
	activeAddr string
	nsID       uint32
	router     *ClusterRouter
}

type Stmt struct {
	pool *Pool
	sql  string
	info preparedInfo
}

type Tx struct {
	pool     *Pool
	conn     *wireConn
	txID     uint64
	finished bool
}

func Open(cfg Config) (*Pool, error) {
	return OpenContext(context.Background(), cfg)
}

func OpenContext(ctx context.Context, cfg Config) (*Pool, error) {
	maxConns := int(cfg.MaxConns)
	if maxConns <= 0 {
		maxConns = defaultPoolConns
	}
	producerID := strings.TrimSpace(cfg.ProducerID)
	if producerID == "" || len(producerID) > 32 {
		return nil, &Error{Status: StatusInvalidArg, Message: "producer_id is required (1..=32 bytes)"}
	}
	cfg.ProducerID = producerID

	initial, err := dialWireConn(ctx, &cfg, producerID)
	if err != nil {
		return nil, err
	}
	router := newClusterRouter(splitSeedAddrs(cfg.Addr))
	topoEp := initial.topologyEpoch
	if meta, merr := initial.fetchMetadata(ctx, 0, producerID); merr == nil {
		router.applyMetadata(meta, time.Now().UnixMilli())
		if meta.TopologyEpoch > topoEp {
			topoEp = meta.TopologyEpoch
		}
	}
	activeAddr := initial.remoteAddr
	if initial.leaderHint != "" {
		activeAddr = initial.leaderHint
	}

	p := &Pool{
		baseCfg:    cfg,
		producerID: producerID,
		maxConns:   maxConns,
		sem:        make(chan struct{}, maxConns),
		idle:       make(chan *wireConn, maxConns),
		activeAddr: activeAddr,
		nsID:       initial.nsID,
		router:     router,
	}
	p.topologyEpoch.Store(topoEp)
	p.identityEpoch.Store(initial.identityEpoch)
	if activeAddr == initial.remoteAddr {
		p.idle <- initial
	} else {
		initial.close()
	}
	return p, nil
}

func (p *Pool) FetchMetadata(ctx context.Context) (*NamespaceMetadata, error) {
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()
	p.mu.RLock()
	known := p.router.TopologyEpoch
	nowMs := time.Now().UnixMilli()
	candidates := make([]string, 0, len(p.router.nodes)+len(p.router.seeds))
	for _, n := range p.router.nodes {
		if n.alive && nowMs >= n.backoffUntilMs {
			candidates = append(candidates, n.addr)
		}
	}
	for _, s := range p.router.seeds {
		found := false
		for _, c := range candidates {
			if c == s {
				found = true
				break
			}
		}
		if !found {
			candidates = append(candidates, s)
		}
	}
	p.mu.RUnlock()

	var lastErr error
	for _, addr := range candidates {
		cfg := p.baseCfg
		cfg.Addr = addr
		c, err := dialWireConn(ctx, &cfg, p.producerID)
		if err != nil {
			p.mu.Lock()
			p.router.markNodeFailed(addr, time.Now().UnixMilli())
			p.mu.Unlock()
			lastErr = err
			continue
		}
		meta, err := c.fetchMetadata(ctx, known, p.producerID)
		leaderHint := c.leaderHint
		c.close()
		if err != nil {
			p.mu.Lock()
			p.router.markNodeFailed(addr, time.Now().UnixMilli())
			p.mu.Unlock()
			lastErr = err
			continue
		}
		p.mu.Lock()
		nowRefreshMs := time.Now().UnixMilli()
		p.router.markNodeHealthy(addr)
		p.router.applyMetadata(meta, nowRefreshMs)
		if leaderHint != "" {
			p.activeAddr = leaderHint
		} else if len(p.router.shards) > 0 && p.router.shards[0].leaderNodeIdx >= 0 && p.router.shards[0].leaderNodeIdx < len(p.router.nodes) {
			activeHealthy := false
			for _, n := range p.router.nodes {
				if n.addr == p.activeAddr && n.alive && nowRefreshMs >= n.backoffUntilMs {
					activeHealthy = true
					break
				}
			}
			if p.activeAddr == "" || !activeHealthy {
				p.activeAddr = p.router.nodes[p.router.shards[0].leaderNodeIdx].addr
			}
		}
		if meta.TopologyEpoch > p.topologyEpoch.Load() {
			p.topologyEpoch.Store(meta.TopologyEpoch)
		}
		p.mu.Unlock()
		return meta, nil
	}
	if lastErr == nil {
		lastErr = &Error{Status: StatusTimeout, Message: "metadata refresh failed"}
	}
	return nil, lastErr
}

func isRetriableFailoverErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrShardUnavailable) {
		return true
	}
	var ze *Error
	if !errors.As(err, &ze) {
		return false
	}
	switch ze.Status {
	case StatusIO, StatusTimeout:
		return true
	case StatusTxConflict:
		return isFailoverTxConflictMessage(ze.Message)
	default:
		return false
	}
}

func isFailoverTxConflictMessage(msg string) bool {
	low := strings.ToLower(msg)
	for _, needle := range [...]string{
		"not raft leader",
		"not leader",
		"leadership lost",
		"leader read index",
		"no raft leader",
		"no meta-raft leader",
		"no known raft leader",
		"explicit transactions require raft leader",
		"leader transfer",
		"shard unavailable",
		"quorum",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func (p *Pool) failoverAfterNodeError(ctx context.Context, failedAddr string) {
	nowMs := time.Now().UnixMilli()
	p.mu.Lock()
	p.router.markNodeFailed(failedAddr, nowMs)
	if next := p.router.pickHealthyNode(failedAddr, nowMs); next != "" {
		p.activeAddr = next
		p.topologyEpoch.Add(1)
	}
	p.mu.Unlock()
	_, _ = p.FetchMetadata(ctx)
}

func (p *Pool) ProducerID() string {
	if p == nil {
		return ""
	}
	return p.producerID
}

func (p *Pool) snapshotCfg() (Config, uint64, uint64, error) {
	if p.closed.Load() {
		return Config{}, 0, 0, errors.New("zenon: pool is closed")
	}
	p.mu.RLock()
	addr := p.activeAddr
	p.mu.RUnlock()
	cfg := p.baseCfg
	cfg.Addr = addr
	return cfg, p.topologyEpoch.Load(), p.identityEpoch.Load(), nil
}

func (p *Pool) acquire(ctx context.Context) (*wireConn, error) {
	if p == nil || p.closed.Load() {
		return nil, errors.New("zenon: pool is closed")
	}
	var ctxDone <-chan struct{}
	if ctx != nil {
		ctxDone = ctx.Done()
	}
	select {
	case p.sem <- struct{}{}:
	case <-ctxDone:
		return nil, ctx.Err()
	}
	if p.closed.Load() {
		<-p.sem
		return nil, errors.New("zenon: pool is closed")
	}
	topo := p.topologyEpoch.Load()
	ident := p.identityEpoch.Load()
	for {
		select {
		case c := <-p.idle:
			if !c.healthy || c.closed || c.activeTxID != 0 ||
				c.topologyEpoch < topo || c.identityEpoch < ident {
				c.close()
				continue
			}
			return c, nil
		default:
			cfg, _, _, err := p.snapshotCfg()
			if err != nil {
				<-p.sem
				return nil, err
			}
			c, err := dialWireConn(ctx, &cfg, p.producerID)
			if err != nil {
				<-p.sem
				return nil, err
			}
			return c, nil
		}
	}
}

func (p *Pool) release(c *wireConn) {
	if c == nil {
		return
	}
	defer func() { <-p.sem }()
	if p.closed.Load() || !c.healthy || c.closed || c.activeTxID != 0 {
		c.close()
		return
	}
	topo := p.topologyEpoch.Load()
	ident := p.identityEpoch.Load()
	if c.leaderHint == "" && c.topologyEpoch <= topo && c.identityEpoch <= ident {
		select {
		case p.idle <- c:
		default:
			c.close()
		}
		return
	}

	p.mu.Lock()
	leaderChanged := false
	if !p.closed.Load() {
		curTopo := p.topologyEpoch.Load()
		if c.leaderHint != "" && c.leaderHint != p.activeAddr && c.topologyEpoch >= curTopo {
			p.activeAddr = c.leaderHint
			if c.topologyEpoch > curTopo {
				p.topologyEpoch.Store(c.topologyEpoch)
			} else {
				p.topologyEpoch.Store(curTopo + 1)
			}
			leaderChanged = true
		} else if c.topologyEpoch > curTopo {
			p.topologyEpoch.Store(c.topologyEpoch)
		}
		if c.identityEpoch > p.identityEpoch.Load() {
			p.identityEpoch.Store(c.identityEpoch)
		}
		if c.nsID != 0 {
			p.nsID = c.nsID
		}
	}
	p.mu.Unlock()

	if p.closed.Load() || leaderChanged {
		c.close()
		return
	}
	select {
	case p.idle <- c:
	default:
		c.close()
	}
}

func (p *Pool) Close() {
	if p == nil {
		return
	}
	if p.closed.Swap(true) {
		return
	}
	for {
		select {
		case c := <-p.idle:
			c.close()
		default:
			return
		}
	}
}

func (p *Pool) Ping() error {
	return p.PingContext(context.Background())
}

func (p *Pool) PingContext(ctx context.Context) error {
	c, err := p.acquire(ctx)
	if err != nil {
		return err
	}
	err = c.ping(ctx)
	p.release(c)
	return err
}

func (p *Pool) Query(sql string) (*Result, error) {
	return p.QueryContext(context.Background(), sql)
}

func (p *Pool) QueryContext(ctx context.Context, sql string, args ...any) (*Result, error) {
	if len(args) > 0 {
		return p.QueryParamsContext(ctx, sql, args...)
	}
	c, err := p.acquire(ctx)
	if err != nil {
		if isRetriableFailoverErr(err) {
			p.mu.RLock()
			failed := p.activeAddr
			p.mu.RUnlock()
			p.failoverAfterNodeError(ctx, failed)
			c, err = p.acquire(ctx)
		}
		if err != nil {
			return nil, err
		}
	}
	usedAddr := c.remoteAddr
	res, err := c.query(ctx, 0, sql)
	if err != nil && isRetriableFailoverErr(err) {
		c.healthy = false
		p.release(c)
		p.failoverAfterNodeError(ctx, usedAddr)
		rc, rerr := p.acquire(ctx)
		if rerr != nil {
			return nil, rerr
		}
		res, err = rc.query(ctx, 0, sql)
		p.release(rc)
		return res, err
	}
	p.release(c)
	return res, err
}

func (p *Pool) QueryIdempotentContext(ctx context.Context, sql string) (*Result, error) {
	seq := p.nextIdempSeq.Add(1)
	txField := idempotentSeqBit | (seq & ^idempotentSeqBit)
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		c, err := p.acquire(ctx)
		if err != nil {
			p.mu.RLock()
			failed := p.activeAddr
			p.mu.RUnlock()
			p.failoverAfterNodeError(ctx, failed)
			lastErr = err
			continue
		}
		usedAddr := c.remoteAddr
		res, err := c.query(ctx, txField, sql)
		if err == nil {
			p.mu.Lock()
			p.router.markNodeHealthy(usedAddr)
			p.mu.Unlock()
			p.release(c)
			return res, nil
		}
		if isRetriableFailoverErr(err) && attempt < 2 {
			c.healthy = false
			p.release(c)
			p.failoverAfterNodeError(ctx, usedAddr)
			lastErr = err
			continue
		}
		p.release(c)
		return nil, err
	}
	return nil, lastErr
}

func (p *Pool) QueryRow(ctx context.Context, sql string, args ...any) Row {
	res, err := p.QueryContext(ctx, sql, args...)
	return Row{res: res, err: err}
}

func (p *Pool) Exec(sql string) (uint64, error) {
	return p.ExecContext(context.Background(), sql)
}

func (p *Pool) ExecContext(ctx context.Context, sql string, args ...any) (uint64, error) {
	res, err := p.QueryContext(ctx, sql, args...)
	if err != nil {
		return 0, err
	}
	defer res.Close()
	return res.RowsAffected(), nil
}

func isStaleStmtErr(err error) bool {
	var ze *Error
	if !errors.As(err, &ze) {
		return false
	}
	if ze.Status != StatusNotFound && ze.Status != StatusCorruption {
		return false
	}
	low := strings.ToLower(ze.Message)
	return strings.Contains(low, "statement") || strings.Contains(low, "stmt")
}

func (p *Pool) QueryParams(sql string, args ...any) (*Result, error) {
	return p.QueryParamsContext(context.Background(), sql, args...)
}

func (p *Pool) QueryParamsContext(ctx context.Context, sql string, args ...any) (*Result, error) {
	c, err := p.acquire(ctx)
	if err != nil {
		return nil, err
	}
	info, err := c.prepare(ctx, sql)
	if err != nil {
		p.release(c)
		return nil, err
	}
	res, err := c.execPrepared(ctx, 0, info.stmtID, args)
	if err != nil && isStaleStmtErr(err) {
		delete(c.stmtCache, sql)
		if info, err = c.prepare(ctx, sql); err == nil {
			res, err = c.execPrepared(ctx, 0, info.stmtID, args)
		}
	}
	p.release(c)
	return res, err
}

func (p *Pool) ExecParams(sql string, args ...any) (uint64, error) {
	return p.ExecParamsContext(context.Background(), sql, args...)
}

func (p *Pool) ExecParamsContext(ctx context.Context, sql string, args ...any) (uint64, error) {
	res, err := p.QueryParamsContext(ctx, sql, args...)
	if err != nil {
		return 0, err
	}
	defer res.Close()
	return res.RowsAffected(), nil
}

func (p *Pool) Prepare(sql string) (*Stmt, error) {
	return p.PrepareContext(context.Background(), sql)
}

func (p *Pool) PrepareContext(ctx context.Context, sql string) (*Stmt, error) {
	c, err := p.acquire(ctx)
	if err != nil {
		return nil, err
	}
	info, err := c.prepare(ctx, sql)
	p.release(c)
	if err != nil {
		return nil, err
	}
	return &Stmt{pool: p, sql: sql, info: info}, nil
}

func (p *Pool) BeginTx() (*Tx, error) {
	return p.BeginTxContext(context.Background())
}

func (p *Pool) BeginTxContext(ctx context.Context) (*Tx, error) {
	c, err := p.acquire(ctx)
	if err != nil {
		return nil, err
	}
	txID, err := c.beginTx(ctx)
	if err != nil {
		p.release(c)
		return nil, err
	}
	return &Tx{pool: p, conn: c, txID: txID}, nil
}

func (p *Pool) Notify(channel string, payload []byte) (uint64, error) {
	return p.NotifyContext(context.Background(), channel, payload)
}

func (p *Pool) NotifyContext(ctx context.Context, channel string, payload []byte) (uint64, error) {
	c, err := p.acquire(ctx)
	if err != nil {
		return 0, err
	}
	n, err := c.notify(ctx, 0, channel, payload)
	p.release(c)
	return n, err
}

func (p *Pool) Watch(ctx context.Context, opts WatchOptions) (*WatchStream, error) {
	if p == nil {
		return nil, errors.New("zenon: pool is closed")
	}
	cfg, _, _, err := p.snapshotCfg()
	if err != nil {
		return nil, err
	}
	conn, err := dialWireConn(ctx, &cfg, p.producerID)
	if err != nil {
		return nil, err
	}
	ws, err := openWatchStream(ctx, p, conn, opts)
	if err != nil {
		conn.close()
		return nil, err
	}
	return ws, nil
}

func (p *Pool) Listen(ctx context.Context, opts ListenOptions) (*ListenStream, error) {
	if p == nil {
		return nil, errors.New("zenon: pool is closed")
	}
	cfg, _, _, err := p.snapshotCfg()
	if err != nil {
		return nil, err
	}
	conn, err := dialWireConn(ctx, &cfg, p.producerID)
	if err != nil {
		return nil, err
	}
	ls, err := openListenStream(ctx, conn, opts)
	if err != nil {
		conn.close()
		return nil, err
	}
	return ls, nil
}

func (s *Stmt) Close() {
	if s == nil {
		return
	}
	s.pool = nil
	s.sql = ""
}

func (s *Stmt) Query(args ...any) (*Result, error) {
	return s.QueryContext(context.Background(), args...)
}

func (s *Stmt) QueryContext(ctx context.Context, args ...any) (*Result, error) {
	if s == nil || s.pool == nil {
		return nil, errors.New("zenon: statement is closed")
	}
	return s.pool.QueryParamsContext(ctx, s.sql, args...)
}

func (s *Stmt) Exec(args ...any) (uint64, error) {
	return s.ExecContext(context.Background(), args...)
}

func (s *Stmt) ExecContext(ctx context.Context, args ...any) (uint64, error) {
	res, err := s.QueryContext(ctx, args...)
	if err != nil {
		return 0, err
	}
	defer res.Close()
	return res.RowsAffected(), nil
}

func (t *Tx) Query(sql string) (*Result, error) {
	return t.QueryContext(context.Background(), sql)
}

func (t *Tx) QueryContext(ctx context.Context, sql string, args ...any) (*Result, error) {
	if t == nil || t.conn == nil || t.finished {
		return nil, errors.New("zenon: transaction is closed")
	}
	if len(args) > 0 {
		return t.QueryParamsContext(ctx, sql, args...)
	}
	return t.conn.query(ctx, t.txID, sql)
}

func (t *Tx) QueryRow(ctx context.Context, sql string, args ...any) Row {
	res, err := t.QueryContext(ctx, sql, args...)
	return Row{res: res, err: err}
}

func (t *Tx) Exec(sql string) (uint64, error) {
	return t.ExecContext(context.Background(), sql)
}

func (t *Tx) ExecContext(ctx context.Context, sql string, args ...any) (uint64, error) {
	res, err := t.QueryContext(ctx, sql, args...)
	if err != nil {
		return 0, err
	}
	defer res.Close()
	return res.RowsAffected(), nil
}

func (t *Tx) QueryParams(sql string, args ...any) (*Result, error) {
	return t.QueryParamsContext(context.Background(), sql, args...)
}

func (t *Tx) QueryParamsContext(ctx context.Context, sql string, args ...any) (*Result, error) {
	if t == nil || t.conn == nil || t.finished {
		return nil, errors.New("zenon: transaction is closed")
	}
	info, err := t.conn.prepare(ctx, sql)
	if err != nil {
		return nil, err
	}
	res, err := t.conn.execPrepared(ctx, t.txID, info.stmtID, args)
	if err != nil && isStaleStmtErr(err) {
		delete(t.conn.stmtCache, sql)
		if info, err = t.conn.prepare(ctx, sql); err == nil {
			res, err = t.conn.execPrepared(ctx, t.txID, info.stmtID, args)
		}
	}
	return res, err
}

func (t *Tx) ExecParams(sql string, args ...any) (uint64, error) {
	return t.ExecParamsContext(context.Background(), sql, args...)
}

func (t *Tx) ExecParamsContext(ctx context.Context, sql string, args ...any) (uint64, error) {
	res, err := t.QueryParamsContext(ctx, sql, args...)
	if err != nil {
		return 0, err
	}
	defer res.Close()
	return res.RowsAffected(), nil
}

func (t *Tx) ExecPrepared(stmt *Stmt, args ...any) (*Result, error) {
	return t.ExecPreparedContext(context.Background(), stmt, args...)
}

func (t *Tx) ExecPreparedContext(ctx context.Context, stmt *Stmt, args ...any) (*Result, error) {
	if t == nil || t.conn == nil || t.finished {
		return nil, errors.New("zenon: transaction is closed")
	}
	if stmt == nil || stmt.sql == "" {
		return nil, errors.New("zenon: statement is closed")
	}
	return t.QueryParamsContext(ctx, stmt.sql, args...)
}

func (t *Tx) Notify(channel string, payload []byte) error {
	return t.NotifyContext(context.Background(), channel, payload)
}

func (t *Tx) NotifyContext(ctx context.Context, channel string, payload []byte) error {
	if t == nil || t.conn == nil || t.finished {
		return errors.New("zenon: transaction is closed")
	}
	_, err := t.conn.notify(ctx, t.txID, channel, payload)
	return err
}

func (t *Tx) Commit() error {
	return t.CommitContext(context.Background())
}

func (t *Tx) CommitContext(ctx context.Context) error {
	if t == nil || t.conn == nil || t.finished {
		return errors.New("zenon: transaction is closed")
	}
	t.finished = true
	conn := t.conn
	t.conn = nil
	err := conn.commitTx(ctx, t.txID)
	t.pool.release(conn)
	return err
}

func (t *Tx) Rollback() error {
	return t.RollbackContext(context.Background())
}

func (t *Tx) RollbackContext(ctx context.Context) error {
	if t == nil || t.conn == nil || t.finished {
		return nil
	}
	t.finished = true
	conn := t.conn
	t.conn = nil
	err := conn.rollbackTx(ctx, t.txID)
	t.pool.release(conn)
	return err
}
