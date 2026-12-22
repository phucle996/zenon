package zenon

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

type WatchOp uint8

const (
	WatchOpInsert WatchOp = 1
	WatchOpUpdate WatchOp = 2
	WatchOpDelete WatchOp = 3
)

type WatchEventKind uint8

const (
	WatchEventCommit  WatchEventKind = 0
	WatchEventGap     WatchEventKind = 1
	WatchEventRevoked WatchEventKind = 2
	WatchEventClosed  WatchEventKind = 3
)

type WatchOptions struct {
	Table         string
	Group         string
	Coalesced     bool
	ResumeFromLSN *uint64
	AutoReconnect bool
}

type WatchEvent struct {
	Kind           WatchEventKind
	TableID        uint32
	BucketID       uint16
	Op             WatchOp
	LSN            uint64
	HLCTs          uint64
	CoalescedCount uint32
	MissedFromLSN  uint64
	ResumeLSN      uint64
	Producer       string
}

type WatchStream struct {
	pool     *Pool
	opts     WatchOptions
	conn     *wireConn
	streamID uint32
	tableID  uint32
	resumed  bool
	replayed uint64
	hasGap   bool

	lastLSN   atomic.Uint64
	closing   atomic.Bool
	events    chan WatchEvent
	ackCh     chan error
	writeMu   sync.Mutex
	closeOnce sync.Once
	done      chan struct{}
}

func sendWatchOpen(ctx context.Context, conn *wireConn, opts WatchOptions) (uint32, uint32, okAck, error) {
	unbind := conn.bindContext(ctx)
	var err error
	conn.payloadScratch, err = encodeWatchOpen(conn.payloadScratch[:0], opts)
	if err != nil {
		unbind()
		return 0, 0, okAck{}, err
	}
	sid := conn.allocStreamID()
	if err := conn.sendFrame(sid, conn.nsID, opWatchOpen, flagEOS, 0, conn.payloadScratch); err != nil {
		unbind()
		return 0, 0, okAck{}, err
	}
	h, body, err := conn.recvFrame()
	unbind()
	if err != nil {
		return 0, 0, okAck{}, err
	}
	if h.op == opErrorResp {
		return 0, 0, okAck{}, decodeServerError(body)
	}
	if h.op != opOkAck {
		return 0, 0, okAck{}, &Error{Status: StatusCorruption, Message: fmt.Sprintf("expected OkAck for WatchOpen, got op %d", h.op)}
	}
	ack, err := decodeOkAck(body)
	if err != nil {
		return 0, 0, okAck{}, err
	}
	return sid, uint32(ack.txID), ack, nil
}

func openWatchStream(ctx context.Context, pool *Pool, conn *wireConn, opts WatchOptions) (*WatchStream, error) {
	sid, tid, ack, err := sendWatchOpen(ctx, conn, opts)
	if err != nil {
		return nil, err
	}
	ws := &WatchStream{
		pool:     pool,
		opts:     opts,
		conn:     conn,
		streamID: sid,
		tableID:  tid,
		resumed:  ack.tag == "WATCH RESUMED",
		replayed: ack.rowsAffected,
		hasGap:   ack.tag == "WATCH GAP",
		events:   make(chan WatchEvent, 64),
		ackCh:    make(chan error, 4),
		done:     make(chan struct{}),
	}
	if opts.ResumeFromLSN != nil {
		ws.lastLSN.Store(*opts.ResumeFromLSN)
	}
	go ws.readLoop(ctx)
	return ws, nil
}

func (w *WatchStream) Events() <-chan WatchEvent {
	return w.events
}

func (w *WatchStream) TableID() uint32 {
	return w.tableID
}

func (w *WatchStream) Resumed() bool {
	return w.resumed
}

func (w *WatchStream) Replayed() uint64 {
	return w.replayed
}

func (w *WatchStream) HasGap() bool {
	return w.hasGap
}

func (w *WatchStream) reconnect(ctx context.Context) bool {
	if !w.opts.AutoReconnect || w.closing.Load() || w.pool == nil {
		return false
	}
	backoff := 50 * time.Millisecond
	for {
		if w.closing.Load() {
			return false
		}
		if ctx != nil && ctx.Err() != nil {
			return false
		}
		timer := time.NewTimer(backoff)
		var ctxDone <-chan struct{}
		if ctx != nil {
			ctxDone = ctx.Done()
		}
		select {
		case <-timer.C:
		case <-w.done:
			timer.Stop()
			return false
		case <-ctxDone:
			timer.Stop()
			return false
		}
		if backoff < 2*time.Second {
			backoff *= 2
		}
		cfg, _, _, err := w.pool.snapshotCfg()
		if err != nil {
			return false
		}
		dialCtx := ctx
		if dialCtx == nil {
			dialCtx = context.Background()
		}
		newConn, err := dialWireConn(dialCtx, &cfg, w.pool.producerID)
		if err != nil {
			continue
		}
		reopenOpts := w.opts
		if lsn := w.lastLSN.Load(); lsn > 0 {
			reopenOpts.ResumeFromLSN = &lsn
		}
		sid, tid, _, err := sendWatchOpen(dialCtx, newConn, reopenOpts)
		if err != nil {
			newConn.close()
			var ze *Error
			if errors.As(err, &ze) && (ze.Status == StatusAuthFailed || ze.Status == StatusPermissionDenied) {
				return false
			}
			continue
		}
		w.writeMu.Lock()
		old := w.conn
		w.conn = newConn
		w.streamID = sid
		w.tableID = tid
		w.writeMu.Unlock()
		old.close()
		return true
	}
}

func (w *WatchStream) readLoop(ctx context.Context) {
	defer close(w.events)
	defer close(w.done)

	if ctx != nil && ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				w.Close()
			case <-w.done:
			}
		}()
	}

	for {
		w.writeMu.Lock()
		c := w.conn
		w.writeMu.Unlock()

		h, body, err := c.recvFrame()
		if err != nil {
			select {
			case w.ackCh <- err:
			default:
			}
			if w.reconnect(ctx) {
				continue
			}
			return
		}
		switch h.op {
		case opWatchEvent:
			ev, decErr := decodeWatchEvent(body, h.flags)
			if decErr != nil {
				return
			}
			if ev.Kind == WatchEventCommit && ev.LSN > w.lastLSN.Load() {
				w.lastLSN.Store(ev.LSN)
			} else if ev.Kind == WatchEventGap && ev.ResumeLSN > w.lastLSN.Load() {
				w.lastLSN.Store(ev.ResumeLSN)
			}
			select {
			case w.events <- ev:
			case <-w.done:
				return
			}
		case opOkAck:
			select {
			case w.ackCh <- nil:
			default:
			}
		case opErrorResp:
			select {
			case w.ackCh <- decodeServerError(body):
			default:
			}
		case opWatchClose:
			kind := WatchEventClosed
			if (h.flags & flagError) != 0 {
				kind = WatchEventRevoked
			}
			select {
			case w.events <- WatchEvent{Kind: kind, TableID: w.tableID}:
			case <-w.done:
			}
			select {
			case w.ackCh <- &Error{Status: StatusAuthFailed, Message: "watch stream closed"}:
			default:
			}
			return
		}
	}
}

func (w *WatchStream) Ack(ctx context.Context, lsn uint64) error {
	if w == nil {
		return errors.New("zenon: watch stream is nil")
	}
	w.writeMu.Lock()
	buf := encodeWatchAck(nil, w.tableID, w.opts.Group, lsn)
	err := w.conn.sendFrame(w.streamID, w.conn.nsID, opWatchAck, flagEOS, 0, buf)
	w.writeMu.Unlock()
	if err != nil {
		return err
	}
	if lsn > w.lastLSN.Load() {
		w.lastLSN.Store(lsn)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case err := <-w.ackCh:
		return err
	case <-w.done:
		return errors.New("zenon: watch stream closed")
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (w *WatchStream) Close() {
	if w == nil {
		return
	}
	w.closeOnce.Do(func() {
		w.closing.Store(true)
		w.writeMu.Lock()
		_ = w.conn.raw.SetDeadline(time.Now().Add(200 * time.Millisecond))
		_ = w.conn.sendFrame(w.streamID, w.conn.nsID, opWatchClose, flagEOS, 0, nil)
		w.conn.close()
		w.writeMu.Unlock()
	})
}

type NotifyEventKind uint8

const (
	NotifyEventPush    NotifyEventKind = 0
	NotifyEventRevoked NotifyEventKind = 1
	NotifyEventClosed  NotifyEventKind = 2
)

type ListenOptions struct {
	Channel string
	Group   string
}

type NotifyEvent struct {
	Kind        NotifyEventKind
	ChannelHash uint64
	LSN         uint64
	HLCTs       uint64
	Producer    string
	Payload     []byte
}

type ListenStream struct {
	conn        *wireConn
	streamID    uint32
	channelHash uint64
	events      chan NotifyEvent
	closeOnce   sync.Once
	done        chan struct{}
}

func openListenStream(ctx context.Context, conn *wireConn, opts ListenOptions) (*ListenStream, error) {
	unbind := conn.bindContext(ctx)
	var err error
	conn.payloadScratch, err = encodeListenOpen(conn.payloadScratch[:0], opts.Channel, opts.Group)
	if err != nil {
		unbind()
		return nil, err
	}
	sid := conn.allocStreamID()
	if err := conn.sendFrame(sid, conn.nsID, opListenOpen, flagEOS, 0, conn.payloadScratch); err != nil {
		unbind()
		return nil, err
	}
	h, body, err := conn.recvFrame()
	unbind()
	if err != nil {
		return nil, err
	}
	if h.op == opErrorResp {
		return nil, decodeServerError(body)
	}
	if h.op != opOkAck {
		return nil, &Error{Status: StatusCorruption, Message: fmt.Sprintf("expected OkAck for ListenOpen, got op %d", h.op)}
	}
	ack, err := decodeOkAck(body)
	if err != nil {
		return nil, err
	}

	ls := &ListenStream{
		conn:        conn,
		streamID:    sid,
		channelHash: ack.rowsAffected,
		events:      make(chan NotifyEvent, 64),
		done:        make(chan struct{}),
	}
	go ls.readLoop(ctx)
	return ls, nil
}

func (l *ListenStream) Events() <-chan NotifyEvent {
	return l.events
}

func (l *ListenStream) ChannelHash() uint64 {
	return l.channelHash
}

func (l *ListenStream) readLoop(ctx context.Context) {
	defer close(l.events)
	defer close(l.done)

	if ctx != nil && ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				l.Close()
			case <-l.done:
			}
		}()
	}

	for {
		h, body, err := l.conn.recvFrame()
		if err != nil {
			return
		}
		switch h.op {
		case opNotifyPush:
			ev, decErr := decodeNotifyPush(body)
			if decErr != nil {
				return
			}
			select {
			case l.events <- ev:
			case <-l.done:
				return
			}
		case opListenClose:
			kind := NotifyEventClosed
			if (h.flags & flagError) != 0 {
				kind = NotifyEventRevoked
			}
			select {
			case l.events <- NotifyEvent{Kind: kind, ChannelHash: l.channelHash}:
			case <-l.done:
			}
			return
		}
	}
}

func (l *ListenStream) Close() {
	if l == nil {
		return
	}
	l.closeOnce.Do(func() {
		_ = l.conn.raw.SetDeadline(time.Now().Add(200 * time.Millisecond))
		_ = l.conn.sendFrame(l.streamID, l.conn.nsID, opListenClose, flagEOS, 0, nil)
		l.conn.close()
	})
}
