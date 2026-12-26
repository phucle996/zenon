package zenon

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

const alpnZenonNative = "zenon-l4/1"

type wireConn struct {
	raw            net.Conn
	remoteAddr     string
	br             *bufio.Reader
	sessionID      uint64
	nsID           uint32
	maxStreams     uint16
	nextStreamID   uint32
	topologyEpoch  uint64
	identityEpoch  uint64
	leaderHint     string
	activeTxID     uint64
	useCRC         bool
	healthy        bool
	closed         bool
	createdAt      time.Time
	lastUsedAt     time.Time
	txBuf          [znw1MaxFrameBytes]byte
	rxBuf          [znw1MaxFrameBytes]byte
	payloadScratch []byte
	stmtCache      map[string]preparedInfo
	colIntern      map[string]string
}

func dialWireConn(ctx context.Context, cfg *Config, producerID string) (*wireConn, error) {
	if cfg.Addr == "" {
		return nil, &Error{Status: StatusInvalidArg, Message: "addr must not be empty"}
	}
	if cfg.NsName == "" {
		return nil, &Error{Status: StatusInvalidArg, Message: "ns_name must not be empty"}
	}
	if cfg.User == "" {
		return nil, &Error{Status: StatusInvalidArg, Message: "user must not be empty"}
	}
	producerID = strings.TrimSpace(producerID)
	if producerID == "" || len(producerID) > 32 {
		return nil, &Error{Status: StatusInvalidArg, Message: "producer_id is required (1..=32 bytes)"}
	}

	var dialer net.Dialer
	seeds := splitSeedAddrs(cfg.Addr)
	var tcpConn net.Conn
	var dialedAddr string
	var err error
	for _, s := range seeds {
		tcpConn, err = dialer.DialContext(ctx, "tcp", s)
		if err == nil {
			dialedAddr = s
			break
		}
	}
	if err != nil {
		return nil, &Error{Status: StatusIO, Message: err.Error()}
	}
	if tc, ok := tcpConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	var raw net.Conn = tcpConn
	isTLS := false
	if cfg.TLSCaPEM != "" {
		caBytes, err := os.ReadFile(cfg.TLSCaPEM)
		if err != nil {
			_ = tcpConn.Close()
			return nil, &Error{Status: StatusIO, Message: err.Error()}
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(caBytes) {
			_ = tcpConn.Close()
			return nil, &Error{Status: StatusInvalidArg, Message: "invalid tls_ca_pem"}
		}
		serverName := cfg.ServerName
		if serverName == "" {
			host, _, splitErr := net.SplitHostPort(dialedAddr)
			if splitErr == nil {
				serverName = host
			} else {
				serverName = dialedAddr
			}
		}
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    roots,
			ServerName: serverName,
			NextProtos: []string{alpnZenonNative},
		}
		if cfg.TLSCertPEM != "" || cfg.TLSKeyPEM != "" {
			if cfg.TLSCertPEM == "" || cfg.TLSKeyPEM == "" {
				_ = tcpConn.Close()
				return nil, &Error{Status: StatusInvalidArg, Message: "tls_cert_pem and tls_key_pem must both be set"}
			}
			cert, err := tls.LoadX509KeyPair(cfg.TLSCertPEM, cfg.TLSKeyPEM)
			if err != nil {
				_ = tcpConn.Close()
				return nil, &Error{Status: StatusAuthFailed, Message: err.Error()}
			}
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
		tc := tls.Client(tcpConn, tlsCfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = tcpConn.Close()
			return nil, &Error{Status: StatusAuthFailed, Message: err.Error()}
		}
		raw = tc
		isTLS = true
	}

	now := time.Now()
	c := &wireConn{
		raw:            raw,
		remoteAddr:     dialedAddr,
		br:             bufio.NewReaderSize(raw, znw1MaxFrameBytes),
		maxStreams:     1,
		nextStreamID:   1,
		useCRC:         !isTLS,
		healthy:        true,
		createdAt:      now,
		lastUsedAt:     now,
		payloadScratch: make([]byte, 0, 4096),
		stmtCache:      make(map[string]preparedInfo, 16),
		colIntern:      make(map[string]string, 32),
	}
	if err := c.handshake(ctx, cfg, producerID); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

func (c *wireConn) allocStreamID() uint32 {
	id := c.nextStreamID
	if id == ^uint32(0) {
		c.nextStreamID = 1
	} else {
		c.nextStreamID = id + 1
	}
	return id
}

func (c *wireConn) baseFlags(extra uint8) uint8 {
	if c.useCRC {
		return extra | flagCRC32C
	}
	return extra
}

func (c *wireConn) bindContext(ctx context.Context) func() {
	if ctx == nil {
		return func() {}
	}
	deadline, hasDeadline := ctx.Deadline()
	done := ctx.Done()
	if !hasDeadline && done == nil {
		return func() {}
	}
	if hasDeadline {
		_ = c.raw.SetDeadline(deadline)
	}
	if done == nil {
		return func() {
			_ = c.raw.SetDeadline(time.Time{})
		}
	}
	stop := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case <-done:
			_ = c.raw.SetDeadline(time.Unix(1, 0))
		case <-stop:
		}
	}()
	return func() {
		close(stop)
		<-finished
		_ = c.raw.SetDeadline(time.Time{})
	}
}

func (c *wireConn) sendFrame(streamID, nsID uint32, op, flags uint8, txID uint64, payload []byte) error {
	h := frameHeader{
		streamID: streamID,
		nsID:     nsID,
		op:       op,
		flags:    c.baseFlags(flags),
		txID:     txID,
	}
	n, err := encodeFrame(c.txBuf[:], &h, payload)
	if err != nil {
		return err
	}
	if _, err := c.raw.Write(c.txBuf[:n]); err != nil {
		c.healthy = false
		return &Error{Status: StatusIO, Message: err.Error()}
	}
	return nil
}

func (c *wireConn) recvFrame() (frameHeader, []byte, error) {
	for {
		h, payload, err := readFrame(c.br, c.rxBuf[:])
		if err != nil {
			c.healthy = false
			return frameHeader{}, nil, err
		}
		if h.op == opTopologyHint && h.streamID == 0 {
			hint, decErr := decodeTopologyHint(payload)
			if decErr != nil {
				c.healthy = false
				return frameHeader{}, nil, decErr
			}
			if hint.topologyEpoch >= c.topologyEpoch {
				c.topologyEpoch = hint.topologyEpoch
			}
			if hint.identityEpoch >= c.identityEpoch {
				c.identityEpoch = hint.identityEpoch
			}
			if hint.leaderNativeAddr != "" {
				c.leaderHint = hint.leaderNativeAddr
			}
			continue
		}
		return h, payload, nil
	}
}

func (c *wireConn) handshake(ctx context.Context, cfg *Config, producerID string) error {
	unbind := c.bindContext(ctx)
	defer unbind()

	var err error
	c.payloadScratch, err = encodeHelloReq(c.payloadScratch[:0], cfg.User, cfg.NsName, producerID)
	if err != nil {
		return err
	}
	if err := c.sendFrame(0, 0, opHello, flagEOS, 0, c.payloadScratch); err != nil {
		return err
	}
	h, body, err := c.recvFrame()
	if err != nil {
		return err
	}
	if h.op == opErrorResp {
		return decodeServerError(body)
	}
	if h.op != opHello && h.op != opOkAck {
		return &Error{Status: StatusCorruption, Message: fmt.Sprintf("expected HelloAck, got op %d", h.op)}
	}
	ack, err := decodeHelloAck(body)
	if err != nil {
		return err
	}
	c.sessionID = ack.sessionID
	c.nsID = ack.nsID
	if ack.maxStreams > 0 {
		c.maxStreams = ack.maxStreams
	}
	c.topologyEpoch = ack.topologyEpoch
	c.identityEpoch = ack.identityEpoch

	switch ack.authRequired {
	case authRequiredNone, authRequiredCertIdentity:
		return nil
	case authRequiredPassword:
		return c.authPassword(cfg.Password)
	case authRequiredScram:
		return c.authScram(cfg.Password)
	default:
		return &Error{Status: StatusCorruption, Message: fmt.Sprintf("unsupported auth_required %d", ack.authRequired)}
	}
}

func (c *wireConn) authPassword(password string) error {
	if password == "" {
		return &Error{Status: StatusAuthFailed, Message: "server requires password authentication"}
	}
	if err := c.sendFrame(0, c.nsID, opAuthPassword, flagEOS, 0, []byte(password)); err != nil {
		return err
	}
	h, body, err := c.recvFrame()
	if err != nil {
		return err
	}
	if h.op == opErrorResp {
		return decodeServerError(body)
	}
	if h.op != opOkAck {
		return &Error{Status: StatusAuthFailed, Message: fmt.Sprintf("expected OkAck after AuthPassword, got op %d", h.op)}
	}
	return nil
}

func (c *wireConn) authScram(password string) error {
	if password == "" {
		return &Error{Status: StatusAuthFailed, Message: "server requires SCRAM-SHA-256 authentication"}
	}
	sc, initial, err := newScramClient(password)
	if err != nil {
		return err
	}
	if err := c.sendFrame(0, c.nsID, opAuthScramStart, flagEOS, 0, initial); err != nil {
		return err
	}
	h1, b1, err := c.recvFrame()
	if err != nil {
		return err
	}
	if h1.op == opErrorResp {
		return decodeServerError(b1)
	}
	if h1.op != opAuthScramContinue && h1.op != opAuthScramStart {
		return &Error{Status: StatusAuthFailed, Message: fmt.Sprintf("expected AuthScramContinue, got op %d", h1.op)}
	}
	clientFinal, err := sc.handleServerFirst(extractScramText(b1))
	if err != nil {
		return err
	}
	if err := c.sendFrame(0, c.nsID, opAuthScramContinue, flagEOS, 0, clientFinal); err != nil {
		return err
	}
	h2, b2, err := c.recvFrame()
	if err != nil {
		return err
	}
	if h2.op == opErrorResp {
		return decodeServerError(b2)
	}
	if h2.op == opAuthScramContinue {
		if err := sc.verifyServerFinal(extractScramText(b2)); err != nil {
			return err
		}
		if (h2.flags & flagEOS) == 0 {
			h3, b3, err := c.recvFrame()
			if err != nil {
				return err
			}
			if h3.op == opErrorResp {
				return decodeServerError(b3)
			}
			if h3.op != opOkAck {
				return &Error{Status: StatusAuthFailed, Message: "expected OkAck after SCRAM final"}
			}
		}
		return nil
	}
	if h2.op == opOkAck {
		if ack, decErr := decodeOkAck(b2); decErr == nil && strings.HasPrefix(ack.tag, "v=") {
			if err := sc.verifyServerFinal(ack.tag); err != nil {
				return err
			}
		} else if txt := extractScramText(b2); strings.HasPrefix(txt, "v=") {
			if err := sc.verifyServerFinal(txt); err != nil {
				return err
			}
		}
		return nil
	}
	return &Error{Status: StatusAuthFailed, Message: fmt.Sprintf("unexpected op %d during SCRAM final", h2.op)}
}

func (c *wireConn) readQueryResult() (*Result, error) {
	res := acquireResult()
	for {
		h, body, err := c.recvFrame()
		if err != nil {
			res.Close()
			return nil, err
		}
		if h.op == opErrorResp {
			res.Close()
			return nil, decodeServerError(body)
		}
		if h.op == opOkAck {
			if len(body) > 0 {
				ack, err := decodeOkAck(body)
				if err != nil {
					res.Close()
					return nil, err
				}
				res.rowsAffected = ack.rowsAffected
				res.tag = ack.tag
			}
			break
		}
		if h.op == opChunkData {
			isCol := (h.flags & flagColumnar) != 0
			off := len(res.rawBuf)
			res.rawBuf = append(res.rawBuf, body...)
			res.rawChunks = append(res.rawChunks, rawChunkSpan{
				off:        off,
				length:     len(body),
				isColumnar: isCol,
			})
			if err := decodeChunkInto(off, res.rawBuf[off:off+len(body)], isCol, c.colIntern, res); err != nil {
				res.Close()
				return nil, err
			}
			if (h.flags & flagEOS) != 0 {
				break
			}
			continue
		}
		res.Close()
		return nil, &Error{Status: StatusCorruption, Message: fmt.Sprintf("unexpected op %d in query response", h.op)}
	}
	return res, nil
}

func (c *wireConn) ping(ctx context.Context) error {
	unbind := c.bindContext(ctx)
	defer unbind()
	if err := c.sendFrame(0, c.nsID, opPing, flagEOS, 0, nil); err != nil {
		return err
	}
	h, body, err := c.recvFrame()
	if err != nil {
		return err
	}
	if h.op == opErrorResp {
		return decodeServerError(body)
	}
	if h.op != opPing && h.op != opOkAck {
		return &Error{Status: StatusCorruption, Message: fmt.Sprintf("expected Ping/OkAck, got op %d", h.op)}
	}
	c.lastUsedAt = time.Now()
	return nil
}

func (c *wireConn) query(ctx context.Context, txID uint64, sql string) (*Result, error) {
	unbind := c.bindContext(ctx)
	defer unbind()
	sid := c.allocStreamID()
	if err := c.sendFrame(sid, c.nsID, opQuery, flagEOS, txID, []byte(sql)); err != nil {
		return nil, err
	}
	return c.readQueryResult()
}

func (c *wireConn) fetchMetadata(ctx context.Context, knownEpoch uint64, producerID string) (*NamespaceMetadata, error) {
	unbind := c.bindContext(ctx)
	defer unbind()
	payload := encodeFetchMetadataReq(c.nsID, knownEpoch, producerID)
	sid := c.allocStreamID()
	if err := c.sendFrame(sid, c.nsID, opFetchMetadata, flagEOS, 0, payload); err != nil {
		return nil, err
	}
	h, body, err := c.recvFrame()
	if err != nil {
		return nil, err
	}
	if h.op == opErrorResp {
		return nil, decodeServerError(body)
	}
	if h.op != opMetadataResp {
		return nil, &Error{Status: StatusCorruption, Message: fmt.Sprintf("expected MetadataResp, got op %d", h.op)}
	}
	meta, err := decodeMetadataResp(body)
	if err != nil {
		return nil, err
	}
	if meta.TopologyEpoch > c.topologyEpoch {
		c.topologyEpoch = meta.TopologyEpoch
	}
	c.lastUsedAt = time.Now()
	return meta, nil
}

func (c *wireConn) prepare(ctx context.Context, sql string) (preparedInfo, error) {
	if cached, ok := c.stmtCache[sql]; ok {
		return cached, nil
	}
	unbind := c.bindContext(ctx)
	defer unbind()
	c.payloadScratch = encodePrepareReq(c.payloadScratch[:0], sql)
	sid := c.allocStreamID()
	if err := c.sendFrame(sid, c.nsID, opPrepare, flagEOS, 0, c.payloadScratch); err != nil {
		return preparedInfo{}, err
	}
	h, body, err := c.recvFrame()
	if err != nil {
		return preparedInfo{}, err
	}
	if h.op == opErrorResp {
		return preparedInfo{}, decodeServerError(body)
	}
	if h.op != opPrepare && h.op != opOkAck {
		return preparedInfo{}, &Error{Status: StatusCorruption, Message: fmt.Sprintf("expected PrepareAck, got op %d", h.op)}
	}
	info, err := decodePrepareAck(body, c.colIntern)
	if err != nil {
		return preparedInfo{}, err
	}
	c.stmtCache[sql] = info
	c.lastUsedAt = time.Now()
	return info, nil
}

func (c *wireConn) execPrepared(ctx context.Context, txID uint64, stmtID uint32, args []any) (*Result, error) {
	unbind := c.bindContext(ctx)
	defer unbind()
	c.payloadScratch = binary.LittleEndian.AppendUint32(c.payloadScratch[:0], stmtID)
	var err error
	c.payloadScratch, err = encodeParams(c.payloadScratch, args)
	if err != nil {
		return nil, err
	}
	sid := c.allocStreamID()
	if err := c.sendFrame(sid, c.nsID, opExecPrepared, flagEOS, txID, c.payloadScratch); err != nil {
		return nil, err
	}
	return c.readQueryResult()
}

func (c *wireConn) beginTx(ctx context.Context) (uint64, error) {
	unbind := c.bindContext(ctx)
	defer unbind()
	sid := c.allocStreamID()
	if err := c.sendFrame(sid, c.nsID, opBeginTx, flagEOS, 0, nil); err != nil {
		return 0, err
	}
	h, body, err := c.recvFrame()
	if err != nil {
		return 0, err
	}
	if h.op == opErrorResp {
		return 0, decodeServerError(body)
	}
	if h.op != opOkAck && h.op != opBeginTx {
		return 0, &Error{Status: StatusCorruption, Message: fmt.Sprintf("expected OkAck for BeginTx, got op %d", h.op)}
	}
	var txID uint64
	if len(body) >= 18 {
		ack, err := decodeOkAck(body)
		if err != nil {
			return 0, err
		}
		if ack.txID != 0 {
			txID = ack.txID
		} else {
			txID = h.txID
		}
	} else if len(body) == 8 {
		txID = binary.LittleEndian.Uint64(body)
	} else {
		txID = h.txID
	}
	if txID == 0 {
		return 0, &Error{Status: StatusCorruption, Message: "server returned tx_id=0"}
	}
	c.activeTxID = txID
	c.lastUsedAt = time.Now()
	return txID, nil
}

func (c *wireConn) commitTx(ctx context.Context, txID uint64) error {
	unbind := c.bindContext(ctx)
	defer unbind()
	sid := c.allocStreamID()
	if err := c.sendFrame(sid, c.nsID, opCommitTx, flagEOS, txID, nil); err != nil {
		return err
	}
	h, body, err := c.recvFrame()
	if c.activeTxID == txID {
		c.activeTxID = 0
	}
	if err != nil {
		return err
	}
	if h.op == opErrorResp {
		return decodeServerError(body)
	}
	if h.op != opOkAck && h.op != opCommitTx {
		return &Error{Status: StatusCorruption, Message: fmt.Sprintf("expected OkAck for CommitTx, got op %d", h.op)}
	}
	c.lastUsedAt = time.Now()
	return nil
}

func (c *wireConn) rollbackTx(ctx context.Context, txID uint64) error {
	unbind := c.bindContext(ctx)
	defer unbind()
	sid := c.allocStreamID()
	if err := c.sendFrame(sid, c.nsID, opRollbackTx, flagEOS, txID, nil); err != nil {
		return err
	}
	h, body, err := c.recvFrame()
	if c.activeTxID == txID {
		c.activeTxID = 0
	}
	if err != nil {
		return err
	}
	if h.op == opErrorResp {
		return decodeServerError(body)
	}
	if h.op != opOkAck && h.op != opRollbackTx {
		return &Error{Status: StatusCorruption, Message: fmt.Sprintf("expected OkAck for RollbackTx, got op %d", h.op)}
	}
	c.lastUsedAt = time.Now()
	return nil
}

func (c *wireConn) notify(ctx context.Context, txID uint64, channel string, payload []byte) (uint64, error) {
	unbind := c.bindContext(ctx)
	defer unbind()
	var err error
	c.payloadScratch, err = encodeNotifySend(c.payloadScratch[:0], channel, payload)
	if err != nil {
		return 0, err
	}
	sid := c.allocStreamID()
	if err := c.sendFrame(sid, c.nsID, opNotifySend, flagEOS, txID, c.payloadScratch); err != nil {
		return 0, err
	}
	h, body, err := c.recvFrame()
	if err != nil {
		return 0, err
	}
	if h.op == opErrorResp {
		return 0, decodeServerError(body)
	}
	if h.op != opOkAck {
		return 0, &Error{Status: StatusCorruption, Message: fmt.Sprintf("expected OkAck for NotifySend, got op %d", h.op)}
	}
	c.lastUsedAt = time.Now()
	if len(body) == 0 {
		return 0, nil
	}
	ack, err := decodeOkAck(body)
	if err != nil {
		return 0, err
	}
	return ack.rowsAffected, nil
}

func (c *wireConn) close() {
	if c.closed {
		return
	}
	_ = c.raw.SetDeadline(time.Now().Add(200 * time.Millisecond))
	_ = c.sendFrame(0, c.nsID, opClose, flagEOS, 0, nil)
	_ = c.raw.Close()
	c.closed = true
	c.healthy = false
	c.activeTxID = 0
}
