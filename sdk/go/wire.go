package zenon

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"time"
	"unicode/utf8"
)

const (
	znw1Magic          uint32 = 0x5A4E5731
	znw1HeaderSize     int    = 32
	znw1MaxFrameBytes  int    = 32 * 1024
	znw1MaxPayload     int    = znw1MaxFrameBytes - znw1HeaderSize
	clientVersion      uint16 = 1
	clientCapabilities uint32 = 0x00000007
	helloCapProducerID uint32 = 1 << 8

	authRequiredNone         uint8 = 0
	authRequiredPassword     uint8 = 1
	authRequiredScram        uint8 = 2
	authRequiredCertIdentity uint8 = 3

	opHello             uint8 = 1
	opAuthScramStart    uint8 = 2
	opAuthScramContinue uint8 = 3
	opAuthPassword      uint8 = 4
	opQuery             uint8 = 5
	opPrepare           uint8 = 6
	opExecPrepared      uint8 = 7
	opBeginTx           uint8 = 8
	opCommitTx          uint8 = 9
	opRollbackTx        uint8 = 10
	opChunkData         uint8 = 12
	opTopologyHint      uint8 = 14
	opPing              uint8 = 15
	opClose             uint8 = 16
	opOkAck             uint8 = 17
	opErrorResp         uint8 = 18
	opWatchOpen         uint8 = 19
	opWatchEvent        uint8 = 20
	opWatchAck          uint8 = 21
	opWatchClose        uint8 = 22
	opListenOpen        uint8 = 23
	opNotifySend        uint8 = 24
	opNotifyPush        uint8 = 25
	opListenClose       uint8 = 26

	flagEOS       uint8 = 1 << 0
	flagError     uint8 = 1 << 1
	flagColumnar  uint8 = 1 << 2
	flagCRC32C    uint8 = 1 << 3
	flagPush      uint8 = 1 << 5
	flagCoalesced uint8 = 1 << 6
	flagGap       uint8 = 1 << 7
)

var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

type frameHeader struct {
	streamID   uint32
	nsID       uint32
	op         uint8
	flags      uint8
	bucketID   uint16
	txID       uint64
	payloadLen uint32
	crc32c     uint32
}

func encodeFrame(dst []byte, h *frameHeader, payload []byte) (int, error) {
	if len(payload) > znw1MaxPayload {
		return 0, &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("znw1 payload %d exceeds max %d", len(payload), znw1MaxPayload)}
	}
	frameLen := znw1HeaderSize + len(payload)
	if len(dst) < frameLen {
		return 0, &Error{Status: StatusInternal, Message: "znw1 tx buffer too small"}
	}
	binary.LittleEndian.PutUint32(dst[0:4], znw1Magic)
	binary.LittleEndian.PutUint32(dst[4:8], h.streamID)
	binary.LittleEndian.PutUint32(dst[8:12], h.nsID)
	dst[12] = h.op
	dst[13] = h.flags
	binary.LittleEndian.PutUint16(dst[14:16], h.bucketID)
	binary.LittleEndian.PutUint64(dst[16:24], h.txID)
	binary.LittleEndian.PutUint32(dst[24:28], uint32(len(payload)))
	var csum uint32
	if (h.flags & flagCRC32C) != 0 {
		csum = crc32.Update(crc32.Checksum(dst[0:28], crc32cTable), crc32cTable, payload)
	}
	binary.LittleEndian.PutUint32(dst[28:32], csum)
	copy(dst[znw1HeaderSize:frameLen], payload)
	return frameLen, nil
}

func readFrame(r *bufio.Reader, rxBuf []byte) (frameHeader, []byte, error) {
	if _, err := io.ReadFull(r, rxBuf[:znw1HeaderSize]); err != nil {
		return frameHeader{}, nil, &Error{Status: StatusIO, Message: err.Error()}
	}
	magic := binary.LittleEndian.Uint32(rxBuf[0:4])
	if magic != znw1Magic {
		return frameHeader{}, nil, &Error{Status: StatusCorruption, Message: fmt.Sprintf("invalid znw1 magic 0x%08X", magic)}
	}
	op := rxBuf[12]
	if op < 1 || op > opMetadataResp {
		return frameHeader{}, nil, &Error{Status: StatusCorruption, Message: fmt.Sprintf("invalid znw1 op %d", op)}
	}
	payLen := binary.LittleEndian.Uint32(rxBuf[24:28])
	if int(payLen) > znw1MaxPayload {
		return frameHeader{}, nil, &Error{Status: StatusCorruption, Message: fmt.Sprintf("znw1 payload %d exceeds max", payLen)}
	}
	h := frameHeader{
		streamID:   binary.LittleEndian.Uint32(rxBuf[4:8]),
		nsID:       binary.LittleEndian.Uint32(rxBuf[8:12]),
		op:         op,
		flags:      rxBuf[13],
		bucketID:   binary.LittleEndian.Uint16(rxBuf[14:16]),
		txID:       binary.LittleEndian.Uint64(rxBuf[16:24]),
		payloadLen: payLen,
		crc32c:     binary.LittleEndian.Uint32(rxBuf[28:32]),
	}
	frameLen := znw1HeaderSize + int(payLen)
	if payLen > 0 {
		if _, err := io.ReadFull(r, rxBuf[znw1HeaderSize:frameLen]); err != nil {
			return frameHeader{}, nil, &Error{Status: StatusIO, Message: err.Error()}
		}
	}
	payload := rxBuf[znw1HeaderSize:frameLen]
	if (h.flags & flagCRC32C) != 0 {
		actual := crc32.Update(crc32.Checksum(rxBuf[0:28], crc32cTable), crc32cTable, payload)
		if actual != h.crc32c {
			return frameHeader{}, nil, &Error{Status: StatusCorruption, Message: fmt.Sprintf("znw1 crc32c mismatch: expected 0x%08X got 0x%08X", h.crc32c, actual)}
		}
	}
	return h, payload, nil
}

func appendU16Str(dst []byte, s string) ([]byte, error) {
	if len(s) > 0xFFFF {
		return nil, &Error{Status: StatusInvalidArg, Message: "string exceeds u16::MAX"}
	}
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(s)))
	return append(dst, s...), nil
}

func readU16Str(buf []byte, cur *int) (string, error) {
	if *cur+2 > len(buf) {
		return "", &Error{Status: StatusCorruption, Message: "truncated u16 string length"}
	}
	n := int(binary.LittleEndian.Uint16(buf[*cur : *cur+2]))
	*cur += 2
	if *cur+n > len(buf) {
		return "", &Error{Status: StatusCorruption, Message: "truncated u16 string bytes"}
	}
	s := string(buf[*cur : *cur+n])
	*cur += n
	return s, nil
}

func encodeHelloReq(dst []byte, user, nsName, producerID string) ([]byte, error) {
	caps := clientCapabilities
	if producerID != "" {
		caps |= helloCapProducerID
	}
	dst = binary.LittleEndian.AppendUint16(dst, clientVersion)
	dst = binary.LittleEndian.AppendUint32(dst, caps)
	var err error
	if dst, err = appendU16Str(dst, user); err != nil {
		return nil, err
	}
	if dst, err = appendU16Str(dst, nsName); err != nil {
		return nil, err
	}
	if producerID != "" {
		if dst, err = appendU16Str(dst, producerID); err != nil {
			return nil, err
		}
	}
	return dst, nil
}

type helloAck struct {
	serverVersion uint16
	sessionID     uint64
	nsID          uint32
	maxStreams    uint16
	topologyEpoch uint64
	identityEpoch uint64
	authRequired  uint8
}

func decodeHelloAck(buf []byte) (helloAck, error) {
	if len(buf) != 33 {
		return helloAck{}, &Error{Status: StatusCorruption, Message: fmt.Sprintf("invalid HelloAck length %d", len(buf))}
	}
	authReq := buf[32]
	if authReq > authRequiredCertIdentity {
		return helloAck{}, &Error{Status: StatusCorruption, Message: fmt.Sprintf("invalid auth_required %d", authReq)}
	}
	return helloAck{
		serverVersion: binary.LittleEndian.Uint16(buf[0:2]),
		sessionID:     binary.LittleEndian.Uint64(buf[2:10]),
		nsID:          binary.LittleEndian.Uint32(buf[10:14]),
		maxStreams:    binary.LittleEndian.Uint16(buf[14:16]),
		topologyEpoch: binary.LittleEndian.Uint64(buf[16:24]),
		identityEpoch: binary.LittleEndian.Uint64(buf[24:32]),
		authRequired:  authReq,
	}, nil
}

type topologyHint struct {
	topologyEpoch    uint64
	identityEpoch    uint64
	leaderNodeID     uint32
	leaderNativeAddr string
}

func decodeTopologyHint(buf []byte) (topologyHint, error) {
	if len(buf) < 22 {
		return topologyHint{}, &Error{Status: StatusCorruption, Message: "truncated TopologyHint"}
	}
	cur := 20
	addr, err := readU16Str(buf, &cur)
	if err != nil {
		return topologyHint{}, err
	}
	if cur != len(buf) {
		return topologyHint{}, &Error{Status: StatusCorruption, Message: "trailing bytes in TopologyHint"}
	}
	return topologyHint{
		topologyEpoch:    binary.LittleEndian.Uint64(buf[0:8]),
		identityEpoch:    binary.LittleEndian.Uint64(buf[8:16]),
		leaderNodeID:     binary.LittleEndian.Uint32(buf[16:20]),
		leaderNativeAddr: addr,
	}, nil
}

type okAck struct {
	rowsAffected uint64
	txID         uint64
	tag          string
}

func decodeOkAck(buf []byte) (okAck, error) {
	if len(buf) < 18 {
		return okAck{}, &Error{Status: StatusCorruption, Message: "truncated OkAck"}
	}
	cur := 16
	tag, err := readU16Str(buf, &cur)
	if err != nil {
		return okAck{}, err
	}
	if cur != len(buf) {
		return okAck{}, &Error{Status: StatusCorruption, Message: "trailing bytes in OkAck"}
	}
	return okAck{
		rowsAffected: binary.LittleEndian.Uint64(buf[0:8]),
		txID:         binary.LittleEndian.Uint64(buf[8:16]),
		tag:          tag,
	}, nil
}

func decodeServerError(buf []byte) error {
	if len(buf) < 9 {
		return &Error{Status: StatusCorruption, Message: "truncated ErrorResp"}
	}
	sqlstate := string(buf[0:5])
	code := binary.LittleEndian.Uint16(buf[5:7])
	cur := 7
	msg, err := readU16Str(buf, &cur)
	if err != nil {
		return err
	}
	var status Status
	switch {
	case sqlstate == CodeUniqueViolation:
		status = StatusDuplicateKey
	case sqlstate == CodeSerializationFailure:
		status = StatusTxConflict
	case sqlstate == CodeInFailedTransaction:
		status = StatusTxAborted
	case sqlstate == CodeInsufficientPrivilege || code == 403:
		status = StatusPermissionDenied
	case sqlstate == CodeInvalidPassword || sqlstate == CodeInvalidAuthSpec || code == 401:
		status = StatusAuthFailed
	case sqlstate == CodeUndefinedTable || code == 404:
		status = StatusNotFound
	case sqlstate == CodeTooManyConnections || code == 429:
		status = StatusQuotaExceeded
	case sqlstate == CodeQueryCanceled || code == 408:
		status = StatusTimeout
	case sqlstate == CodeSyntaxError || sqlstate == CodeDataException || sqlstate == CodeInvalidParameter || code == 400:
		status = StatusInvalidArg
	case sqlstate == CodeProtocolViolation:
		status = StatusCorruption
	default:
		status = StatusInternal
	}
	return &Error{
		Status:     status,
		Code:       sqlstate,
		ServerCode: code,
		Message:    msg,
	}
}

type colDesc struct {
	name    string
	colType ColType
}

type preparedInfo struct {
	stmtID     uint32
	paramCount uint16
	columns    []colDesc
}

func encodePrepareReq(dst []byte, sql string) []byte {
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(sql)))
	return append(dst, sql...)
}

func decodeColDescsInto(buf []byte, cur *int, count int, intern map[string]string, dst []colDesc) ([]colDesc, error) {
	if len(buf)-*cur < count*3 {
		return nil, &Error{Status: StatusCorruption, Message: "truncated column descriptors"}
	}
	if cap(dst) < count {
		dst = make([]colDesc, count)
	} else {
		dst = dst[:count]
	}
	for i := range count {
		if *cur+2 > len(buf) {
			return nil, &Error{Status: StatusCorruption, Message: "truncated column name length"}
		}
		n := int(binary.LittleEndian.Uint16(buf[*cur : *cur+2]))
		*cur += 2
		if *cur+n+1 > len(buf) {
			return nil, &Error{Status: StatusCorruption, Message: "truncated column descriptor"}
		}
		rawName := buf[*cur : *cur+n]
		*cur += n
		var name string
		if intern != nil {
			if cached, ok := intern[string(rawName)]; ok {
				name = cached
			} else {
				name = string(rawName)
				if len(intern) < 256 {
					intern[name] = name
				}
			}
		} else {
			name = string(rawName)
		}
		ct := ColType(buf[*cur])
		if ct > ColDecimal128 {
			return nil, &Error{Status: StatusCorruption, Message: fmt.Sprintf("invalid col type %d", ct)}
		}
		*cur++
		dst[i] = colDesc{name: name, colType: ct}
	}
	return dst, nil
}

func decodePrepareAck(buf []byte, intern map[string]string) (preparedInfo, error) {
	if len(buf) < 8 {
		return preparedInfo{}, &Error{Status: StatusCorruption, Message: "truncated PrepareAck"}
	}
	stmtID := binary.LittleEndian.Uint32(buf[0:4])
	paramCount := binary.LittleEndian.Uint16(buf[4:6])
	colCount := int(binary.LittleEndian.Uint16(buf[6:8]))
	cur := 8
	cols, err := decodeColDescsInto(buf, &cur, colCount, intern, nil)
	if err != nil {
		return preparedInfo{}, err
	}
	if cur != len(buf) {
		return preparedInfo{}, &Error{Status: StatusCorruption, Message: "trailing bytes in PrepareAck"}
	}
	return preparedInfo{
		stmtID:     stmtID,
		paramCount: paramCount,
		columns:    cols,
	}, nil
}

func encodeParams(dst []byte, args []any) ([]byte, error) {
	if len(args) > 0xFFFF {
		return nil, &Error{Status: StatusInvalidArg, Message: "param count exceeds u16::MAX"}
	}
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(args)))
	for i, arg := range args {
		switch v := arg.(type) {
		case nil:
			dst = append(dst, byte(ColNull))
		case bool:
			dst = append(dst, byte(ColBool))
			if v {
				dst = append(dst, 1)
			} else {
				dst = append(dst, 0)
			}
		case int:
			dst = append(dst, byte(ColInt64))
			dst = binary.LittleEndian.AppendUint64(dst, uint64(int64(v)))
		case int32:
			dst = append(dst, byte(ColInt64))
			dst = binary.LittleEndian.AppendUint64(dst, uint64(int64(v)))
		case int64:
			dst = append(dst, byte(ColInt64))
			dst = binary.LittleEndian.AppendUint64(dst, uint64(v))
		case uint32:
			dst = append(dst, byte(ColInt64))
			dst = binary.LittleEndian.AppendUint64(dst, uint64(int64(v)))
		case uint64:
			if v > math.MaxInt64 {
				return nil, &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("param %d overflows int64", i)}
			}
			dst = append(dst, byte(ColInt64))
			dst = binary.LittleEndian.AppendUint64(dst, v)
		case float32:
			dst = append(dst, byte(ColFloat64))
			dst = binary.LittleEndian.AppendUint64(dst, math.Float64bits(float64(v)))
		case float64:
			dst = append(dst, byte(ColFloat64))
			dst = binary.LittleEndian.AppendUint64(dst, math.Float64bits(v))
		case Timestamp:
			dst = append(dst, byte(ColTimestamp))
			dst = binary.LittleEndian.AppendUint64(dst, uint64(int64(v)))
		case time.Time:
			dst = append(dst, byte(ColTimestamp))
			dst = binary.LittleEndian.AppendUint64(dst, uint64(v.UTC().UnixMicro()))
		case *int64:
			if v == nil {
				dst = append(dst, byte(ColNull))
			} else {
				dst = append(dst, byte(ColInt64))
				dst = binary.LittleEndian.AppendUint64(dst, uint64(*v))
			}
		case *float64:
			if v == nil {
				dst = append(dst, byte(ColNull))
			} else {
				dst = append(dst, byte(ColFloat64))
				dst = binary.LittleEndian.AppendUint64(dst, math.Float64bits(*v))
			}
		case *bool:
			if v == nil {
				dst = append(dst, byte(ColNull))
			} else {
				dst = append(dst, byte(ColBool))
				if *v {
					dst = append(dst, 1)
				} else {
					dst = append(dst, 0)
				}
			}
		case *string:
			if v == nil {
				dst = append(dst, byte(ColNull))
			} else {
				dst = append(dst, byte(ColText))
				dst = binary.LittleEndian.AppendUint32(dst, uint32(len(*v)))
				dst = append(dst, *v...)
			}
		case *time.Time:
			if v == nil {
				dst = append(dst, byte(ColNull))
			} else {
				dst = append(dst, byte(ColTimestamp))
				dst = binary.LittleEndian.AppendUint64(dst, uint64(v.UTC().UnixMicro()))
			}
		case UUID:
			raw, ok := parseUUID(string(v))
			if !ok {
				return nil, &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("param %d invalid UUID", i)}
			}
			dst = append(dst, byte(ColUUID))
			dst = append(dst, raw[:]...)
		case UUIDBytes:
			dst = append(dst, byte(ColUUID))
			dst = append(dst, v[:]...)
		case ULID:
			raw, ok := parseULID(string(v))
			if !ok {
				return nil, &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("param %d invalid ULID", i)}
			}
			dst = append(dst, byte(ColULID))
			dst = append(dst, raw[:]...)
		case ULIDBytes:
			dst = append(dst, byte(ColULID))
			dst = append(dst, v[:]...)
		case string:
			dst = append(dst, byte(ColText))
			dst = binary.LittleEndian.AppendUint32(dst, uint32(len(v)))
			dst = append(dst, v...)
		case []byte:
			dst = append(dst, byte(ColBytes))
			dst = binary.LittleEndian.AppendUint32(dst, uint32(len(v)))
			dst = append(dst, v...)
		default:
			return nil, &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("unsupported param %d type %T", i, arg)}
		}
	}
	return dst, nil
}

func decodeChunkInto(chunkBase int, payload []byte, isColumnar bool, intern map[string]string, res *Result) error {
	if len(payload) < 7 {
		return &Error{Status: StatusCorruption, Message: "truncated chunk header"}
	}
	colCount := int(binary.LittleEndian.Uint16(payload[0:2]))
	rowCount := int(binary.LittleEndian.Uint32(payload[2:6]))
	incSchema := payload[6]
	if incSchema > 1 {
		return &Error{Status: StatusCorruption, Message: "invalid include_schema flag"}
	}
	cur := 7
	var cols []colDesc
	if incSchema == 1 {
		var err error
		if len(res.cols) == 0 {
			res.cols, err = decodeColDescsInto(payload, &cur, colCount, intern, res.cols)
			if err != nil {
				return err
			}
			cols = res.cols
		} else {
			cols, err = decodeColDescsInto(payload, &cur, colCount, intern, nil)
			if err != nil {
				return err
			}
		}
	} else if colCount > 0 {
		if len(res.cols) != colCount {
			return &Error{Status: StatusCorruption, Message: "schema mismatch in schemaless chunk"}
		}
		cols = res.cols
	}
	if colCount == 0 && rowCount > 0 {
		return &Error{Status: StatusCorruption, Message: "non-zero rows with zero columns"}
	}
	if rowCount == 0 {
		if cur != len(payload) {
			return &Error{Status: StatusCorruption, Message: "trailing bytes in empty chunk"}
		}
		return nil
	}

	baseRow := res.rowCount
	need := (baseRow + rowCount) * colCount
	if cap(res.cells) < need {
		grown := make([]cell, need)
		copy(grown, res.cells)
		res.cells = grown
	} else {
		res.cells = res.cells[:need]
	}

	if isColumnar {
		bitmapLen := (rowCount + 7) >> 3
		for c := range colCount {
			if cur+bitmapLen > len(payload) {
				return &Error{Status: StatusCorruption, Message: "truncated columnar null bitmap"}
			}
			bm := payload[cur : cur+bitmapLen]
			cur += bitmapLen
			ct := cols[c].colType
			switch ct {
			case ColNull:
				for r := range rowCount {
					res.cells[(baseRow+r)*colCount+c] = cell{tag: ColNull}
				}
			case ColBool:
				if cur+rowCount > len(payload) {
					return &Error{Status: StatusCorruption, Message: "truncated columnar bool"}
				}
				data := payload[cur : cur+rowCount]
				cur += rowCount
				for r := range rowCount {
					idx := (baseRow+r)*colCount + c
					if (bm[r>>3] & (1 << (r & 7))) != 0 {
						res.cells[idx] = cell{tag: ColNull}
					} else {
						b := data[r]
						if b > 1 {
							return &Error{Status: StatusCorruption, Message: "invalid bool byte"}
						}
						res.cells[idx] = cell{tag: ColBool, lo: uint64(b)}
					}
				}
			case ColInt64, ColTimestamp, ColFloat64:
				blen := rowCount * 8
				if cur+blen > len(payload) {
					return &Error{Status: StatusCorruption, Message: "truncated columnar 8B"}
				}
				data := payload[cur : cur+blen]
				cur += blen
				for r := range rowCount {
					idx := (baseRow+r)*colCount + c
					if (bm[r>>3] & (1 << (r & 7))) != 0 {
						res.cells[idx] = cell{tag: ColNull}
					} else {
						v := binary.LittleEndian.Uint64(data[r*8 : r*8+8])
						res.cells[idx] = cell{tag: ct, lo: v}
					}
				}
			case ColUUID, ColULID:
				blen := rowCount * 16
				if cur+blen > len(payload) {
					return &Error{Status: StatusCorruption, Message: "truncated columnar uuid/ulid"}
				}
				data := payload[cur : cur+blen]
				cur += blen
				for r := range rowCount {
					idx := (baseRow+r)*colCount + c
					if (bm[r>>3] & (1 << (r & 7))) != 0 {
						res.cells[idx] = cell{tag: ColNull}
					} else {
						lo, hi := packID(data[r*16 : r*16+16])
						res.cells[idx] = cell{tag: ct, lo: lo, hi: hi}
					}
				}
			case ColDecimal64:
				blen := rowCount * 9
				if cur+blen > len(payload) {
					return &Error{Status: StatusCorruption, Message: "truncated columnar decimal64"}
				}
				data := payload[cur : cur+blen]
				cur += blen
				for r := range rowCount {
					idx := (baseRow+r)*colCount + c
					if (bm[r>>3] & (1 << (r & 7))) != 0 {
						res.cells[idx] = cell{tag: ColNull}
					} else {
						v := binary.LittleEndian.Uint64(data[r*9 : r*9+8])
						res.cells[idx] = cell{tag: ColDecimal64, lo: v, scale: data[r*9+8]}
					}
				}
			case ColDecimal128:
				blen := rowCount * 17
				if cur+blen > len(payload) {
					return &Error{Status: StatusCorruption, Message: "truncated columnar decimal128"}
				}
				data := payload[cur : cur+blen]
				cur += blen
				for r := range rowCount {
					idx := (baseRow+r)*colCount + c
					if (bm[r>>3] & (1 << (r & 7))) != 0 {
						res.cells[idx] = cell{tag: ColNull}
					} else {
						lo := binary.LittleEndian.Uint64(data[r*17 : r*17+8])
						hi := binary.LittleEndian.Uint64(data[r*17+8 : r*17+16])
						res.cells[idx] = cell{tag: ColDecimal128, lo: lo, hi: hi, scale: data[r*17+16]}
					}
				}
			case ColText, ColBytes:
				for r := range rowCount {
					idx := (baseRow+r)*colCount + c
					if (bm[r>>3] & (1 << (r & 7))) != 0 {
						res.cells[idx] = cell{tag: ColNull}
						continue
					}
					v, err := decodeVarCell(ct, chunkBase, payload, &cur)
					if err != nil {
						return err
					}
					res.cells[idx] = v
				}
			}
		}
	} else {
		bitmapLen := (colCount + 7) >> 3
		for r := range rowCount {
			if cur+bitmapLen > len(payload) {
				return &Error{Status: StatusCorruption, Message: "truncated row null bitmap"}
			}
			bm := payload[cur : cur+bitmapLen]
			cur += bitmapLen
			rowBase := (baseRow + r) * colCount
			for c := range colCount {
				if (bm[c>>3] & (1 << (c & 7))) != 0 {
					res.cells[rowBase+c] = cell{tag: ColNull}
					continue
				}
				v, err := decodeRowCell(cols[c].colType, chunkBase, payload, &cur)
				if err != nil {
					return err
				}
				res.cells[rowBase+c] = v
			}
		}
	}

	if cur != len(payload) {
		return &Error{Status: StatusCorruption, Message: "trailing bytes in chunk"}
	}
	res.rowCount += rowCount
	return nil
}

func decodeVarCell(ct ColType, chunkBase int, payload []byte, cur *int) (cell, error) {
	if *cur+4 > len(payload) {
		return cell{}, &Error{Status: StatusCorruption, Message: "truncated varlen length"}
	}
	n := int(binary.LittleEndian.Uint32(payload[*cur : *cur+4]))
	*cur += 4
	if *cur+n > len(payload) {
		return cell{}, &Error{Status: StatusCorruption, Message: "truncated varlen bytes"}
	}
	off := chunkBase + *cur
	if ct == ColText && !utf8.Valid(payload[*cur:*cur+n]) {
		return cell{}, &Error{Status: StatusCorruption, Message: "invalid utf8 text"}
	}
	*cur += n
	return cell{tag: ct, lo: uint64(off), hi: uint64(n)}, nil
}

func decodeRowCell(ct ColType, chunkBase int, payload []byte, cur *int) (cell, error) {
	switch ct {
	case ColNull:
		return cell{tag: ColNull}, nil
	case ColBool:
		if *cur >= len(payload) {
			return cell{}, &Error{Status: StatusCorruption, Message: "truncated bool"}
		}
		b := payload[*cur]
		*cur++
		if b > 1 {
			return cell{}, &Error{Status: StatusCorruption, Message: "invalid bool byte"}
		}
		return cell{tag: ColBool, lo: uint64(b)}, nil
	case ColInt64, ColTimestamp, ColFloat64:
		if *cur+8 > len(payload) {
			return cell{}, &Error{Status: StatusCorruption, Message: "truncated 8B value"}
		}
		v := binary.LittleEndian.Uint64(payload[*cur : *cur+8])
		*cur += 8
		return cell{tag: ct, lo: v}, nil
	case ColUUID, ColULID:
		if *cur+16 > len(payload) {
			return cell{}, &Error{Status: StatusCorruption, Message: "truncated uuid/ulid"}
		}
		lo, hi := packID(payload[*cur : *cur+16])
		*cur += 16
		return cell{tag: ct, lo: lo, hi: hi}, nil
	case ColDecimal64:
		if *cur+9 > len(payload) {
			return cell{}, &Error{Status: StatusCorruption, Message: "truncated decimal64"}
		}
		v := binary.LittleEndian.Uint64(payload[*cur : *cur+8])
		sc := payload[*cur+8]
		*cur += 9
		return cell{tag: ColDecimal64, lo: v, scale: sc}, nil
	case ColDecimal128:
		if *cur+17 > len(payload) {
			return cell{}, &Error{Status: StatusCorruption, Message: "truncated decimal128"}
		}
		lo := binary.LittleEndian.Uint64(payload[*cur : *cur+8])
		hi := binary.LittleEndian.Uint64(payload[*cur+8 : *cur+16])
		sc := payload[*cur+16]
		*cur += 17
		return cell{tag: ColDecimal128, lo: lo, hi: hi, scale: sc}, nil
	case ColText, ColBytes:
		return decodeVarCell(ct, chunkBase, payload, cur)
	default:
		return cell{}, &Error{Status: StatusCorruption, Message: "unknown col type"}
	}
}

func encodeWatchOpen(dst []byte, opts WatchOptions) ([]byte, error) {
	if opts.Table == "" || len(opts.Table) > 0xFFFF {
		return nil, &Error{Status: StatusInvalidArg, Message: "invalid watch table name"}
	}
	if len(opts.Group) > 32 {
		return nil, &Error{Status: StatusInvalidArg, Message: "watch group exceeds 32 bytes"}
	}
	var modeByte, granByte, hasResume byte
	if opts.Group != "" {
		modeByte = 1
	}
	if !opts.Coalesced {
		granByte = 1
	}
	var resumeVal uint64
	if opts.ResumeFromLSN != nil {
		hasResume = 1
		resumeVal = *opts.ResumeFromLSN
	}
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(opts.Table)))
	dst = append(dst, modeByte, granByte, hasResume, byte(len(opts.Group)), 0, 0)
	dst = binary.LittleEndian.AppendUint64(dst, resumeVal)
	dst = append(dst, opts.Table...)
	dst = append(dst, opts.Group...)
	return dst, nil
}

func encodeWatchAck(dst []byte, tableID uint32, group string, lsn uint64) []byte {
	var modeByte byte
	if group != "" {
		modeByte = 1
	}
	dst = binary.LittleEndian.AppendUint32(dst, tableID)
	dst = append(dst, modeByte, byte(len(group)), 0, 0)
	dst = binary.LittleEndian.AppendUint64(dst, lsn)
	return append(dst, group...)
}

func decodeWatchEvent(buf []byte, flags uint8) (WatchEvent, error) {
	if (flags & flagGap) != 0 {
		if len(buf) != 20 {
			return WatchEvent{}, &Error{Status: StatusCorruption, Message: "invalid WatchGap length"}
		}
		return WatchEvent{
			Kind:          WatchEventGap,
			TableID:       binary.LittleEndian.Uint32(buf[0:4]),
			MissedFromLSN: binary.LittleEndian.Uint64(buf[4:12]),
			ResumeLSN:     binary.LittleEndian.Uint64(buf[12:20]),
		}, nil
	}
	if len(buf) < 28 {
		return WatchEvent{}, &Error{Status: StatusCorruption, Message: "truncated WatchEvent"}
	}
	plen := int(buf[7])
	if len(buf) < 28+plen {
		return WatchEvent{}, &Error{Status: StatusCorruption, Message: "truncated WatchEvent producer"}
	}
	return WatchEvent{
		Kind:           WatchEventCommit,
		TableID:        binary.LittleEndian.Uint32(buf[0:4]),
		BucketID:       binary.LittleEndian.Uint16(buf[4:6]),
		Op:             WatchOp(buf[6]),
		LSN:            binary.LittleEndian.Uint64(buf[8:16]),
		HLCTs:          binary.LittleEndian.Uint64(buf[16:24]),
		CoalescedCount: binary.LittleEndian.Uint32(buf[24:28]),
		Producer:       string(buf[28 : 28+plen]),
	}, nil
}

func encodeListenOpen(dst []byte, channel, group string) ([]byte, error) {
	if channel == "" || len(channel) > 0xFFFF {
		return nil, &Error{Status: StatusInvalidArg, Message: "invalid listen channel"}
	}
	if len(group) > 32 {
		return nil, &Error{Status: StatusInvalidArg, Message: "listen group exceeds 32 bytes"}
	}
	var modeByte byte
	if group != "" {
		modeByte = 1
	}
	dst = append(dst, modeByte, byte(len(group)))
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(channel)))
	dst = append(dst, channel...)
	dst = append(dst, group...)
	return dst, nil
}

func encodeNotifySend(dst []byte, channel string, payload []byte) ([]byte, error) {
	if channel == "" || len(channel) > 0xFFFF {
		return nil, &Error{Status: StatusInvalidArg, Message: "invalid notify channel"}
	}
	if len(payload) > 0xFFFF {
		return nil, &Error{Status: StatusInvalidArg, Message: "notify payload exceeds 65535 bytes"}
	}
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(channel)))
	dst = binary.LittleEndian.AppendUint16(dst, uint16(len(payload)))
	dst = append(dst, channel...)
	dst = append(dst, payload...)
	return dst, nil
}

func decodeNotifyPush(buf []byte) (NotifyEvent, error) {
	if len(buf) < 28 {
		return NotifyEvent{}, &Error{Status: StatusCorruption, Message: "truncated NotifyPush"}
	}
	prodLen := int(buf[24])
	payLen := int(binary.LittleEndian.Uint16(buf[26:28]))
	if len(buf) != 28+prodLen+payLen {
		return NotifyEvent{}, &Error{Status: StatusCorruption, Message: "invalid NotifyPush length"}
	}
	pay := make([]byte, payLen)
	copy(pay, buf[28+prodLen:28+prodLen+payLen])
	return NotifyEvent{
		Kind:        NotifyEventPush,
		ChannelHash: binary.LittleEndian.Uint64(buf[0:8]),
		LSN:         binary.LittleEndian.Uint64(buf[8:16]),
		HLCTs:       binary.LittleEndian.Uint64(buf[16:24]),
		Producer:    string(buf[28 : 28+prodLen]),
		Payload:     pay,
	}, nil
}

const (
	hexLower     = "0123456789abcdef"
	crockfordEnc = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
)

var (
	hexDec       [256]byte
	crockfordDec [256]byte
)

func init() {
	for i := range hexDec {
		hexDec[i] = 0xFF
		crockfordDec[i] = 0xFF
	}
	for b := byte('0'); b <= '9'; b++ {
		hexDec[b] = b - '0'
	}
	for b := byte('a'); b <= 'f'; b++ {
		hexDec[b] = 10 + (b - 'a')
	}
	for b := byte('A'); b <= 'F'; b++ {
		hexDec[b] = 10 + (b - 'A')
	}
	for i := 0; i < len(crockfordEnc); i++ {
		ch := crockfordEnc[i]
		crockfordDec[ch] = byte(i)
		if ch >= 'A' && ch <= 'Z' {
			crockfordDec[ch+32] = byte(i)
		}
	}
	crockfordDec['O'], crockfordDec['o'] = 0, 0
	crockfordDec['I'], crockfordDec['i'] = 1, 1
	crockfordDec['L'], crockfordDec['l'] = 1, 1
}

var uuidOffsets = [16]int{0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34}

func formatUUID(b [16]byte) string {
	var out [36]byte
	out[8], out[13], out[18], out[23] = '-', '-', '-', '-'
	for i, pos := range uuidOffsets {
		out[pos] = hexLower[b[i]>>4]
		out[pos+1] = hexLower[b[i]&0x0F]
	}
	return string(out[:])
}

func parseUUID(s string) ([16]byte, bool) {
	var out [16]byte
	switch len(s) {
	case 36:
		if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
			return out, false
		}
		for i, pos := range uuidOffsets {
			hi, lo := hexDec[s[pos]], hexDec[s[pos+1]]
			if (hi | lo) == 0xFF {
				return out, false
			}
			out[i] = (hi << 4) | lo
		}
		return out, true
	case 32:
		for i := range 16 {
			hi, lo := hexDec[s[i*2]], hexDec[s[i*2+1]]
			if (hi | lo) == 0xFF {
				return out, false
			}
			out[i] = (hi << 4) | lo
		}
		return out, true
	default:
		return out, false
	}
}

func formatULID(b [16]byte) string {
	hi := binary.BigEndian.Uint64(b[0:8])
	lo := binary.BigEndian.Uint64(b[8:16])
	var out [26]byte
	for i := range 26 {
		shift := 125 - i*5
		var idx uint64
		if shift >= 64 {
			idx = (hi >> (shift - 64)) & 0x1F
		} else if shift <= 59 {
			idx = (lo >> shift) & 0x1F
		} else {
			loBits := 64 - shift
			idx = ((lo >> shift) | (hi << loBits)) & 0x1F
		}
		out[i] = crockfordEnc[idx]
	}
	return string(out[:])
}

func parseULID(s string) ([16]byte, bool) {
	var out [16]byte
	if len(s) != 26 {
		return out, false
	}
	c0 := crockfordDec[s[0]]
	if c0 > 7 {
		return out, false
	}
	var hi, lo uint64
	lo = uint64(c0)
	var errMask byte
	for i := 1; i < 26; i++ {
		d := crockfordDec[s[i]]
		errMask |= d
		hi = (hi << 5) | (lo >> 59)
		lo = (lo << 5) | uint64(d&0x1F)
	}
	if (errMask & 0x80) != 0 {
		return out, false
	}
	binary.BigEndian.PutUint64(out[0:8], hi)
	binary.BigEndian.PutUint64(out[8:16], lo)
	return out, true
}
