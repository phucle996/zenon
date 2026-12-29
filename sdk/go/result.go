package zenon

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"
)

type Scanner interface {
	Scan(src any) error
}

var ErrNoRows = errors.New("zenon: no rows in result set")

type Row struct {
	res *Result
	err error
}

func (r Row) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if r.res == nil {
		return ErrNoRows
	}
	defer r.res.Close()
	if r.res.RowCount() == 0 {
		return ErrNoRows
	}
	return r.res.ScanRow(0, dest...)
}

type rawChunkSpan struct {
	off        int
	length     int
	isColumnar bool
}

type cell struct {
	lo    uint64
	hi    uint64
	tag   ColType
	scale uint8
}

func formatDecimalDigits(digits string, scale uint8, neg bool) string {
	s := int(scale)
	if s == 0 {
		if neg && digits != "0" {
			return "-" + digits
		}
		return digits
	}
	var b strings.Builder
	if neg && digits != "0" {
		b.WriteByte('-')
	}
	if len(digits) <= s {
		b.WriteString("0.")
		for range s - len(digits) {
			b.WriteByte('0')
		}
		b.WriteString(digits)
	} else {
		split := len(digits) - s
		b.WriteString(digits[:split])
		b.WriteByte('.')
		b.WriteString(digits[split:])
	}
	return b.String()
}

func formatDecimal64(val int64, scale uint8) string {
	neg := val < 0
	var abs uint64
	if neg {
		abs = uint64(-val)
	} else {
		abs = uint64(val)
	}
	return formatDecimalDigits(strconv.FormatUint(abs, 10), scale, neg)
}

func formatDecimal128(lo, hi uint64, scale uint8) string {
	neg := (hi & (1 << 63)) != 0
	uLo, uHi := lo, hi
	if neg {
		uLo = ^uLo + 1
		uHi = ^uHi
		if uLo == 0 {
			uHi++
		}
	}
	v := new(big.Int).SetUint64(uHi)
	v.Lsh(v, 64)
	v.Or(v, new(big.Int).SetUint64(uLo))
	return formatDecimalDigits(v.String(), scale, neg)
}

type Result struct {
	cols         []colDesc
	cells        []cell
	rowCount     int
	rowsAffected uint64
	tag          string
	rawBuf       []byte
	rawChunks    []rawChunkSpan
	closed       bool
}

var resultPool = sync.Pool{
	New: func() any {
		return &Result{
			cols:      make([]colDesc, 0, 16),
			cells:     make([]cell, 0, 256),
			rawBuf:    make([]byte, 0, 4096),
			rawChunks: make([]rawChunkSpan, 0, 4),
		}
	},
}

func acquireResult() *Result {
	r := resultPool.Get().(*Result)
	r.cols = r.cols[:0]
	r.cells = r.cells[:0]
	r.rowCount = 0
	r.rowsAffected = 0
	r.tag = ""
	r.rawBuf = r.rawBuf[:0]
	r.rawChunks = r.rawChunks[:0]
	r.closed = false
	return r
}

func (r *Result) Close() {
	if r == nil || r.closed {
		return
	}
	r.closed = true
	if cap(r.cells) <= 16384 && cap(r.rawBuf) <= 262144 {
		r.cols = r.cols[:0]
		r.cells = r.cells[:0]
		r.rawBuf = r.rawBuf[:0]
		r.rawChunks = r.rawChunks[:0]
		r.rowCount = 0
		r.rowsAffected = 0
		r.tag = ""
		resultPool.Put(r)
	}
}

func (r *Result) RowsAffected() uint64 {
	if r == nil || r.closed {
		return 0
	}
	return r.rowsAffected
}

func (r *Result) Tag() string {
	if r == nil || r.closed {
		return ""
	}
	return r.tag
}

func (r *Result) RowCount() int {
	if r == nil || r.closed {
		return 0
	}
	return r.rowCount
}

func (r *Result) ColCount() int {
	if r == nil || r.closed {
		return 0
	}
	return len(r.cols)
}

func (r *Result) ChunkCount() int {
	if r == nil || r.closed {
		return 0
	}
	return len(r.rawChunks)
}

func (r *Result) RawChunk(idx int) ([]byte, bool, error) {
	if r == nil || r.closed {
		return nil, false, errors.New("zenon: result is closed")
	}
	if idx < 0 || idx >= len(r.rawChunks) {
		return nil, false, &Error{Status: StatusInvalidArg, Message: "chunk index out of bounds"}
	}
	sp := r.rawChunks[idx]
	cp := make([]byte, sp.length)
	copy(cp, r.rawBuf[sp.off:sp.off+sp.length])
	return cp, sp.isColumnar, nil
}

func (r *Result) ColName(col int) string {
	if r == nil || r.closed || col < 0 || col >= len(r.cols) {
		return ""
	}
	return r.cols[col].name
}

func (r *Result) ColType(col int) ColType {
	if r == nil || r.closed || col < 0 || col >= len(r.cols) {
		return ColNull
	}
	return r.cols[col].colType
}

func (r *Result) cellAt(row, col int) (*cell, error) {
	if r == nil || r.closed {
		return nil, errors.New("zenon: result is closed")
	}
	if row < 0 || row >= r.rowCount || col < 0 || col >= len(r.cols) {
		return nil, &Error{Status: StatusInvalidArg, Message: "cell index out of bounds"}
	}
	return &r.cells[row*len(r.cols)+col], nil
}

func (r *Result) rawSlice(c *cell) []byte {
	return r.rawBuf[c.lo : c.lo+c.hi]
}

func cellID(c *cell) [16]byte {
	var id [16]byte
	// SAFETY: `lo` and `hi` store the 16 raw big-endian UUID/ULID bytes as two little-endian uint64 words.
	*(*uint64)(unsafe.Pointer(&id[0])) = c.lo
	*(*uint64)(unsafe.Pointer(&id[8])) = c.hi
	return id
}

func packID(b []byte) (uint64, uint64) {
	// SAFETY: Caller guarantees `len(b) == 16`.
	return *(*uint64)(unsafe.Pointer(&b[0])), *(*uint64)(unsafe.Pointer(&b[8]))
}

func (r *Result) IsNull(row, col int) bool {
	c, err := r.cellAt(row, col)
	if err != nil {
		return true
	}
	return c.tag == ColNull
}

func (r *Result) GetInt64(row, col int) (int64, error) {
	c, err := r.cellAt(row, col)
	if err != nil {
		return 0, err
	}
	if c.tag == ColInt64 || c.tag == ColTimestamp {
		return int64(c.lo), nil
	}
	return 0, &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("column %d is not int64/timestamp", col)}
}

func (r *Result) GetFloat64(row, col int) (float64, error) {
	c, err := r.cellAt(row, col)
	if err != nil {
		return 0, err
	}
	if c.tag == ColFloat64 {
		return math.Float64frombits(c.lo), nil
	}
	return 0, &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("column %d is not float64", col)}
}

func (r *Result) GetBool(row, col int) (bool, error) {
	c, err := r.cellAt(row, col)
	if err != nil {
		return false, err
	}
	if c.tag == ColBool {
		return c.lo != 0, nil
	}
	return false, &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("column %d is not bool", col)}
}

func (r *Result) GetBytes(row, col int) ([]byte, error) {
	c, err := r.cellAt(row, col)
	if err != nil {
		return nil, err
	}
	switch c.tag {
	case ColBytes, ColText:
		src := r.rawSlice(c)
		cp := make([]byte, len(src))
		copy(cp, src)
		return cp, nil
	case ColUUID:
		return []byte(formatUUID(cellID(c))), nil
	case ColULID:
		return []byte(formatULID(cellID(c))), nil
	default:
		return nil, &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("column %d is not bytes/text", col)}
	}
}

func (r *Result) GetString(row, col int) (string, error) {
	c, err := r.cellAt(row, col)
	if err != nil {
		return "", err
	}
	switch c.tag {
	case ColText, ColBytes:
		return string(r.rawSlice(c)), nil
	case ColUUID:
		return formatUUID(cellID(c)), nil
	case ColULID:
		return formatULID(cellID(c)), nil
	case ColDecimal64:
		return formatDecimal64(int64(c.lo), c.scale), nil
	case ColDecimal128:
		return formatDecimal128(c.lo, c.hi, c.scale), nil
	default:
		return "", &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("column %d is not string", col)}
	}
}

func (r *Result) GetUUID(row, col int) (UUID, error) {
	c, err := r.cellAt(row, col)
	if err != nil {
		return "", err
	}
	if c.tag == ColUUID {
		return UUID(formatUUID(cellID(c))), nil
	}
	if c.tag == ColText {
		return UUID(r.rawSlice(c)), nil
	}
	return "", &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("column %d is not uuid", col)}
}

func (r *Result) GetULID(row, col int) (ULID, error) {
	c, err := r.cellAt(row, col)
	if err != nil {
		return "", err
	}
	if c.tag == ColULID {
		return ULID(formatULID(cellID(c))), nil
	}
	if c.tag == ColText {
		return ULID(r.rawSlice(c)), nil
	}
	return "", &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("column %d is not ulid", col)}
}

func (r *Result) ScanRow(row int, dest ...any) error {
	if r == nil || r.closed {
		return errors.New("zenon: result is closed")
	}
	if row < 0 || row >= r.rowCount {
		return &Error{Status: StatusInvalidArg, Message: "row index out of bounds"}
	}
	nCols := len(r.cols)
	if len(dest) != nCols {
		return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("scan count %d != column count %d", len(dest), nCols)}
	}
	base := row * nCols
	for c, d := range dest {
		cell := &r.cells[base+c]
		switch out := d.(type) {
		case *int64:
			if cell.tag == ColNull {
				*out = 0
			} else if cell.tag == ColInt64 || cell.tag == ColTimestamp {
				*out = int64(cell.lo)
			} else {
				return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("col %d type mismatch for *int64", c)}
			}
		case *int:
			if cell.tag == ColNull {
				*out = 0
			} else if cell.tag == ColInt64 || cell.tag == ColTimestamp {
				*out = int(int64(cell.lo))
			} else {
				return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("col %d type mismatch for *int", c)}
			}
		case *float64:
			if cell.tag == ColNull {
				*out = 0
			} else if cell.tag == ColFloat64 {
				*out = math.Float64frombits(cell.lo)
			} else {
				return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("col %d type mismatch for *float64", c)}
			}
		case *bool:
			if cell.tag == ColNull {
				*out = false
			} else if cell.tag == ColBool {
				*out = cell.lo != 0
			} else {
				return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("col %d type mismatch for *bool", c)}
			}
		case *string:
			switch cell.tag {
			case ColNull:
				*out = ""
			case ColText, ColBytes:
				*out = string(r.rawSlice(cell))
			case ColUUID:
				*out = formatUUID(cellID(cell))
			case ColULID:
				*out = formatULID(cellID(cell))
			case ColDecimal64:
				*out = formatDecimal64(int64(cell.lo), cell.scale)
			case ColDecimal128:
				*out = formatDecimal128(cell.lo, cell.hi, cell.scale)
			default:
				return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("col %d type mismatch for *string", c)}
			}
		case *[]byte:
			switch cell.tag {
			case ColNull:
				*out = nil
			case ColBytes, ColText:
				*out = append((*out)[:0], r.rawSlice(cell)...)
			default:
				return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("col %d type mismatch for *[]byte", c)}
			}
		case *UUIDBytes:
			if cell.tag == ColUUID {
				*out = UUIDBytes(cellID(cell))
			} else if cell.tag != ColNull {
				return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("col %d type mismatch for *UUIDBytes", c)}
			}
		case *ULIDBytes:
			if cell.tag == ColULID {
				*out = ULIDBytes(cellID(cell))
			} else if cell.tag != ColNull {
				return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("col %d type mismatch for *ULIDBytes", c)}
			}
		case *time.Time:
			if cell.tag == ColNull {
				*out = time.Time{}
			} else if cell.tag == ColTimestamp || cell.tag == ColInt64 {
				*out = time.UnixMicro(int64(cell.lo)).UTC()
			} else {
				return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("col %d type mismatch for *time.Time", c)}
			}
		case **int64:
			if cell.tag == ColNull {
				*out = nil
			} else if cell.tag == ColInt64 || cell.tag == ColTimestamp {
				v := int64(cell.lo)
				*out = &v
			} else {
				return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("col %d type mismatch for **int64", c)}
			}
		case **float64:
			if cell.tag == ColNull {
				*out = nil
			} else if cell.tag == ColFloat64 {
				v := math.Float64frombits(cell.lo)
				*out = &v
			} else {
				return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("col %d type mismatch for **float64", c)}
			}
		case **bool:
			if cell.tag == ColNull {
				*out = nil
			} else if cell.tag == ColBool {
				v := cell.lo != 0
				*out = &v
			} else {
				return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("col %d type mismatch for **bool", c)}
			}
		case **string:
			if cell.tag == ColNull {
				*out = nil
			} else {
				s, err := r.GetString(row, c)
				if err != nil {
					return err
				}
				*out = &s
			}
		case **time.Time:
			if cell.tag == ColNull {
				*out = nil
			} else if cell.tag == ColTimestamp || cell.tag == ColInt64 {
				v := time.UnixMicro(int64(cell.lo)).UTC()
				*out = &v
			} else {
				return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("col %d type mismatch for **time.Time", c)}
			}
		case Scanner:
			if err := out.Scan(r.scanValue(cell)); err != nil {
				return err
			}
		default:
			return &Error{Status: StatusInvalidArg, Message: fmt.Sprintf("unsupported scan dest %T at col %d", d, c)}
		}
	}
	return nil
}

func (r *Result) scanValue(c *cell) any {
	switch c.tag {
	case ColNull:
		return nil
	case ColBool:
		return c.lo != 0
	case ColInt64:
		return int64(c.lo)
	case ColFloat64:
		return math.Float64frombits(c.lo)
	case ColTimestamp:
		return time.UnixMicro(int64(c.lo)).UTC()
	case ColText:
		return string(r.rawSlice(c))
	case ColBytes:
		src := r.rawSlice(c)
		cp := make([]byte, len(src))
		copy(cp, src)
		return cp
	case ColUUID:
		return formatUUID(cellID(c))
	case ColULID:
		return formatULID(cellID(c))
	case ColDecimal64:
		return formatDecimal64(int64(c.lo), c.scale)
	case ColDecimal128:
		return formatDecimal128(c.lo, c.hi, c.scale)
	default:
		return nil
	}
}
