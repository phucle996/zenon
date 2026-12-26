package zenon

import (
	"encoding/binary"
	"math/bits"
)

const (
	wySecret0 uint64 = 0xa0761d6478bd642f
	wySecret1 uint64 = 0xe7037ed1a0b428db
	wySecret2 uint64 = 0x8ebc6af09c88c6e3
)

var wySeed0 = wySecret0 ^ wymix(wySecret0, wySecret1)

func wymix(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	return lo ^ hi
}

func WyhashU64(v uint64) uint64 {
	h := wymix(v^wySecret0, wySecret1)
	return wymix(h^wySecret2, 8^wySecret1)
}

func WyhashBytes(data []byte) uint64 {
	n := len(data)
	seed := wySeed0
	var a, b uint64
	if n <= 16 {
		if n >= 4 {
			off := (n >> 3) << 2
			a = (uint64(binary.LittleEndian.Uint32(data[0:4])) << 32) | uint64(binary.LittleEndian.Uint32(data[off:off+4]))
			end4 := n - 4
			midEnd := end4 - off
			b = (uint64(binary.LittleEndian.Uint32(data[end4:n])) << 32) | uint64(binary.LittleEndian.Uint32(data[midEnd:midEnd+4]))
		} else if n > 0 {
			a = (uint64(data[0]) << 16) | (uint64(data[n>>1]) << 8) | uint64(data[n-1])
		}
	} else {
		rest := data
		for len(rest) > 16 {
			seed = wymix(
				binary.LittleEndian.Uint64(rest[0:8])^wySecret1,
				binary.LittleEndian.Uint64(rest[8:16])^seed,
			)
			rest = rest[16:]
		}
		tail := data[n-16 : n]
		a = binary.LittleEndian.Uint64(tail[0:8])
		b = binary.LittleEndian.Uint64(tail[8:16])
	}
	return wymix(wySecret1^uint64(n), wymix(a^wySecret1, b^seed))
}

func FastRangeU16(hash uint64, count uint16) uint16 {
	if count <= 1 {
		return 0
	}
	hi, _ := bits.Mul64(hash, uint64(count))
	return uint16(hi)
}

func ShardForU64(key uint64, shardCount uint16) uint16 {
	return FastRangeU16(WyhashU64(key), shardCount)
}

func ShardForBytes(key []byte, shardCount uint16) uint16 {
	return FastRangeU16(WyhashBytes(key), shardCount)
}
