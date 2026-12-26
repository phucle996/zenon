package zenon

import (
	"errors"
	"testing"
	"time"
)

func TestWyhashAndRouterCircuitBreaker(t *testing.T) {
	u64Vectors := []struct {
		in   uint64
		want uint64
	}{
		{0, 0x08b8fb7de670cbbd},
		{1, 0x12fcdb092bf65f22},
		{42, 0x0c30c3d3782a262f},
		{^uint64(0), 0x15ac499bb3d62828},
	}
	for _, tc := range u64Vectors {
		if got := WyhashU64(tc.in); got != tc.want {
			t.Fatalf("WyhashU64(%d)=0x%016x want 0x%016x", tc.in, got, tc.want)
		}
	}
	byteVectors := []struct {
		in   string
		want uint64
	}{
		{"", 0x5c66d19206ea712a},
		{"a", 0x67050a23dcaf10dd},
		{"abc", 0x8ca9396427fd83ef},
		{"abcd", 0xb32b8d8a28676a0f},
		{"12345678", 0x4fad10605cd3e944},
		{"0123456789abcdef", 0x261ea5f6ae97e9a2},
		{"zenon_shard_key_16", 0xacb5ded6e6b68d55},
		{"0123456789abcdef0123456789abcdef_long_key", 0x7d81f92d2175bfdc},
	}
	for _, tc := range byteVectors {
		if got := WyhashBytes([]byte(tc.in)); got != tc.want {
			t.Fatalf("WyhashBytes(%q)=0x%016x want 0x%016x", tc.in, got, tc.want)
		}
	}
	if WyhashBytes([]byte("")) == WyhashBytes([]byte{0}) {
		t.Fatal("empty and zero byte hash collided")
	}
	if WyhashU64(1) == WyhashU64(2) {
		t.Fatal("adjacent u64 hash collided")
	}
	for _, shards := range []uint16{1, 3, 5, 8, 12, 64} {
		for k := uint64(0); k < 1024; k++ {
			s := ShardForU64(k, shards)
			if s >= shards {
				t.Fatalf("shard %d out of range [0, %d)", s, shards)
			}
		}
	}

	r := newClusterRouter([]string{"127.0.0.1:5431", "127.0.0.1:5432", "127.0.0.1:5433"})
	now := time.Now().UnixMilli()
	r.applyMetadata(&NamespaceMetadata{
		TopologyEpoch: 7,
		NsID:          2,
		ShardsCount:   4,
		Replicas:      3,
		Nodes: []MetaNodeInfo{
			{NodeID: 1, Alive: true, ClientAddr: "127.0.0.1:5431"},
			{NodeID: 2, Alive: true, ClientAddr: "127.0.0.1:5432"},
			{NodeID: 3, Alive: true, ClientAddr: "127.0.0.1:5433"},
		},
		Shards: []MetaShardInfo{
			{ShardIdx: 0, LeaderNode: 1, WriterLane: 0, Replicas: []uint32{1, 2, 3}},
			{ShardIdx: 1, LeaderNode: 2, WriterLane: 1, Replicas: []uint32{2, 3, 1}},
			{ShardIdx: 2, LeaderNode: 3, WriterLane: 0, Replicas: []uint32{3, 1, 2}},
			{ShardIdx: 3, LeaderNode: 1, WriterLane: 1, Replicas: []uint32{1, 2, 3}},
		},
	}, now)

	addr, err := r.RouteShard(1)
	if err != nil || addr != "127.0.0.1:5432" {
		t.Fatalf("expected shard 1 leader 5432, got %q err=%v", addr, err)
	}
	r.markNodeFailed("127.0.0.1:5432", now)
	fallback, err := r.RouteShard(1)
	if err != nil || fallback == "127.0.0.1:5432" {
		t.Fatalf("expected fallback replica for shard 1, got %q err=%v", fallback, err)
	}

	r.markShardUnavailable(2, now)
	_, err = r.RouteShard(2)
	if !errors.Is(err, ErrShardUnavailable) {
		t.Fatalf("expected ErrShardUnavailable on open circuit, got %v", err)
	}
	if _, err := r.RouteShard(0); err != nil {
		t.Fatalf("live shard 0 should remain routable: %v", err)
	}
}
