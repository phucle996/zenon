package zenon

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"strings"
	"time"
)

const (
	opFetchMetadata  uint8  = 36
	opMetadataResp   uint8  = 37
	idempotentSeqBit uint64 = 1 << 63

	nodeBackoffBaseMs  int64 = 50
	nodeBackoffCapMs   int64 = 5000
	shardBackoffBaseMs int64 = 100
	shardBackoffCapMs  int64 = 5000
)

var ErrShardUnavailable = errors.New("zenon: shard unavailable (quorum lost)")

type MetaNodeInfo struct {
	NodeID     uint32
	Alive      bool
	ClientAddr string
}

type MetaShardInfo struct {
	ShardIdx   uint16
	LeaderNode uint32
	WriterLane uint8
	Replicas   []uint32
}

type MetaTableRoute struct {
	TableID            uint32
	Name               string
	PartCols           []uint16
	PartKeyIsSingleI64 bool
	SeqOwnerShard      uint16
}

type MetaBoxRoute struct {
	BoxID     uint32
	Name      string
	HomeShard uint16
}

type NamespaceMetadata struct {
	TopologyEpoch uint64
	NsID          uint32
	ShardsCount   uint16
	Replicas      uint16
	Nodes         []MetaNodeInfo
	Shards        []MetaShardInfo
	Tables        []MetaTableRoute
	Boxes         []MetaBoxRoute
}

func encodeFetchMetadataReq(nsID uint32, knownEpoch uint64, producerID string) []byte {
	pid := []byte(producerID)
	out := make([]byte, 14+len(pid))
	binary.LittleEndian.PutUint32(out[0:4], nsID)
	binary.LittleEndian.PutUint64(out[4:12], knownEpoch)
	binary.LittleEndian.PutUint16(out[12:14], uint16(len(pid)))
	copy(out[14:], pid)
	return out
}

func decodeMetadataResp(buf []byte) (*NamespaceMetadata, error) {
	if len(buf) < 24 {
		return nil, &Error{Status: StatusCorruption, Message: "truncated MetadataResp"}
	}
	m := &NamespaceMetadata{
		TopologyEpoch: binary.LittleEndian.Uint64(buf[0:8]),
		NsID:          binary.LittleEndian.Uint32(buf[8:12]),
		ShardsCount:   binary.LittleEndian.Uint16(buf[12:14]),
		Replicas:      binary.LittleEndian.Uint16(buf[14:16]),
	}
	nodeCnt := int(binary.LittleEndian.Uint16(buf[16:18]))
	shardCnt := int(binary.LittleEndian.Uint16(buf[18:20]))
	tableCnt := int(binary.LittleEndian.Uint16(buf[20:22]))
	boxCnt := int(binary.LittleEndian.Uint16(buf[22:24]))
	off := 24

	take := func(n int) ([]byte, error) {
		if n < 0 || off+n > len(buf) {
			return nil, &Error{Status: StatusCorruption, Message: "truncated MetadataResp body"}
		}
		s := buf[off : off+n]
		off += n
		return s, nil
	}

	m.Nodes = make([]MetaNodeInfo, 0, nodeCnt)
	for i := 0; i < nodeCnt; i++ {
		nh, err := take(7)
		if err != nil {
			return nil, err
		}
		alen := int(binary.LittleEndian.Uint16(nh[5:7]))
		ab, err := take(alen)
		if err != nil {
			return nil, err
		}
		m.Nodes = append(m.Nodes, MetaNodeInfo{
			NodeID:     binary.LittleEndian.Uint32(nh[0:4]),
			Alive:      nh[4] != 0,
			ClientAddr: string(ab),
		})
	}

	m.Shards = make([]MetaShardInfo, 0, shardCnt)
	for i := 0; i < shardCnt; i++ {
		sh, err := take(8)
		if err != nil {
			return nil, err
		}
		rcnt := int(sh[7])
		reps := make([]uint32, 0, rcnt)
		for j := 0; j < rcnt; j++ {
			rb, err := take(4)
			if err != nil {
				return nil, err
			}
			reps = append(reps, binary.LittleEndian.Uint32(rb))
		}
		m.Shards = append(m.Shards, MetaShardInfo{
			ShardIdx:   binary.LittleEndian.Uint16(sh[0:2]),
			LeaderNode: binary.LittleEndian.Uint32(sh[2:6]),
			WriterLane: sh[6],
			Replicas:   reps,
		})
	}

	m.Tables = make([]MetaTableRoute, 0, tableCnt)
	for i := 0; i < tableCnt; i++ {
		th, err := take(10)
		if err != nil {
			return nil, err
		}
		pcnt := int(th[7])
		nlen := int(binary.LittleEndian.Uint16(th[8:10]))
		nb, err := take(nlen)
		if err != nil {
			return nil, err
		}
		pcols := make([]uint16, 0, pcnt)
		for j := 0; j < pcnt; j++ {
			cb, err := take(2)
			if err != nil {
				return nil, err
			}
			pcols = append(pcols, binary.LittleEndian.Uint16(cb))
		}
		m.Tables = append(m.Tables, MetaTableRoute{
			TableID:            binary.LittleEndian.Uint32(th[0:4]),
			SeqOwnerShard:      binary.LittleEndian.Uint16(th[4:6]),
			PartKeyIsSingleI64: th[6] != 0,
			Name:               string(nb),
			PartCols:           pcols,
		})
	}

	m.Boxes = make([]MetaBoxRoute, 0, boxCnt)
	for i := 0; i < boxCnt; i++ {
		bh, err := take(8)
		if err != nil {
			return nil, err
		}
		nlen := int(binary.LittleEndian.Uint16(bh[6:8]))
		nb, err := take(nlen)
		if err != nil {
			return nil, err
		}
		m.Boxes = append(m.Boxes, MetaBoxRoute{
			BoxID:     binary.LittleEndian.Uint32(bh[0:4]),
			HomeShard: binary.LittleEndian.Uint16(bh[4:6]),
			Name:      string(nb),
		})
	}

	if off != len(buf) {
		return nil, &Error{Status: StatusCorruption, Message: "trailing bytes in MetadataResp"}
	}
	return m, nil
}

func backoffWithFullJitterMs(baseMs, capMs int64, attempt uint32, seed uint64) int64 {
	if attempt > 10 {
		attempt = 10
	}
	exp := baseMs << attempt
	if exp <= 0 || exp > capMs {
		exp = capMs
	}
	rnd := WyhashU64(seed ^ uint64(attempt))
	hi, _ := bits.Mul64(rnd, uint64(exp))
	if hi == 0 {
		return 1
	}
	return int64(hi)
}

type nodeHealth struct {
	nodeID         uint32
	addr           string
	alive          bool
	backoffUntilMs int64
	failCount      uint32
}

type shardSlot struct {
	shardIdx           uint16
	leaderNodeIdx      int
	writerLane         uint8
	replicaNodeIdxs    []int
	circuitOpenUntilMs int64
	failCount          uint32
}

type ClusterRouter struct {
	TopologyEpoch uint64
	NsID          uint32
	ShardsCount   uint16
	Replicas      uint16
	seeds         []string
	nodes         []nodeHealth
	shards        []shardSlot
	tables        map[string]MetaTableRoute
	boxes         map[string]MetaBoxRoute
	jitterSeq     uint64
}

func splitSeedAddrs(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		t := strings.TrimSpace(p)
		if t != "" {
			out = append(out, t)
		}
	}
	if len(out) == 0 && raw != "" {
		out = append(out, raw)
	}
	return out
}

func newClusterRouter(seeds []string) *ClusterRouter {
	nodes := make([]nodeHealth, 0, len(seeds))
	for i, s := range seeds {
		nodes = append(nodes, nodeHealth{
			nodeID: uint32(i + 1),
			addr:   s,
			alive:  true,
		})
	}
	return &ClusterRouter{
		ShardsCount: 1,
		Replicas:    1,
		seeds:       seeds,
		nodes:       nodes,
		tables:      make(map[string]MetaTableRoute),
		boxes:       make(map[string]MetaBoxRoute),
		jitterSeq:   1,
	}
}

func (r *ClusterRouter) applyMetadata(m *NamespaceMetadata, nowMs int64) {
	prevNode := make(map[string]nodeHealth, len(r.nodes))
	for _, n := range r.nodes {
		if n.backoffUntilMs > nowMs {
			prevNode[n.addr] = n
		}
	}
	prevShard := make(map[uint16]shardSlot, len(r.shards))
	for _, s := range r.shards {
		if s.circuitOpenUntilMs > nowMs {
			prevShard[s.shardIdx] = s
		}
	}

	idxByID := make(map[uint32]int, len(m.Nodes))
	newNodes := make([]nodeHealth, 0, len(m.Nodes))
	for i, n := range m.Nodes {
		idxByID[n.NodeID] = i
		nh := nodeHealth{nodeID: n.NodeID, addr: n.ClientAddr, alive: n.Alive}
		if prev, ok := prevNode[n.ClientAddr]; ok {
			nh.backoffUntilMs = prev.backoffUntilMs
			nh.failCount = prev.failCount
		}
		newNodes = append(newNodes, nh)
	}

	newShards := make([]shardSlot, len(m.Shards))
	for _, s := range m.Shards {
		lidx := -1
		if idx, ok := idxByID[s.LeaderNode]; ok {
			lidx = idx
		}
		reps := make([]int, 0, len(s.Replicas))
		for _, rid := range s.Replicas {
			if idx, ok := idxByID[rid]; ok {
				reps = append(reps, idx)
			}
		}
		slot := shardSlot{
			shardIdx:        s.ShardIdx,
			leaderNodeIdx:   lidx,
			writerLane:      s.WriterLane,
			replicaNodeIdxs: reps,
		}
		if lidx < 0 {
			if prev, ok := prevShard[s.ShardIdx]; ok {
				slot.circuitOpenUntilMs = prev.circuitOpenUntilMs
				slot.failCount = prev.failCount
			}
		}
		if int(s.ShardIdx) < len(newShards) {
			newShards[s.ShardIdx] = slot
		}
	}

	r.TopologyEpoch = m.TopologyEpoch
	r.NsID = m.NsID
	if m.ShardsCount > 0 {
		r.ShardsCount = m.ShardsCount
	}
	if m.Replicas > 0 {
		r.Replicas = m.Replicas
	}
	if len(newNodes) > 0 {
		r.nodes = newNodes
	}
	r.shards = newShards
	r.tables = make(map[string]MetaTableRoute, len(m.Tables))
	for _, t := range m.Tables {
		r.tables[strings.ToLower(t.Name)] = t
	}
	r.boxes = make(map[string]MetaBoxRoute, len(m.Boxes))
	for _, b := range m.Boxes {
		r.boxes[strings.ToLower(b.Name)] = b
	}
}

func (r *ClusterRouter) markNodeFailed(addr string, nowMs int64) int64 {
	r.jitterSeq++
	seed := r.jitterSeq ^ uint64(nowMs)
	for i := range r.nodes {
		if r.nodes[i].addr == addr {
			r.nodes[i].failCount++
			d := backoffWithFullJitterMs(nodeBackoffBaseMs, nodeBackoffCapMs, r.nodes[i].failCount-1, seed)
			r.nodes[i].backoffUntilMs = nowMs + d
			return d
		}
	}
	return nodeBackoffBaseMs
}

func (r *ClusterRouter) markNodeHealthy(addr string) {
	for i := range r.nodes {
		if r.nodes[i].addr == addr {
			r.nodes[i].alive = true
			r.nodes[i].failCount = 0
			r.nodes[i].backoffUntilMs = 0
			return
		}
	}
}

func (r *ClusterRouter) markShardUnavailable(shardIdx uint16, nowMs int64) int64 {
	r.jitterSeq++
	seed := r.jitterSeq ^ uint64(nowMs) ^ uint64(shardIdx)
	if int(shardIdx) < len(r.shards) {
		r.shards[shardIdx].failCount++
		d := backoffWithFullJitterMs(shardBackoffBaseMs, shardBackoffCapMs, r.shards[shardIdx].failCount-1, seed)
		r.shards[shardIdx].circuitOpenUntilMs = nowMs + d
		return d
	}
	return shardBackoffBaseMs
}

func (r *ClusterRouter) pickHealthyNode(exclude string, nowMs int64) string {
	for _, n := range r.nodes {
		if n.addr == exclude {
			continue
		}
		if n.alive && nowMs >= n.backoffUntilMs {
			return n.addr
		}
	}
	for _, s := range r.seeds {
		if s != exclude {
			return s
		}
	}
	if len(r.nodes) > 0 {
		return r.nodes[0].addr
	}
	return ""
}

func (r *ClusterRouter) RouteShard(shardIdx uint16) (string, error) {
	nowMs := time.Now().UnixMilli()
	if int(shardIdx) >= len(r.shards) {
		if a := r.pickHealthyNode("", nowMs); a != "" {
			return a, nil
		}
		return "", ErrShardUnavailable
	}
	s := &r.shards[shardIdx]
	if s.circuitOpenUntilMs > nowMs {
		return "", fmt.Errorf("%w: shard %d circuit open (%dms remaining)", ErrShardUnavailable, shardIdx, s.circuitOpenUntilMs-nowMs)
	}
	if s.leaderNodeIdx >= 0 && s.leaderNodeIdx < len(r.nodes) {
		n := &r.nodes[s.leaderNodeIdx]
		if n.alive && nowMs >= n.backoffUntilMs {
			return n.addr, nil
		}
	}
	for _, ridx := range s.replicaNodeIdxs {
		if ridx >= 0 && ridx < len(r.nodes) {
			n := &r.nodes[ridx]
			if n.alive && nowMs >= n.backoffUntilMs {
				return n.addr, nil
			}
		}
	}
	return "", fmt.Errorf("%w: shard %d has no healthy replicas", ErrShardUnavailable, shardIdx)
}
