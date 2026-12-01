// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer // import "go.opentelemetry.io/ebpf-profiler/tracer"

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"sync/atomic"
)

// CacheLevel represents the memory hierarchy level decoded from Intel PERF_SAMPLE_DATA_SRC
// with full NUMA local/remote distinction (Contract 1 v2).
type CacheLevel uint8

const (
	CacheLevelUnknown CacheLevel = iota
	CacheLevelL1
	CacheLevelL2
	CacheLevelL3
	CacheLevelLocalDRAM
	CacheLevelRemoteCache
	CacheLevelRemoteDRAM
)

var cacheLevelNames = [...]string{
	CacheLevelUnknown:     "unknown",
	CacheLevelL1:          "L1",
	CacheLevelL2:          "L2",
	CacheLevelL3:          "L3",
	CacheLevelLocalDRAM:   "local_dram",
	CacheLevelRemoteCache: "remote_cache",
	CacheLevelRemoteDRAM:  "remote_dram",
}

// String returns the Contract 1 v2 string encoding of mem.level.
func (l CacheLevel) String() string {
	if int(l) < len(cacheLevelNames) {
		return cacheLevelNames[l]
	}
	return "unknown"
}

// CacheSnoop represents the architecture-neutral memory coherence state decoded
// from hardware data source bits (Contract 1 v2 mem.coherence).
type CacheSnoop uint8

const (
	CacheSnoopNone CacheSnoop = iota
	CacheSnoopLocal
	CacheSnoopPeerShared
	CacheSnoopPeerModified
)

var cacheSnoopNames = [...]string{
	CacheSnoopNone:         "none",
	CacheSnoopLocal:        "local",
	CacheSnoopPeerShared:   "peer_shared",
	CacheSnoopPeerModified: "peer_modified",
}

// String returns the Contract 1 v2 string encoding of mem.coherence.
func (s CacheSnoop) String() string {
	if int(s) < len(cacheSnoopNames) {
		return cacheSnoopNames[s]
	}
	return "none"
}

// CacheOp represents the memory operation decoded from hardware data source bits.
type CacheOp uint8

const (
	CacheOpUnknown CacheOp = iota
	CacheOpLoad
	CacheOpStore
)

var cacheOpNames = [...]string{
	CacheOpUnknown: "unknown",
	CacheOpLoad:    "load",
	CacheOpStore:   "store",
}

// String returns the Contract 1 v2 string encoding of mem.op.
func (o CacheOp) String() string {
	if int(o) < len(cacheOpNames) {
		return cacheOpNames[o]
	}
	return "unknown"
}

// Linux UAPI perf_mem_data_src bitfield masks (include/uapi/linux/perf_event.h).
const (
	perfMemOpShift = 0
	perfMemOpMask  = 0x1f
	perfMemOpLoad  = 0x02
	perfMemOpStore = 0x04

	perfMemLvlShift   = 5
	perfMemLvlMask    = 0x3fff
	perfMemLvlL1      = 0x08
	perfMemLvlLFB     = 0x10
	perfMemLvlL2      = 0x20
	perfMemLvlL3      = 0x40
	perfMemLvlLocRAM  = 0x80
	perfMemLvlRemRAM1 = 0x100
	perfMemLvlRemRAM2 = 0x200
	perfMemLvlRemCCE1 = 0x400
	perfMemLvlRemCCE2 = 0x800

	perfMemSnoopShift = 19
	perfMemSnoopMask  = 0x1f
	perfMemSnoopHit   = 0x04
	perfMemSnoopMiss  = 0x08
	perfMemSnoopHITM  = 0x10

	perfMemLvlNumShift = 33
	perfMemLvlNumMask  = 0x0f
	perfMemLvlNumL1    = 0x01
	perfMemLvlNumL2    = 0x02
	perfMemLvlNumL3    = 0x03
	perfMemLvlNumL4    = 0x04
	perfMemLvlNumLFB   = 0x0c
	perfMemLvlNumRAM   = 0x0d
	perfMemLvlNumPMEM  = 0x0e

	perfMemRemoteShift = 37
	perfMemRemoteBit   = 0x01

	perfMemSnoopXShift = 38
	perfMemSnoopXMask  = 0x03
	perfMemSnoopXPeer  = 0x02

	sipKeyBytes      = 16
	sipHalfKeyBytes  = 8
	sipHashBytes     = 8
	uint64Bits       = 64
	sipRot13         = 13
	sipRot16         = 16
	sipRot17         = 17
	sipRot21         = 21
	sipRot32         = 32
	sipFinalXOR      = 0xff
	sipMsgLenBytePos = 56
	cacheLineShift   = 6
	nsPerSecond      = 1e9
)

// CacheSampleMeta holds compact, pointer-free per-sample cache metadata.
type CacheSampleMeta struct {
	LineHash      uint64
	LatencyCycles uint32
	CPU           uint32
	Level         CacheLevel
	Snoop         CacheSnoop
	Op            CacheOp
}

// DecodeDataSrc decodes an Intel PEBS PERF_SAMPLE_DATA_SRC bitfield into
// normalized Contract 1 enums without allocating.
func DecodeDataSrc(raw uint64, defaultOp CacheOp) (CacheLevel, CacheSnoop, CacheOp) {
	return decodeMemLevel(raw), decodeMemSnoop(raw), decodeMemOp(raw, defaultOp)
}

func decodeMemOp(raw uint64, defaultOp CacheOp) CacheOp {
	opBits := (raw >> perfMemOpShift) & perfMemOpMask
	switch {
	case opBits&perfMemOpStore != 0:
		return CacheOpStore
	case opBits&perfMemOpLoad != 0:
		return CacheOpLoad
	default:
		return defaultOp
	}
}

func decodeMemLevel(raw uint64) CacheLevel {
	lvlBits := (raw >> perfMemLvlShift) & perfMemLvlMask
	switch {
	case lvlBits&(perfMemLvlRemRAM1|perfMemLvlRemRAM2) != 0:
		return CacheLevelRemoteDRAM
	case lvlBits&perfMemLvlLocRAM != 0:
		return CacheLevelLocalDRAM
	case lvlBits&(perfMemLvlRemCCE1|perfMemLvlRemCCE2) != 0:
		return CacheLevelRemoteCache
	case lvlBits&perfMemLvlL3 != 0:
		return CacheLevelL3
	case lvlBits&perfMemLvlL2 != 0:
		return CacheLevelL2
	case lvlBits&(perfMemLvlL1|perfMemLvlLFB) != 0:
		return CacheLevelL1
	default:
		isRemote := ((raw >> perfMemRemoteShift) & perfMemRemoteBit) != 0
		return decodeMemLvlNum((raw>>perfMemLvlNumShift)&perfMemLvlNumMask, isRemote)
	}
}

func decodeMemLvlNum(lvlNum uint64, isRemote bool) CacheLevel {
	switch lvlNum {
	case perfMemLvlNumRAM, perfMemLvlNumPMEM:
		if isRemote {
			return CacheLevelRemoteDRAM
		}
		return CacheLevelLocalDRAM
	case perfMemLvlNumL3, perfMemLvlNumL4:
		if isRemote {
			return CacheLevelRemoteCache
		}
		return CacheLevelL3
	case perfMemLvlNumL2:
		return CacheLevelL2
	case perfMemLvlNumL1, perfMemLvlNumLFB:
		return CacheLevelL1
	default:
		return CacheLevelUnknown
	}
}

func decodeMemSnoop(raw uint64) CacheSnoop {
	snoopBits := (raw >> perfMemSnoopShift) & perfMemSnoopMask
	snoopXBits := (raw >> perfMemSnoopXShift) & perfMemSnoopXMask
	switch {
	case snoopBits&perfMemSnoopHITM != 0:
		return CacheSnoopPeerModified
	case snoopBits&perfMemSnoopHit != 0 || snoopXBits&perfMemSnoopXPeer != 0:
		return CacheSnoopPeerShared
	case snoopBits&perfMemSnoopMiss != 0:
		return CacheSnoopLocal
	default:
		return CacheSnoopNone
	}
}

// LineHasher hashes 64-byte cache-line addresses (addr >> 6) using an ephemeral
// per-host SipHash-2-4 key so raw virtual/physical addresses never leave the host (D-5).
type LineHasher struct {
	k0 uint64
	k1 uint64
}

// NewLineHasher creates a LineHasher keyed with 16 cryptographically random bytes.
func NewLineHasher() (*LineHasher, error) {
	var key [sipKeyBytes]byte
	if _, err := rand.Read(key[:]); err != nil {
		return nil, err
	}
	return NewLineHasherWithKey(
		binary.LittleEndian.Uint64(key[0:sipHalfKeyBytes]),
		binary.LittleEndian.Uint64(key[sipHalfKeyBytes:sipKeyBytes]),
	), nil
}

// NewLineHasherWithKey creates a deterministic LineHasher for testing.
func NewLineHasherWithKey(k0, k1 uint64) *LineHasher {
	return &LineHasher{k0: k0, k1: k1}
}

// HashAddr computes SipHash-2-4 over the 64-byte cache-line number (addr >> 6).
func (h *LineHasher) HashAddr(addr uint64) uint64 {
	return h.HashAddrPID(0, addr)
}

// HashAddrPID computes SipHash-2-4 over the 64-byte cache-line number (addr >> 6)
// mixed with the process ID so identical virtual addresses in different processes
// do not collide.
func (h *LineHasher) HashAddrPID(pid uint32, addr uint64) uint64 {
	if addr == 0 {
		return 0
	}
	state := sipState{
		v0: 0x736f6d6570736575 ^ h.k0,
		v1: 0x646f72616e646f6d ^ h.k1,
		v2: 0x6c7967656e657261 ^ h.k0,
		v3: 0x7465646279746573 ^ h.k1,
	}
	return state.hashTwoWords(addr>>cacheLineShift, uint64(pid))
}

// FormatLineHash formats a non-zero 64-bit line hash as 16 lowercase hex chars.
func FormatLineHash(hash uint64) string {
	if hash == 0 {
		return ""
	}
	var buf [sipHashBytes]byte
	binary.BigEndian.PutUint64(buf[:], hash)
	return hex.EncodeToString(buf[:])
}

type sipState struct {
	v0, v1, v2, v3 uint64
}

func rotl64(val uint64, bits uint) uint64 {
	return (val << bits) | (val >> (uint64Bits - bits))
}

func (st *sipState) round() {
	st.v0 += st.v1
	st.v1 = rotl64(st.v1, sipRot13) ^ st.v0
	st.v0 = rotl64(st.v0, sipRot32)
	st.v2 += st.v3
	st.v3 = rotl64(st.v3, sipRot16) ^ st.v2
	st.v0 += st.v3
	st.v3 = rotl64(st.v3, sipRot21) ^ st.v0
	st.v2 += st.v1
	st.v1 = rotl64(st.v1, sipRot17) ^ st.v2
	st.v2 = rotl64(st.v2, sipRot32)
}

func (st *sipState) absorb(word uint64) {
	st.v3 ^= word
	st.round()
	st.round()
	st.v0 ^= word
}

func (st *sipState) hashTwoWords(w0, w1 uint64) uint64 {
	st.absorb(w0)
	st.absorb(w1)
	st.absorb(uint64(2*sipHashBytes) << sipMsgLenBytePos)
	st.v2 ^= sipFinalXOR
	st.round()
	st.round()
	st.round()
	st.round()
	return st.v0 ^ st.v1 ^ st.v2 ^ st.v3
}

const (
	pebsRingSlots  = 64
	pebsRingMask   = pebsRingSlots - 1
	pebsMatchWinNS = 100_000     // 100µs CLOCK_MONOTONIC correlation window (D-3)
	pebsExpiryNS   = 500_000_000 // 500ms expiry (>2x 250ms trace poll interval, N-1)
)

// PEBSRecord is a decoded userspace PEBS mmap sample awaiting correlation.
type PEBSRecord struct {
	KtimeNS uint64
	IP      uint64
	Addr    uint64
	DataSrc uint64
	Weight  uint64
	PID     uint32
	TID     uint32
	CPU     uint32
	Op      CacheOp
}

// TraceMatchQuery identifies an eBPF trace awaiting PEBS correlation.
type TraceMatchQuery struct {
	KtimeNS uint64
	LeafIP  uint64
	CPU     uint32
	PID     uint32
	TID     uint32
	Op      CacheOp
}

// PEBSFallback is emitted when an unmatched PEBS sample expires from the ring.
type PEBSFallback struct {
	KtimeNS uint64
	IP      uint64
	PID     uint32
	TID     uint32
	Meta    CacheSampleMeta
}

// MatchedTrace pairs a deferred eBPF trace payload with its late-arriving PEBS metadata.
type MatchedTrace struct {
	Payload any
	Meta    CacheSampleMeta
}

type pebsSlot struct {
	ktimeNS      uint64
	ip           uint64
	lineHash     uint64
	weightCycles uint32
	pid          uint32
	tid          uint32
	level        CacheLevel
	snoop        CacheSnoop
	op           CacheOp
	matched      uint8
}

type pendingTraceSlot struct {
	ktimeNS uint64
	leafIP  uint64
	pid     uint32
	tid     uint32
	op      CacheOp
	payload any
}

// cpuPEBSRing is a cache-line-isolated per-CPU bounded 64-slot ring buffer
// with a companion bounded 64-slot ring for traces that arrive before PEBS.
type cpuPEBSRing struct {
	mu           sync.Mutex
	head         uint32
	pendingHead  uint32
	pendingCount uint32
	slots        [pebsRingSlots]pebsSlot
	pending      [pebsRingSlots]pendingTraceSlot
	_            [64]byte
}

// CacheStats tracks internal cache-profiling counters for observability.
type CacheStats struct {
	PMIsReceived           atomic.Uint64
	_                      [56]byte
	CorrelatedHits         atomic.Uint64
	_                      [56]byte
	LeafIPFallbacks        atomic.Uint64
	_                      [56]byte
	UnmatchedTracesDropped atomic.Uint64
	_                      [56]byte
	MmapLostRecords        atomic.Uint64
	_                      [56]byte
	HardwareLostSamples    atomic.Uint64
	_                      [56]byte
	DecoderDiscards        atomic.Uint64
	_                      [56]byte
	BackoffEvents          atomic.Uint64
	_                      [56]byte
	ThrottleEvents         atomic.Uint64
	_                      [56]byte
	ReportQueueOverflows   atomic.Uint64
	_                      [56]byte
}

// PEBSCorrelator pairs PEBS perf mmap records with eBPF stack traces per CPU
// using CLOCK_MONOTONIC timestamps and O(1) bounded memory (D-3).
type PEBSCorrelator struct {
	rings  []cpuPEBSRing
	hasher *LineHasher
	stats  *CacheStats
}

// NewPEBSCorrelator allocates a fixed-size per-CPU ring array for numCPUs.
func NewPEBSCorrelator(numCPUs int, hasher *LineHasher, stats *CacheStats) *PEBSCorrelator {
	if numCPUs < 1 {
		numCPUs = 1
	}
	if stats == nil {
		stats = &CacheStats{}
	}
	return &PEBSCorrelator{
		rings:  make([]cpuPEBSRing, numCPUs),
		hasher: hasher,
		stats:  stats,
	}
}

// InsertPEBS stores a PEBS record in its CPU ring and invokes onFallback for any
// overwritten or expired (>500µs) unmatched entries outside the ring lock.
func (c *PEBSCorrelator) InsertPEBS(rec PEBSRecord, onFallback func(PEBSFallback)) {
	c.InsertPEBSWithMatch(rec, nil, onFallback)
}

// InsertPEBSWithMatch matches rec against any deferred eBPF trace first; if matched,
// onMatched is invoked outside ring.mu and no fallback slot is inserted. Otherwise
// rec is stored in the per-CPU ring and expired/overwritten fallbacks are emitted
// outside ring.mu.
func (c *PEBSCorrelator) InsertPEBSWithMatch(
	rec PEBSRecord, onMatched func(MatchedTrace), onFallback func(PEBSFallback),
) {
	if int(rec.CPU) >= len(c.rings) {
		return
	}
	slot := c.buildSlot(rec)
	ring := &c.rings[rec.CPU]

	var fallbacks [pebsRingSlots + 1]PEBSFallback
	nFallbacks := 0
	var matched MatchedTrace
	hasMatched := false

	ring.mu.Lock()
	nFallbacks = c.collectExpiredLocked(ring, rec.CPU, rec.KtimeNS, fallbacks[:])

	if ring.pendingCount > 0 {
		if pIdx := findBestPendingLocked(ring, &slot); pIdx != -1 {
			pt := &ring.pending[pIdx]
			matched = MatchedTrace{
				Payload: pt.payload,
				Meta:    slotToMeta(&slot, rec.CPU),
			}
			hasMatched = true
			*pt = pendingTraceSlot{}
			ring.pendingCount--
			c.stats.CorrelatedHits.Add(1)
		}
	}

	if !hasMatched {
		idx := ring.head & pebsRingMask
		if old := &ring.slots[idx]; old.ktimeNS != 0 && old.matched == 0 {
			fallbacks[nFallbacks] = slotToFallback(old, rec.CPU)
			nFallbacks++
		}
		ring.slots[idx] = slot
		ring.head++
	}
	ring.mu.Unlock()

	if hasMatched && onMatched != nil {
		onMatched(matched)
	}
	c.dispatchFallbacks(fallbacks[:nFallbacks], onFallback)
}

// ExpireStale drains unmatched PEBS slots and deferred traces older than 500µs
// across all CPUs, invoking onFallback outside ring.mu.
func (c *PEBSCorrelator) ExpireStale(nowNS uint64, onFallback func(PEBSFallback)) {
	var fallbacks [pebsRingSlots]PEBSFallback
	for cpu := range c.rings {
		ring := &c.rings[cpu]
		ring.mu.Lock()
		n := c.collectExpiredLocked(ring, uint32(cpu), nowNS, fallbacks[:])
		ring.mu.Unlock()
		if n > 0 {
			c.dispatchFallbacks(fallbacks[:n], onFallback)
		}
	}
}

func (c *PEBSCorrelator) dispatchFallbacks(fbs []PEBSFallback, onFallback func(PEBSFallback)) {
	if len(fbs) == 0 {
		return
	}
	c.stats.LeafIPFallbacks.Add(uint64(len(fbs)))
	if onFallback == nil {
		return
	}
	for i := range fbs {
		onFallback(fbs[i])
	}
}

func (c *PEBSCorrelator) buildSlot(rec PEBSRecord) pebsSlot {
	lvl, snoop, op := DecodeDataSrc(rec.DataSrc, rec.Op)
	var lineHash uint64
	if c.hasher != nil && rec.Addr != 0 {
		lineHash = c.hasher.HashAddrPID(rec.PID, rec.Addr)
	}
	weight := uint32(rec.Weight)
	if weight == 0 {
		weight = 1
	}
	return pebsSlot{
		ktimeNS:      rec.KtimeNS,
		ip:           rec.IP,
		lineHash:     lineHash,
		weightCycles: weight,
		pid:          rec.PID,
		tid:          rec.TID,
		level:        lvl,
		snoop:        snoop,
		op:           op,
	}
}

func slotToMeta(slot *pebsSlot, cpu uint32) CacheSampleMeta {
	return CacheSampleMeta{
		LineHash:      slot.lineHash,
		LatencyCycles: slot.weightCycles,
		CPU:           cpu,
		Level:         slot.level,
		Snoop:         slot.snoop,
		Op:            slot.op,
	}
}

func slotToFallback(slot *pebsSlot, cpu uint32) PEBSFallback {
	return PEBSFallback{
		KtimeNS: slot.ktimeNS,
		IP:      slot.ip,
		PID:     slot.pid,
		TID:     slot.tid,
		Meta:    slotToMeta(slot, cpu),
	}
}

func isExpired(nowNS, ktimeNS uint64) bool {
	return nowNS > ktimeNS && nowNS-ktimeNS > pebsExpiryNS
}

func (c *PEBSCorrelator) collectExpiredLocked(
	ring *cpuPEBSRing, cpu uint32, nowNS uint64, dst []PEBSFallback,
) int {
	n := collectExpiredPEBSLocked(ring, cpu, nowNS, dst)
	c.expirePendingTracesLocked(ring, nowNS)
	return n
}

func collectExpiredPEBSLocked(
	ring *cpuPEBSRing, cpu uint32, nowNS uint64, dst []PEBSFallback,
) int {
	n := 0
	for i := range ring.slots {
		slot := &ring.slots[i]
		if slot.ktimeNS == 0 || slot.matched != 0 || !isExpired(nowNS, slot.ktimeNS) {
			continue
		}
		if n < len(dst) {
			dst[n] = slotToFallback(slot, cpu)
			n++
		}
		*slot = pebsSlot{}
	}
	return n
}

func (c *PEBSCorrelator) expirePendingTracesLocked(ring *cpuPEBSRing, nowNS uint64) {
	if ring.pendingCount == 0 {
		return
	}
	var dropped uint64
	for i := range ring.pending {
		pt := &ring.pending[i]
		if pt.ktimeNS == 0 || !isExpired(nowNS, pt.ktimeNS) {
			continue
		}
		*pt = pendingTraceSlot{}
		ring.pendingCount--
		dropped++
	}
	if dropped > 0 {
		c.stats.UnmatchedTracesDropped.Add(dropped)
	}
}

// MatchTrace looks up the closest unmatched PEBS record matching q within 100µs.
func (c *PEBSCorrelator) MatchTrace(q TraceMatchQuery) (CacheSampleMeta, bool) {
	return c.MatchOrDeferTraceLazy(q, nil)
}

// MatchOrDeferTrace looks up the closest unmatched PEBS record matching q within 100µs.
// When no PEBS record is present yet and payload != nil, the trace is buffered in the
// CPU's bounded pending ring so a late-arriving PEBS record can join with it without
// emitting a duplicate or fabricated sample.
func (c *PEBSCorrelator) MatchOrDeferTrace(q TraceMatchQuery, payload any) (CacheSampleMeta, bool) {
	if payload == nil {
		return c.MatchOrDeferTraceLazy(q, nil)
	}
	return c.MatchOrDeferTraceLazy(q, func() any { return payload })
}

// MatchOrDeferTraceLazy looks up the closest unmatched PEBS record matching q within 100µs
// under a single lock acquisition. When no PEBS record is present yet and makePayload != nil,
// it invokes makePayload lazily to construct the deferred payload, avoiding double lookup and
// unnecessary allocations when a match is found.
func (c *PEBSCorrelator) MatchOrDeferTraceLazy(
	q TraceMatchQuery, makePayload func() any,
) (CacheSampleMeta, bool) {
	if int(q.CPU) >= len(c.rings) {
		return CacheSampleMeta{}, false
	}
	ring := &c.rings[q.CPU]
	ring.mu.Lock()
	defer ring.mu.Unlock()

	bestIdx := findBestSlotLocked(ring, q)
	if bestIdx != -1 {
		slot := &ring.slots[bestIdx]
		slot.matched = 1
		c.stats.CorrelatedHits.Add(1)
		return slotToMeta(slot, q.CPU), true
	}

	if makePayload != nil {
		if payload := makePayload(); payload != nil {
			idx := ring.pendingHead & pebsRingMask
			if ring.pending[idx].ktimeNS != 0 {
				c.stats.UnmatchedTracesDropped.Add(1)
			} else {
				ring.pendingCount++
			}
			ring.pending[idx] = pendingTraceSlot{
				ktimeNS: q.KtimeNS,
				leafIP:  q.LeafIP,
				pid:     q.PID,
				tid:     q.TID,
				op:      q.Op,
				payload: payload,
			}
			ring.pendingHead++
		}
	}
	return CacheSampleMeta{}, false
}

type slotMatch struct {
	idx     int
	diff    uint64
	exactIP bool
}

func (cand slotMatch) beats(best slotMatch) bool {
	if best.idx == -1 {
		return true
	}
	if cand.exactIP != best.exactIP {
		return cand.exactIP
	}
	return cand.diff < best.diff
}

func slotMatchesQuery(slot *pebsSlot, q TraceMatchQuery) (uint64, bool) {
	if slot.ktimeNS == 0 || slot.matched != 0 || slot.tid != q.TID {
		return 0, false
	}
	if q.PID != 0 && slot.pid != q.PID {
		return 0, false
	}
	if q.Op != CacheOpUnknown && slot.op != q.Op {
		return 0, false
	}
	diff := absDiffU64(q.KtimeNS, slot.ktimeNS)
	return diff, diff <= pebsMatchWinNS
}

func findBestSlotLocked(ring *cpuPEBSRing, q TraceMatchQuery) int {
	best := slotMatch{idx: -1, diff: pebsMatchWinNS + 1}
	for i := range ring.slots {
		slot := &ring.slots[i]
		diff, ok := slotMatchesQuery(slot, q)
		if !ok {
			continue
		}
		cand := slotMatch{idx: i, diff: diff, exactIP: q.LeafIP != 0 && slot.ip == q.LeafIP}
		if cand.beats(best) {
			best = cand
		}
	}
	return best.idx
}

func pendingMatchesSlot(pt *pendingTraceSlot, slot *pebsSlot) (uint64, bool) {
	if pt.ktimeNS == 0 || pt.tid != slot.tid {
		return 0, false
	}
	if pt.pid != 0 && slot.pid != 0 && pt.pid != slot.pid {
		return 0, false
	}
	if pt.op != CacheOpUnknown && slot.op != CacheOpUnknown && pt.op != slot.op {
		return 0, false
	}
	diff := absDiffU64(slot.ktimeNS, pt.ktimeNS)
	return diff, diff <= pebsMatchWinNS
}

func findBestPendingLocked(ring *cpuPEBSRing, slot *pebsSlot) int {
	best := slotMatch{idx: -1, diff: pebsMatchWinNS + 1}
	for i := range ring.pending {
		pt := &ring.pending[i]
		diff, ok := pendingMatchesSlot(pt, slot)
		if !ok {
			continue
		}
		cand := slotMatch{idx: i, diff: diff, exactIP: pt.leafIP != 0 && slot.ip == pt.leafIP}
		if cand.beats(best) {
			best = cand
		}
	}
	return best.idx
}

func absDiffU64(a, b uint64) uint64 {
	if a >= b {
		return a - b
	}
	return b - a
}

const (
	defaultMaxPMIRatePerSec = 19
	defaultRateWindowNS     = 1_000_000_000 // 1 second
	defaultInitialPeriod    = 10_000
	maxBackoffPeriod        = 100_000_000
	rateOpSlots             = 3 // indexed by CacheOpUnknown, CacheOpLoad, CacheOpStore
)

type cpuRateWindow struct {
	mu                    sync.Mutex
	windowStartNS         uint64
	count                 uint64
	periods               [rateOpSlots]uint64
	lastThrottleBackoffNS [rateOpSlots]uint64
	_                     [56]byte // pad to 128B (2 cache lines) to prevent cross-CPU false sharing
}

// RateSample records an observed batch of PMU samples (or lost records) on a CPU.
type RateSample struct {
	NowNS uint64
	Count uint64
	CPU   uint32
	Op    CacheOp
}

// RateControllerConfig configures adaptive PMU period backoff.
type RateControllerConfig struct {
	NumCPUs            int
	InitialPeriod      uint64
	InitialLoadPeriod  uint64
	InitialStorePeriod uint64
	MaxRatePerSec      uint64
	Stats              *CacheStats
}

// RateController enforces a combined per-CPU sample rate cap (default <= 19/s/CPU)
// across all PEBS streams by doubling the triggering stream's sample period (up to
// maxBackoffPeriod) whenever a CPU exceeds the threshold over a 1s window or
// receives a kernel PERF_RECORD_THROTTLE event.
type RateController struct {
	initialPeriods [rateOpSlots]uint64
	maxRatePerSec  atomic.Uint64
	windowNS       uint64
	maxPeriod      uint64
	cpus           []cpuRateWindow
	stats          *CacheStats
}

func rateOpIndex(op CacheOp) int {
	if int(op) < rateOpSlots {
		return int(op)
	}
	return int(CacheOpUnknown)
}

// NewRateController creates an adaptive per-CPU PMU period controller.
func NewRateController(cfg RateControllerConfig) *RateController {
	if cfg.NumCPUs < 1 {
		cfg.NumCPUs = 1
	}
	if cfg.InitialPeriod == 0 {
		cfg.InitialPeriod = defaultInitialPeriod
	}
	loadInit := cfg.InitialLoadPeriod
	if loadInit == 0 {
		loadInit = cfg.InitialPeriod
	}
	storeInit := cfg.InitialStorePeriod
	if storeInit == 0 {
		storeInit = cfg.InitialPeriod
	}
	maxRate := cfg.MaxRatePerSec
	if maxRate == 0 {
		maxRate = defaultMaxPMIRatePerSec
	}
	if cfg.Stats == nil {
		cfg.Stats = &CacheStats{}
	}
	initPeriods := [rateOpSlots]uint64{
		CacheOpUnknown: cfg.InitialPeriod,
		CacheOpLoad:    loadInit,
		CacheOpStore:   storeInit,
	}
	cpus := make([]cpuRateWindow, cfg.NumCPUs)
	for i := range cpus {
		cpus[i].periods = initPeriods
	}
	r := &RateController{
		initialPeriods: initPeriods,
		windowNS:       defaultRateWindowNS,
		maxPeriod:      maxBackoffPeriod,
		cpus:           cpus,
		stats:          cfg.Stats,
	}
	r.maxRatePerSec.Store(maxRate)
	return r
}

// SetMaxRatePerSec updates the combined per-CPU sample rate cap (clamped >= 1).
func (r *RateController) SetMaxRatePerSec(maxRate uint64) {
	if maxRate < 1 {
		maxRate = 1
	}
	r.maxRatePerSec.Store(maxRate)
}

// CurrentPeriod returns the active sample period for CPU 0.
func (r *RateController) CurrentPeriod() uint64 {
	return r.CurrentPeriodForCPU(0)
}

// CurrentPeriodForCPU returns the active default sample period for the given CPU.
func (r *RateController) CurrentPeriodForCPU(cpu uint32) uint64 {
	return r.CurrentPeriodForOp(cpu, CacheOpUnknown)
}

// CurrentPeriodForOp returns the active sample period for the given CPU and CacheOp.
func (r *RateController) CurrentPeriodForOp(cpu uint32, op CacheOp) uint64 {
	idx := rateOpIndex(op)
	if int(cpu) >= len(r.cpus) {
		return r.initialPeriods[idx]
	}
	r.cpus[cpu].mu.Lock()
	p := r.cpus[cpu].periods[idx]
	r.cpus[cpu].mu.Unlock()
	return p
}

// EffectivePeriodForOp returns the highest active sample period across all CPUs for op.
func (r *RateController) EffectivePeriodForOp(op CacheOp) uint64 {
	idx := rateOpIndex(op)
	best := r.initialPeriods[idx]
	for i := range r.cpus {
		r.cpus[i].mu.Lock()
		p := r.cpus[i].periods[idx]
		r.cpus[i].mu.Unlock()
		if p > best {
			best = p
		}
	}
	return best
}

func otherPEBSOp(op CacheOp) (CacheOp, bool) {
	switch op {
	case CacheOpLoad:
		return CacheOpStore, true
	case CacheOpStore:
		return CacheOpLoad, true
	default:
		return CacheOpUnknown, false
	}
}

// CheckBackoff observes sample on its CPU and returns (candidatePeriod, true) if
// the CPU's combined 1s window exceeded maxRatePerSec. It does NOT mutate the
// stored period or increment BackoffEvents; callers must call CommitPeriod only
// after the perf ioctl succeeds.
func (r *RateController) CheckBackoff(sample RateSample) (uint64, bool) {
	_, nextPeriod, ok := r.CheckBackoffTarget(sample, false)
	return nextPeriod, ok
}

// CheckBackoffTarget observes sample on its CPU and returns (targetOp, candidatePeriod, true)
// when the combined 1s measurement window exceeds maxRatePerSec. If the triggering stream is
// already saturated at maxPeriod and hasPeer is true, it falls back to doubling the peer
// PEBS stream so combined rate converges without resetting accounting silently.
func (r *RateController) CheckBackoffTarget(sample RateSample, hasPeer bool) (CacheOp, uint64, bool) {
	if int(sample.CPU) >= len(r.cpus) || sample.Count == 0 {
		return sample.Op, 0, false
	}
	opIdx := rateOpIndex(sample.Op)
	win := &r.cpus[sample.CPU]
	win.mu.Lock()
	defer win.mu.Unlock()
	curPeriod := win.periods[opIdx]
	if win.windowStartNS == 0 {
		win.windowStartNS = sample.NowNS
	}
	win.count += sample.Count
	if sample.NowNS < win.windowStartNS || sample.NowNS-win.windowStartNS < r.windowNS {
		return sample.Op, curPeriod, false
	}

	rate := float64(win.count) / (float64(sample.NowNS-win.windowStartNS) / nsPerSecond)
	win.windowStartNS = sample.NowNS
	win.count = 0
	if rate <= float64(r.maxRatePerSec.Load()) {
		return sample.Op, curPeriod, false
	}
	if curPeriod < r.maxPeriod {
		return sample.Op, min(curPeriod*2, r.maxPeriod), true
	}
	if hasPeer {
		if peerOp, ok := otherPEBSOp(sample.Op); ok {
			peerIdx := rateOpIndex(peerOp)
			peerPeriod := win.periods[peerIdx]
			if peerPeriod < r.maxPeriod {
				return peerOp, min(peerPeriod*2, r.maxPeriod), true
			}
		}
	}
	return sample.Op, curPeriod, false
}

// CheckThrottleBackoff handles a kernel PERF_RECORD_THROTTLE event for (cpu, op)
// by requesting an immediate period doubling, rate-limited to at most once per
// windowNS per (cpu, op). Throttle cooldown is tracked independently and never
// clears the combined rate-measurement window.
func (r *RateController) CheckThrottleBackoff(cpu uint32, op CacheOp, nowNS uint64) (uint64, bool) {
	_, nextPeriod, ok := r.CheckThrottleBackoffTarget(cpu, op, nowNS, false)
	return nextPeriod, ok
}

// CheckThrottleBackoffTarget handles a kernel PERF_RECORD_THROTTLE event for (cpu, op),
// falling back to the peer PEBS stream if op is already at maxPeriod and hasPeer is true.
// Throttle cooldown does not reset the combined rate-measurement window.
func (r *RateController) CheckThrottleBackoffTarget(
	cpu uint32, op CacheOp, nowNS uint64, hasPeer bool,
) (CacheOp, uint64, bool) {
	if int(cpu) >= len(r.cpus) {
		return op, 0, false
	}
	opIdx := rateOpIndex(op)
	win := &r.cpus[cpu]
	win.mu.Lock()
	defer win.mu.Unlock()

	targetOp := op
	targetIdx := opIdx
	targetPeriod := win.periods[targetIdx]
	if targetPeriod >= r.maxPeriod {
		if !hasPeer {
			return targetOp, targetPeriod, false
		}
		peerOp, ok := otherPEBSOp(op)
		if !ok {
			return targetOp, targetPeriod, false
		}
		peerIdx := rateOpIndex(peerOp)
		peerPeriod := win.periods[peerIdx]
		if peerPeriod >= r.maxPeriod {
			return peerOp, peerPeriod, false
		}
		targetOp = peerOp
		targetIdx = peerIdx
		targetPeriod = peerPeriod
	}
	// Reject both in-window retries and late out-of-order timestamps (nowNS < last)
	// so an older record from another ring can never bypass cooldown or rewind last.
	if last := win.lastThrottleBackoffNS[targetIdx]; last != 0 {
		if nowNS < last || nowNS-last < r.windowNS {
			return targetOp, targetPeriod, false
		}
	}
	win.lastThrottleBackoffNS[targetIdx] = nowNS
	return targetOp, min(targetPeriod*2, r.maxPeriod), true
}

// CommitPeriod records a successfully applied perf period update for (cpu, op).
func (r *RateController) CommitPeriod(cpu uint32, op CacheOp, newPeriod uint64) {
	if int(cpu) >= len(r.cpus) {
		return
	}
	opIdx := rateOpIndex(op)
	win := &r.cpus[cpu]
	win.mu.Lock()
	win.periods[opIdx] = newPeriod
	win.mu.Unlock()
	r.stats.BackoffEvents.Add(1)
}

// Record observes sample on its CPU and immediately commits backoff if triggered.
func (r *RateController) Record(sample RateSample) (uint64, bool) {
	next, backedOff := r.CheckBackoff(sample)
	if backedOff {
		r.CommitPeriod(sample.CPU, sample.Op, next)
	}
	return next, backedOff
}
