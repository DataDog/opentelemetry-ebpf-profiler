// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package samples // import "go.opentelemetry.io/ebpf-profiler/reporter/samples"

import (
	"math/bits"
	"unsafe"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

// Contract 1 (v2) OTLP attribute keys for CPU microarchitecture and cache profiling.
const (
	AttrMemLevel         = attribute.Key("mem.level")
	AttrMemCoherence     = attribute.Key("mem.coherence")
	AttrMemOp            = attribute.Key("mem.op")
	AttrMemLatencyCycles = attribute.Key("mem.latency_cycles")
	AttrMemLineHash      = attribute.Key("mem.line_hash")
	AttrCPUID            = attribute.Key("cpu.id")

	AttrUarchPMUEvent             = attribute.Key("uarch.pmu_event")
	AttrUarchAttributionPrecision = attribute.Key("uarch.attribution_precision")

	AttrUarchBackend            = attribute.Key("uarch.backend")
	AttrUarchPMUModel           = attribute.Key("uarch.pmu_model")
	AttrUarchTMAMaxLevel        = attribute.Key("uarch.tma.max_level")
	AttrUarchTMARetiring        = attribute.Key("uarch.tma.retiring_pct")
	AttrUarchTMAFrontendBound   = attribute.Key("uarch.tma.frontend_bound_pct")
	AttrUarchTMABadSpeculation  = attribute.Key("uarch.tma.bad_speculation_pct")
	AttrUarchTMABackendBound    = attribute.Key("uarch.tma.backend_bound_pct")
	AttrUarchTMAMemoryBound     = attribute.Key("uarch.tma.memory_bound_pct")
	AttrUarchTMACoreBound       = attribute.Key("uarch.tma.core_bound_pct")
	AttrUarchTMAFetchLatency    = attribute.Key("uarch.tma.fetch_latency_pct")
	AttrUarchTMAFetchBandwidth  = attribute.Key("uarch.tma.fetch_bandwidth_pct")
	AttrMemoryTHPAnonHugePct    = attribute.Key("memory.thp.anon_hugepages_pct")

	AttributionPrecisionPrecise = "precise"
	AttributionPrecisionSkid    = "skid"

	maxCacheResourceAttrs = 12
	maxCacheSampleAttrs   = 6
)

// AttributionPrecision maps a hardware precise_ip level to the Contract 1 v2
// architecture-neutral precision string ("precise" when >= 2, else "skid").
func AttributionPrecision(preciseIP int64) string {
	if preciseIP >= 2 {
		return AttributionPrecisionPrecise
	}
	return AttributionPrecisionSkid
}

// CacheLevelCode encodes Contract 1 v2 mem.level values without heap strings.
type CacheLevelCode uint8

const (
	CacheLevelCodeUnset CacheLevelCode = iota
	CacheLevelCodeUnknown
	CacheLevelCodeL1
	CacheLevelCodeL2
	CacheLevelCodeL3
	CacheLevelCodeLocalDRAM
	CacheLevelCodeRemoteCache
	CacheLevelCodeRemoteDRAM
)

var cacheLevelCodeNames = [...]string{
	CacheLevelCodeUnset:       "",
	CacheLevelCodeUnknown:     "unknown",
	CacheLevelCodeL1:          "L1",
	CacheLevelCodeL2:          "L2",
	CacheLevelCodeL3:          "L3",
	CacheLevelCodeLocalDRAM:   "local_dram",
	CacheLevelCodeRemoteCache: "remote_cache",
	CacheLevelCodeRemoteDRAM:  "remote_dram",
}

// String returns the Contract 1 v2 string encoding ("" when unset).
func (c CacheLevelCode) String() string {
	if int(c) < len(cacheLevelCodeNames) {
		return cacheLevelCodeNames[c]
	}
	return ""
}

// CacheCoherenceCode encodes Contract 1 v2 mem.coherence values without heap strings.
type CacheCoherenceCode uint8

const (
	CacheCoherenceCodeUnset CacheCoherenceCode = iota
	CacheCoherenceCodeNone
	CacheCoherenceCodeLocal
	CacheCoherenceCodePeerShared
	CacheCoherenceCodePeerModified
)

var cacheCoherenceCodeNames = [...]string{
	CacheCoherenceCodeUnset:        "",
	CacheCoherenceCodeNone:         "none",
	CacheCoherenceCodeLocal:        "local",
	CacheCoherenceCodePeerShared:   "peer_shared",
	CacheCoherenceCodePeerModified: "peer_modified",
}

// String returns the Contract 1 v2 string encoding ("" when unset).
func (c CacheCoherenceCode) String() string {
	if int(c) < len(cacheCoherenceCodeNames) {
		return cacheCoherenceCodeNames[c]
	}
	return ""
}

// CacheOpCode encodes Contract 1 v2 mem.op values without heap strings.
type CacheOpCode uint8

const (
	CacheOpCodeUnset CacheOpCode = iota
	CacheOpCodeUnknown
	CacheOpCodeLoad
	CacheOpCodeStore
)

var cacheOpCodeNames = [...]string{
	CacheOpCodeUnset:   "",
	CacheOpCodeUnknown: "",
	CacheOpCodeLoad:    "load",
	CacheOpCodeStore:   "store",
}

// String returns the Contract 1 v2 string encoding ("" when unset/unknown).
func (c CacheOpCode) String() string {
	if int(c) < len(cacheOpCodeNames) {
		return cacheOpCodeNames[c]
	}
	return ""
}

// CacheAttrMeta is a 16-byte pointer-free comparable struct carried in
// SampleKey.ExtraMeta for microarchitecture samples (zero GC pointer scan overhead).
// LineHash is formatted lazily as lowercase hex only on first insert into
// the OTLP attribute table.
type CacheAttrMeta struct {
	LineHash      uint64
	LatencyCycles uint32
	CPUID         uint16
	Level         CacheLevelCode
	coherenceOp   uint8 // low nibble: CacheCoherenceCode, high nibble: CacheOpCode
}

// Compile-time guard: CacheAttrMeta must remain compact (16 bytes, pointer-free).
var _ [16]byte = [unsafe.Sizeof(CacheAttrMeta{})]byte{}

// NewCacheAttrMeta constructs a compact CacheAttrMeta.
func NewCacheAttrMeta(
	level CacheLevelCode,
	coherence CacheCoherenceCode,
	op CacheOpCode,
	latencyCycles uint32,
	lineHash uint64,
	cpuID uint32,
) CacheAttrMeta {
	return CacheAttrMeta{
		LineHash:      lineHash,
		LatencyCycles: latencyCycles,
		CPUID:         uint16(cpuID),
		Level:         level,
		coherenceOp:   (uint8(op) << 4) | (uint8(coherence) & 0x0f),
	}
}

// Coherence returns the encoded memory coherence state.
func (m CacheAttrMeta) Coherence() CacheCoherenceCode {
	return CacheCoherenceCode(m.coherenceOp & 0x0f)
}

// Op returns the encoded memory operation.
func (m CacheAttrMeta) Op() CacheOpCode {
	return CacheOpCode(m.coherenceOp >> 4)
}

// CacheResourceInfo holds host/process microarchitecture context emitted as OTLP Resource attributes.
type CacheResourceInfo struct {
	Backend           string
	PMUModel          string
	TMAMaxLevel       int64
	RetiringPct       float64
	FEBoundPct        float64
	BadSpecPct        float64
	BEBoundPct        float64
	HasTopdown        bool
	MemBoundPct       float64
	CoreBoundPct      float64
	FetchLatencyPct   float64
	FetchBandwidthPct float64
	HasTopdownL2      bool
	AnonHugePagesPct  float64
	HasTHP            bool
}

// CacheResourceAttrs builds Contract 1 v2 Resource-level OTLP attributes.
func CacheResourceAttrs(info CacheResourceInfo) []attribute.KeyValue {
	attrs := make([]attribute.KeyValue, 0, maxCacheResourceAttrs)
	if info.Backend != "" {
		attrs = append(attrs, AttrUarchBackend.String(info.Backend))
	}
	if info.PMUModel != "" {
		attrs = append(attrs, AttrUarchPMUModel.String(info.PMUModel))
	}
	maxLevel := info.TMAMaxLevel
	if info.HasTopdown && info.HasTopdownL2 && maxLevel < 2 {
		maxLevel = 2
	} else if info.HasTopdown && maxLevel < 1 {
		maxLevel = 1
	}
	if info.Backend != "" || info.PMUModel != "" || info.HasTopdown || maxLevel > 0 {
		attrs = append(attrs, AttrUarchTMAMaxLevel.Int64(maxLevel))
	}
	if info.HasTopdown {
		attrs = append(attrs,
			AttrUarchTMARetiring.Float64(info.RetiringPct),
			AttrUarchTMAFrontendBound.Float64(info.FEBoundPct),
			AttrUarchTMABadSpeculation.Float64(info.BadSpecPct),
			AttrUarchTMABackendBound.Float64(info.BEBoundPct),
		)
		if info.HasTopdownL2 {
			attrs = append(attrs,
				AttrUarchTMAMemoryBound.Float64(info.MemBoundPct),
				AttrUarchTMACoreBound.Float64(info.CoreBoundPct),
				AttrUarchTMAFetchLatency.Float64(info.FetchLatencyPct),
				AttrUarchTMAFetchBandwidth.Float64(info.FetchBandwidthPct),
			)
		}
	}
	if info.HasTHP {
		attrs = append(attrs, AttrMemoryTHPAnonHugePct.Float64(info.AnonHugePagesPct))
	}
	return attrs
}

// CacheSampleAttrProducer implements SampleAttrProducer and DirectSampleAttrProducer
// to attach Contract 1 v2 microarchitecture attributes to OTLP samples while preserving
// an optional inner producer.
type CacheSampleAttrProducer struct {
	Inner SampleAttrProducer
}

var (
	_ SampleAttrProducer       = (*CacheSampleAttrProducer)(nil)
	_ DirectSampleAttrProducer = (*CacheSampleAttrProducer)(nil)
)

type combinedSampleMeta struct {
	cache CacheAttrMeta
	inner any
}

// CollectExtraSampleMeta captures cache sample metadata and merges any inner producer metadata.
func (p *CacheSampleAttrProducer) CollectExtraSampleMeta(trace *libpf.Trace, meta *TraceEventMeta) any {
	var innerMeta any
	if p.Inner != nil {
		innerMeta = p.Inner.CollectExtraSampleMeta(trace, meta)
	}
	if meta == nil || meta.CacheMeta == nil {
		return innerMeta
	}
	cm := normalizeCacheAttrMeta(*meta.CacheMeta)
	if innerMeta == nil {
		return cm
	}
	return combinedSampleMeta{
		cache: cm,
		inner: innerMeta,
	}
}

// ExtraSampleAttrs emits Contract 1 v2 sample attribute indices for a deduplicated SampleKey.
func (p *CacheSampleAttrProducer) ExtraSampleAttrs(attrMgr *AttrTableManager, extraMeta any) []int32 {
	if extraMeta == nil {
		return nil
	}
	switch val := extraMeta.(type) {
	case CacheAttrMeta:
		return appendCacheSampleAttrs(attrMgr, val, make([]int32, 0, maxCacheSampleAttrs))
	case *CacheAttrMeta:
		if val == nil {
			return nil
		}
		return appendCacheSampleAttrs(attrMgr, *val, make([]int32, 0, maxCacheSampleAttrs))
	case combinedSampleMeta:
		var idxs []int32
		if p.Inner != nil && val.inner != nil {
			idxs = p.Inner.ExtraSampleAttrs(attrMgr, val.inner)
		}
		return appendCacheSampleAttrs(attrMgr, val.cache, idxs)
	default:
		if p.Inner != nil {
			return p.Inner.ExtraSampleAttrs(attrMgr, extraMeta)
		}
		return nil
	}
}

// AppendExtraSampleAttrs appends Contract 1 v2 sample attribute indices directly
// into dst without allocating an intermediate []int32 slice.
func (p *CacheSampleAttrProducer) AppendExtraSampleAttrs(
	dst pcommon.Int32Slice, attrMgr *AttrTableManager, extraMeta any,
) {
	if extraMeta == nil {
		return
	}
	switch val := extraMeta.(type) {
	case CacheAttrMeta:
		appendCacheSampleAttrsDirect(dst, attrMgr, val)
	case *CacheAttrMeta:
		if val != nil {
			appendCacheSampleAttrsDirect(dst, attrMgr, *val)
		}
	case combinedSampleMeta:
		if p.Inner != nil && val.inner != nil {
			if direct, ok := p.Inner.(DirectSampleAttrProducer); ok {
				direct.AppendExtraSampleAttrs(dst, attrMgr, val.inner)
			} else {
				dst.Append(p.Inner.ExtraSampleAttrs(attrMgr, val.inner)...)
			}
		}
		appendCacheSampleAttrsDirect(dst, attrMgr, val.cache)
	default:
		if p.Inner != nil {
			if direct, ok := p.Inner.(DirectSampleAttrProducer); ok {
				direct.AppendExtraSampleAttrs(dst, attrMgr, extraMeta)
			} else {
				dst.Append(p.Inner.ExtraSampleAttrs(attrMgr, extraMeta)...)
			}
		}
	}
}

func appendCacheSampleAttrs(attrMgr *AttrTableManager, meta CacheAttrMeta, dst []int32) []int32 {
	if s := meta.Level.String(); s != "" {
		dst = append(dst, attrMgr.getOrInsertStr(AttrMemLevel, s))
	}
	if s := meta.Coherence().String(); s != "" {
		dst = append(dst, attrMgr.getOrInsertStr(AttrMemCoherence, s))
	}
	if s := meta.Op().String(); s != "" {
		dst = append(dst, attrMgr.getOrInsertStr(AttrMemOp, s))
	}
	dst = append(dst, attrMgr.getOrInsertInt(AttrMemLatencyCycles, int64(meta.LatencyCycles)))
	if meta.LineHash != 0 {
		dst = append(dst, attrMgr.getOrInsertHex64(AttrMemLineHash, meta.LineHash))
	}
	dst = append(dst, attrMgr.getOrInsertInt(AttrCPUID, int64(meta.CPUID)))
	return dst
}

func appendCacheSampleAttrsDirect(dst pcommon.Int32Slice, attrMgr *AttrTableManager, meta CacheAttrMeta) {
	attrMgr.AppendOptionalString(dst, AttrMemLevel, meta.Level.String())
	attrMgr.AppendOptionalString(dst, AttrMemCoherence, meta.Coherence().String())
	attrMgr.AppendOptionalString(dst, AttrMemOp, meta.Op().String())
	attrMgr.AppendInt(dst, AttrMemLatencyCycles, int64(meta.LatencyCycles))
	attrMgr.AppendOptionalHex64(dst, AttrMemLineHash, meta.LineHash)
	attrMgr.AppendInt(dst, AttrCPUID, int64(meta.CPUID))
}

func retainLineHash(m CacheAttrMeta) bool {
	if m.Coherence() == CacheCoherenceCodePeerModified || m.Op() == CacheOpCodeStore {
		return true
	}
	switch m.Level {
	case CacheLevelCodeL3, CacheLevelCodeLocalDRAM, CacheLevelCodeRemoteCache, CacheLevelCodeRemoteDRAM:
		return true
	default:
		return false
	}
}

// normalizeCacheAttrMeta bounds SampleKey cardinality by log2-bucketing latency cycles
// and retaining per-64B-line LineHash for high-value contention/miss levels
// (peer_modified, L3, local_dram, remote_cache, remote_dram, and store).
func normalizeCacheAttrMeta(m CacheAttrMeta) CacheAttrMeta {
	if m.LatencyCycles > 0 {
		m.LatencyCycles = uint32(1) << (bits.Len32(m.LatencyCycles) - 1)
	}
	if !retainLineHash(m) {
		m.LineHash = 0
	}
	return m
}
