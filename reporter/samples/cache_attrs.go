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

// Contract 1 OTLP attribute keys for CPU cache access profiling.
const (
	AttrCacheLevel         = attribute.Key("cache.level")
	AttrCacheSnoop         = attribute.Key("cache.snoop")
	AttrCacheOp            = attribute.Key("cache.op")
	AttrCacheLatencyCycles = attribute.Key("cache.latency_cycles")
	AttrCacheLineHash      = attribute.Key("cache.line_hash")
	AttrCacheCPUID         = attribute.Key("cache.cpu_id")

	AttrCachePMUEvent  = attribute.Key("cache.pmu_event")
	AttrCachePreciseIP = attribute.Key("cache.precise_ip")

	AttrCacheTopdownRetiring = attribute.Key("cache.topdown.retiring_pct")
	AttrCacheTopdownBEBound  = attribute.Key("cache.topdown.be_bound_pct")
	AttrCacheTopdownFEBound  = attribute.Key("cache.topdown.fe_bound_pct")
	AttrCacheTopdownBadSpec  = attribute.Key("cache.topdown.bad_spec_pct")
	AttrCacheTHPAnonHugePct  = attribute.Key("cache.thp.anon_hugepages_pct")
	AttrCachePMUModel        = attribute.Key("cache.pmu.model")
	AttrCachePMUMaxPrecise   = attribute.Key("cache.pmu.max_precise")

	maxCacheResourceAttrs = 7
	maxCacheSampleAttrs   = 6
)

// CacheLevelCode encodes Contract 1 cache.level values without heap strings.
type CacheLevelCode uint8

const (
	CacheLevelCodeUnset CacheLevelCode = iota
	CacheLevelCodeUnknown
	CacheLevelCodeL1
	CacheLevelCodeL2
	CacheLevelCodeL3
	CacheLevelCodeDRAM
)

var cacheLevelCodeNames = [...]string{
	CacheLevelCodeUnset:   "",
	CacheLevelCodeUnknown: "UNKNOWN",
	CacheLevelCodeL1:      "L1",
	CacheLevelCodeL2:      "L2",
	CacheLevelCodeL3:      "L3",
	CacheLevelCodeDRAM:    "DRAM",
}

// String returns the Contract 1 string encoding ("" when unset).
func (c CacheLevelCode) String() string {
	if int(c) < len(cacheLevelCodeNames) {
		return cacheLevelCodeNames[c]
	}
	return ""
}

// CacheSnoopCode encodes Contract 1 cache.snoop values without heap strings.
type CacheSnoopCode uint8

const (
	CacheSnoopCodeUnset CacheSnoopCode = iota
	CacheSnoopCodeNone
	CacheSnoopCodeHit
	CacheSnoopCodeMiss
	CacheSnoopCodeHITM
)

var cacheSnoopCodeNames = [...]string{
	CacheSnoopCodeUnset: "",
	CacheSnoopCodeNone:  "NONE",
	CacheSnoopCodeHit:   "HIT",
	CacheSnoopCodeMiss:  "MISS",
	CacheSnoopCodeHITM:  "HITM",
}

// String returns the Contract 1 string encoding ("" when unset).
func (c CacheSnoopCode) String() string {
	if int(c) < len(cacheSnoopCodeNames) {
		return cacheSnoopCodeNames[c]
	}
	return ""
}

// CacheOpCode encodes Contract 1 cache.op values without heap strings.
type CacheOpCode uint8

const (
	CacheOpCodeUnset CacheOpCode = iota
	CacheOpCodeUnknown
	CacheOpCodeLoad
	CacheOpCodeStore
)

var cacheOpCodeNames = [...]string{
	CacheOpCodeUnset:   "",
	CacheOpCodeUnknown: "UNKNOWN",
	CacheOpCodeLoad:    "LOAD",
	CacheOpCodeStore:   "STORE",
}

// String returns the Contract 1 string encoding ("" when unset).
func (c CacheOpCode) String() string {
	if int(c) < len(cacheOpCodeNames) {
		return cacheOpCodeNames[c]
	}
	return ""
}

// CacheAttrMeta is a 16-byte pointer-free comparable struct carried in
// SampleKey.ExtraMeta for cache samples (zero GC pointer scan overhead).
// LineHash is formatted lazily as lowercase hex only on first insert into
// the OTLP attribute table.
type CacheAttrMeta struct {
	LineHash      uint64
	LatencyCycles uint32
	CPUID         uint16
	Level         CacheLevelCode
	snoopOp       uint8 // low nibble: CacheSnoopCode, high nibble: CacheOpCode
}

// Compile-time guard: CacheAttrMeta must remain compact (16 bytes, pointer-free).
var _ [16]byte = [unsafe.Sizeof(CacheAttrMeta{})]byte{}

// NewCacheAttrMeta constructs a compact CacheAttrMeta.
func NewCacheAttrMeta(
	level CacheLevelCode,
	snoop CacheSnoopCode,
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
		snoopOp:       (uint8(op) << 4) | (uint8(snoop) & 0x0f),
	}
}

// Snoop returns the encoded snoop state.
func (m CacheAttrMeta) Snoop() CacheSnoopCode {
	return CacheSnoopCode(m.snoopOp & 0x0f)
}

// Op returns the encoded memory operation.
func (m CacheAttrMeta) Op() CacheOpCode {
	return CacheOpCode(m.snoopOp >> 4)
}

// CacheResourceInfo holds host/process cache context emitted as OTLP Resource attributes.
type CacheResourceInfo struct {
	PMUModel        string
	MaxPrecise      int64
	RetiringPct     float64
	BEBoundPct      float64
	FEBoundPct      float64
	BadSpecPct      float64
	HasTopdown      bool
	AnonHugePagesPc float64
	HasTHP          bool
}

// CacheResourceAttrs builds Contract 1 Resource-level OTLP attributes.
func CacheResourceAttrs(info CacheResourceInfo) []attribute.KeyValue {
	attrs := make([]attribute.KeyValue, 0, maxCacheResourceAttrs)
	if info.PMUModel != "" {
		attrs = append(attrs, AttrCachePMUModel.String(info.PMUModel))
		attrs = append(attrs, AttrCachePMUMaxPrecise.Int64(info.MaxPrecise))
	}
	if info.HasTopdown {
		attrs = append(attrs,
			AttrCacheTopdownRetiring.Float64(info.RetiringPct),
			AttrCacheTopdownBEBound.Float64(info.BEBoundPct),
			AttrCacheTopdownFEBound.Float64(info.FEBoundPct),
			AttrCacheTopdownBadSpec.Float64(info.BadSpecPct),
		)
	}
	if info.HasTHP {
		attrs = append(attrs, AttrCacheTHPAnonHugePct.Float64(info.AnonHugePagesPc))
	}
	return attrs
}

// CacheSampleAttrProducer implements SampleAttrProducer and DirectSampleAttrProducer
// to attach Contract 1 cache attributes to OTLP samples while preserving an optional
// inner producer.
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

// ExtraSampleAttrs emits Contract 1 cache sample attribute indices for a deduplicated SampleKey.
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

// AppendExtraSampleAttrs appends Contract 1 cache sample attribute indices directly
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
		dst = append(dst, attrMgr.getOrInsertStr(AttrCacheLevel, s))
	}
	if s := meta.Snoop().String(); s != "" {
		dst = append(dst, attrMgr.getOrInsertStr(AttrCacheSnoop, s))
	}
	if s := meta.Op().String(); s != "" {
		dst = append(dst, attrMgr.getOrInsertStr(AttrCacheOp, s))
	}
	dst = append(dst, attrMgr.getOrInsertInt(AttrCacheLatencyCycles, int64(meta.LatencyCycles)))
	if meta.LineHash != 0 {
		dst = append(dst, attrMgr.getOrInsertHex64(AttrCacheLineHash, meta.LineHash))
	}
	dst = append(dst, attrMgr.getOrInsertInt(AttrCacheCPUID, int64(meta.CPUID)))
	return dst
}

func appendCacheSampleAttrsDirect(dst pcommon.Int32Slice, attrMgr *AttrTableManager, meta CacheAttrMeta) {
	attrMgr.AppendOptionalString(dst, AttrCacheLevel, meta.Level.String())
	attrMgr.AppendOptionalString(dst, AttrCacheSnoop, meta.Snoop().String())
	attrMgr.AppendOptionalString(dst, AttrCacheOp, meta.Op().String())
	attrMgr.AppendInt(dst, AttrCacheLatencyCycles, int64(meta.LatencyCycles))
	attrMgr.AppendOptionalHex64(dst, AttrCacheLineHash, meta.LineHash)
	attrMgr.AppendInt(dst, AttrCacheCPUID, int64(meta.CPUID))
}

// normalizeCacheAttrMeta bounds SampleKey cardinality by log2-bucketing latency cycles
// and retaining per-64B-line LineHash for high-value contention/miss levels (HITM, L3, DRAM).
func normalizeCacheAttrMeta(m CacheAttrMeta) CacheAttrMeta {
	if m.LatencyCycles > 0 {
		m.LatencyCycles = uint32(1) << (bits.Len32(m.LatencyCycles) - 1)
	}
	if m.Snoop() != CacheSnoopCodeHITM && m.Level != CacheLevelCodeL3 && m.Level != CacheLevelCodeDRAM {
		m.LineHash = 0
	}
	return m
}
