// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package samples // import "go.opentelemetry.io/ebpf-profiler/reporter/samples"

import (
	"go.opentelemetry.io/otel/attribute"

	"math/bits"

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
)

// CacheAttrMeta is a comparable struct carried in SampleKey.ExtraMeta for cache samples.
type CacheAttrMeta struct {
	Level         string
	Snoop         string
	Op            string
	LineHash      string
	LatencyCycles int64
	CPUID         int64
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

// CacheSampleAttrProducer implements SampleAttrProducer to attach Contract 1
// cache attributes to OTLP samples while preserving an optional inner producer.
type CacheSampleAttrProducer struct {
	Inner SampleAttrProducer
}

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
		return appendCacheSampleAttrs(attrMgr, val, nil)
	case *CacheAttrMeta:
		if val == nil {
			return nil
		}
		return appendCacheSampleAttrs(attrMgr, *val, nil)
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

func appendCacheSampleAttrs(attrMgr *AttrTableManager, meta CacheAttrMeta, dst []int32) []int32 {
	addStr := func(k attribute.Key, val string) {
		if val == "" {
			return
		}
		dst = append(dst, attrMgr.appendStrIndex(k, val))
	}
	addInt := func(k attribute.Key, val int64) {
		dst = append(dst, attrMgr.appendIntIndex(k, val))
	}

	addStr(AttrCacheLevel, meta.Level)
	addStr(AttrCacheSnoop, meta.Snoop)
	addStr(AttrCacheOp, meta.Op)
	addInt(AttrCacheLatencyCycles, meta.LatencyCycles)
	addStr(AttrCacheLineHash, meta.LineHash)
	addInt(AttrCacheCPUID, meta.CPUID)
	return dst
}

// normalizeCacheAttrMeta bounds SampleKey cardinality by log2-bucketing latency cycles
// and keeping LineHash only for high-value contention/miss levels (HITM, L3, DRAM).
func normalizeCacheAttrMeta(m CacheAttrMeta) CacheAttrMeta {
	if m.LatencyCycles > 0 {
		m.LatencyCycles = int64(1) << (bits.Len64(uint64(m.LatencyCycles)) - 1)
	}
	if m.Snoop != "HITM" && m.Level != "L3" && m.Level != "DRAM" {
		m.LineHash = ""
	}
	return m
}
