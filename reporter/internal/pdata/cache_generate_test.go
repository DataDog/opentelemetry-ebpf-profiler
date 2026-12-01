// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package pdata

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

func buildContract1TestProfiles(t *testing.T) pprofile.Profiles {
	t.Helper()
	p, err := New(20, &samples.CacheSampleAttrProducer{})
	require.NoError(t, err)

	loadType := &samples.TypeMetadata{
		SampleType: "uarch_memory_load_latency", SampleUnit: "cycles", ReportValues: true,
		Period: 10000, PMUEvent: "mem-loads (ldlat=30)", PreciseIP: 3,
	}
	storeType := &samples.TypeMetadata{
		SampleType: "uarch_memory_store_samples", SampleUnit: "count", ReportValues: true,
		Period: 200000, PMUEvent: "mem-stores", PreciseIP: 3,
	}
	l1iType := &samples.TypeMetadata{
		SampleType: "uarch_icache_misses", SampleUnit: "count", ReportValues: true,
		PMUEvent: "FRONTEND_RETIRED.L1I_MISS", PreciseIP: 2,
	}
	dtlbType := &samples.TypeMetadata{
		SampleType: "uarch_dtlb_misses", SampleUnit: "count", ReportValues: true,
		PMUEvent: "MEM_INST_RETIRED.STLB_MISS_LOADS", PreciseIP: 3,
	}

	resAttrs := attribute.NewSet(samples.CacheResourceAttrs(samples.CacheResourceInfo{
		Backend:           "intel_pebs",
		PMUModel:          "icelake",
		TMAMaxLevel:       2,
		RetiringPct:       28.0,
		FEBoundPct:        18.0,
		BadSpecPct:        8.0,
		BEBoundPct:        46.0,
		HasTopdown:        true,
		MemBoundPct:       37.5,
		CoreBoundPct:      8.5,
		FetchLatencyPct:   13.0,
		FetchBandwidthPct: 5.0,
		HasTopdownL2:      true,
		AnonHugePagesPct:  4.0,
		HasTHP:            true,
	})...)

	mk := func(meta samples.CacheAttrMeta, val int64) samples.SampleToEvents {
		return samples.SampleToEvents{
			samples.SampleKey{ExtraMeta: meta, TID: 101, CPU: int64(meta.CPUID)}: {
				Timestamps: []uint64{1_000_000},
				Values:     []int64{val},
			},
		}
	}

	tree := samples.TraceEventsTree{
		samples.ResourceKey{PID: 42, APMServiceName: "reliability-go"}: {
			ResourceAttrs: resAttrs,
			Events: map[*samples.TypeMetadata]samples.SampleToEvents{
				loadType:  mk(samples.NewCacheAttrMeta(samples.CacheLevelCodeLocalDRAM, samples.CacheCoherenceCodePeerModified, samples.CacheOpCodeLoad, 198, 0x0123456789abcdef, 3), 198),
				storeType: mk(samples.NewCacheAttrMeta(samples.CacheLevelCodeRemoteCache, samples.CacheCoherenceCodeNone, samples.CacheOpCodeStore, 45, 0x0123456789abcdef, 7), 1),
				l1iType:   mk(samples.NewCacheAttrMeta(samples.CacheLevelCodeUnknown, samples.CacheCoherenceCodeNone, samples.CacheOpCodeLoad, 0, 0, 2), 1),
				dtlbType:  mk(samples.NewCacheAttrMeta(samples.CacheLevelCodeUnknown, samples.CacheCoherenceCodeNone, samples.CacheOpCodeLoad, 0, 0, 5), 1),
			},
		},
	}

	now := time.Now()
	profiles, err := p.Generate(tree, "agent", "0.1", now.Add(-time.Minute), now)
	require.NoError(t, err)
	return profiles
}

func TestGenerateCacheProfilesResourceAttrs(t *testing.T) {
	profiles := buildContract1TestProfiles(t)
	rAttrs := profiles.ResourceProfiles().At(0).Resource().Attributes()

	backend, ok := rAttrs.Get("uarch.backend")
	require.True(t, ok)
	assert.Equal(t, "intel_pebs", backend.Str())

	pmuModel, ok := rAttrs.Get("uarch.pmu_model")
	require.True(t, ok)
	assert.Equal(t, "icelake", pmuModel.Str())

	maxLevel, ok := rAttrs.Get("uarch.tma.max_level")
	require.True(t, ok)
	assert.Equal(t, int64(2), maxLevel.Int())

	beBound, ok := rAttrs.Get("uarch.tma.backend_bound_pct")
	require.True(t, ok)
	assert.InDelta(t, 46.0, beBound.Double(), 0.001)

	memBound, ok := rAttrs.Get("uarch.tma.memory_bound_pct")
	require.True(t, ok)
	assert.InDelta(t, 37.5, memBound.Double(), 0.001)

	coreBound, ok := rAttrs.Get("uarch.tma.core_bound_pct")
	require.True(t, ok)
	assert.InDelta(t, 8.5, coreBound.Double(), 0.001)

	fetchLat, ok := rAttrs.Get("uarch.tma.fetch_latency_pct")
	require.True(t, ok)
	assert.InDelta(t, 13.0, fetchLat.Double(), 0.001)

	fetchBw, ok := rAttrs.Get("uarch.tma.fetch_bandwidth_pct")
	require.True(t, ok)
	assert.InDelta(t, 5.0, fetchBw.Double(), 0.001)

	thp, ok := rAttrs.Get("memory.thp.anon_hugepages_pct")
	require.True(t, ok)
	assert.InDelta(t, 4.0, thp.Double(), 0.001)
}

func TestGenerateCacheProfilesTypesAndPeriods(t *testing.T) {
	profiles := buildContract1TestProfiles(t)
	dic := profiles.Dictionary()
	strTable := dic.StringTable()
	profs := profiles.ResourceProfiles().At(0).ScopeProfiles().At(0).Profiles()
	require.Equal(t, 4, profs.Len())

	seen := map[string]int64{}
	units := map[string]string{}
	for i := range profs.Len() {
		pr := profs.At(i)
		name := strTable.At(int(pr.SampleType().TypeStrindex()))
		seen[name] = pr.Period()
		units[name] = strTable.At(int(pr.SampleType().UnitStrindex()))
	}
	assert.Equal(t, map[string]int64{
		"uarch_memory_load_latency":  10000,
		"uarch_memory_store_samples": 200000,
		"uarch_icache_misses":        0,
		"uarch_dtlb_misses":          0,
	}, seen)
	assert.Equal(t, map[string]string{
		"uarch_memory_load_latency":  "cycles",
		"uarch_memory_store_samples": "count",
		"uarch_icache_misses":        "count",
		"uarch_dtlb_misses":          "count",
	}, units)
}

func TestGenerateCacheProfilesSampleAttrs(t *testing.T) {
	profiles := buildContract1TestProfiles(t)
	dic := profiles.Dictionary()
	strTable := dic.StringTable()
	attrTable := dic.AttributeTable()
	profs := profiles.ResourceProfiles().At(0).ScopeProfiles().At(0).Profiles()

	var got map[string]string
	for i := range profs.Len() {
		pr := profs.At(i)
		if strTable.At(int(pr.SampleType().TypeStrindex())) != "uarch_memory_load_latency" {
			continue
		}
		smp := pr.Samples().At(0)
		assert.Equal(t, int64(198), smp.Values().At(0))
		got = map[string]string{}
		for j := range smp.AttributeIndices().Len() {
			kv := attrTable.At(int(smp.AttributeIndices().At(j)))
			got[strTable.At(int(kv.KeyStrindex()))] = kv.Value().AsString()
		}
	}
	assert.Equal(t, "local_dram", got["mem.level"])
	assert.Equal(t, "peer_modified", got["mem.coherence"])
	assert.Equal(t, "load", got["mem.op"])
	assert.Equal(t, "0123456789abcdef", got["mem.line_hash"])
	assert.Equal(t, "198", got["mem.latency_cycles"])
	assert.Equal(t, "3", got["cpu.id"])
}

func TestGenerateCacheProfilesDynamicPeriodAndAttributionPrecision(t *testing.T) {
	p, err := New(20, &samples.CacheSampleAttrProducer{})
	require.NoError(t, err)

	dynamicPeriod := int64(40_000)
	dynamicPrecise := int64(2)
	loadType := &samples.TypeMetadata{
		SampleType:    "uarch_memory_load_latency",
		SampleUnit:    "cycles",
		ReportValues:  true,
		Period:        10_000,
		PeriodFunc:    func() int64 { return dynamicPeriod },
		PMUEvent:      "mem-loads (ldlat=30)",
		PreciseIP:     3,
		PreciseIPFunc: func() int64 { return dynamicPrecise },
	}
	tree := samples.TraceEventsTree{
		samples.ResourceKey{PID: 42}: {
			Events: map[*samples.TypeMetadata]samples.SampleToEvents{
				loadType: {
					samples.SampleKey{ExtraMeta: samples.NewCacheAttrMeta(samples.CacheLevelCodeLocalDRAM, samples.CacheCoherenceCodeUnset, samples.CacheOpCodeLoad, 180, 0, 0), TID: 101}: {
						Timestamps: []uint64{1_000_000},
						Values:     []int64{180},
					},
				},
			},
		},
	}

	now := time.Now()
	profiles, err := p.Generate(tree, "agent", "0.1", now.Add(-time.Minute), now)
	require.NoError(t, err)

	dic := profiles.Dictionary()
	strTable := dic.StringTable()
	attrTable := dic.AttributeTable()
	pr := profiles.ResourceProfiles().At(0).ScopeProfiles().At(0).Profiles().At(0)
	assert.Equal(t, int64(40_000), pr.Period())

	profAttrs := map[string]string{}
	for i := range pr.AttributeIndices().Len() {
		kv := attrTable.At(int(pr.AttributeIndices().At(i)))
		profAttrs[strTable.At(int(kv.KeyStrindex()))] = kv.Value().AsString()
	}
	assert.Equal(t, "mem-loads (ldlat=30)", profAttrs["uarch.pmu_event"])
	assert.Equal(t, "precise", profAttrs["uarch.attribution_precision"])

	// When precise_ip degrades below 2, uarch.attribution_precision becomes "skid".
	dynamicPrecise = 0
	profiles2, err := p.Generate(tree, "agent", "0.1", now.Add(-time.Minute), now)
	require.NoError(t, err)
	dic2 := profiles2.Dictionary()
	pr2 := profiles2.ResourceProfiles().At(0).ScopeProfiles().At(0).Profiles().At(0)
	var gotPrecision string
	for i := range pr2.AttributeIndices().Len() {
		kv := dic2.AttributeTable().At(int(pr2.AttributeIndices().At(i)))
		if dic2.StringTable().At(int(kv.KeyStrindex())) == "uarch.attribution_precision" {
			gotPrecision = kv.Value().AsString()
		}
	}
	assert.Equal(t, "skid", gotPrecision)
}
