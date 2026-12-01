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
		SampleType: "cache_load_latency", SampleUnit: "cycles", ReportValues: true,
		Period: 10000, PMUEvent: "mem-loads (ldlat=30)", PreciseIP: 3,
	}
	storeType := &samples.TypeMetadata{
		SampleType: "cache_snoop_hitm", SampleUnit: "count", ReportValues: true,
		Period: 200000, PMUEvent: "mem-stores", PreciseIP: 3,
	}
	l1iType := &samples.TypeMetadata{
		SampleType: "cache_l1i_misses", SampleUnit: "count", ReportValues: true,
		PMUEvent: "FRONTEND_RETIRED.L1I_MISS", PreciseIP: 2,
	}
	dtlbType := &samples.TypeMetadata{
		SampleType: "cache_dtlb_misses", SampleUnit: "count", ReportValues: true,
		PMUEvent: "MEM_INST_RETIRED.STLB_MISS_LOADS", PreciseIP: 3,
	}

	resAttrs := attribute.NewSet(samples.CacheResourceAttrs(samples.CacheResourceInfo{
		PMUModel: "icelake", MaxPrecise: 3,
		RetiringPct: 28.0, BEBoundPct: 46.0, FEBoundPct: 18.0, BadSpecPct: 8.0, HasTopdown: true,
		AnonHugePagesPc: 4.0, HasTHP: true,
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
				loadType:  mk(samples.NewCacheAttrMeta(samples.CacheLevelCodeDRAM, samples.CacheSnoopCodeHITM, samples.CacheOpCodeLoad, 198, 0x0123456789abcdef, 3), 198),
				storeType: mk(samples.NewCacheAttrMeta(samples.CacheLevelCodeL3, samples.CacheSnoopCodeNone, samples.CacheOpCodeStore, 45, 0x0123456789abcdef, 7), 1),
				l1iType:   mk(samples.NewCacheAttrMeta(samples.CacheLevelCodeUnknown, samples.CacheSnoopCodeNone, samples.CacheOpCodeLoad, 0, 0, 2), 1),
				dtlbType:  mk(samples.NewCacheAttrMeta(samples.CacheLevelCodeUnknown, samples.CacheSnoopCodeNone, samples.CacheOpCodeLoad, 0, 0, 5), 1),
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

	pmuModel, ok := rAttrs.Get("cache.pmu.model")
	require.True(t, ok)
	assert.Equal(t, "icelake", pmuModel.Str())

	beBound, ok := rAttrs.Get("cache.topdown.be_bound_pct")
	require.True(t, ok)
	assert.InDelta(t, 46.0, beBound.Double(), 0.001)

	thp, ok := rAttrs.Get("cache.thp.anon_hugepages_pct")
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
	for i := range profs.Len() {
		pr := profs.At(i)
		seen[strTable.At(int(pr.SampleType().TypeStrindex()))] = pr.Period()
	}
	assert.Equal(t, map[string]int64{
		"cache_load_latency": 10000,
		"cache_snoop_hitm":   200000,
		"cache_l1i_misses":   0,
		"cache_dtlb_misses":  0,
	}, seen)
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
		if strTable.At(int(pr.SampleType().TypeStrindex())) != "cache_load_latency" {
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
	assert.Equal(t, "DRAM", got["cache.level"])
	assert.Equal(t, "HITM", got["cache.snoop"])
	assert.Equal(t, "LOAD", got["cache.op"])
	assert.Equal(t, "0123456789abcdef", got["cache.line_hash"])
	assert.Equal(t, "198", got["cache.latency_cycles"])
}

func TestGenerateCacheProfilesDynamicPeriodAndPreciseIP(t *testing.T) {
	p, err := New(20, &samples.CacheSampleAttrProducer{})
	require.NoError(t, err)

	dynamicPeriod := int64(40_000)
	dynamicPrecise := int64(2)
	loadType := &samples.TypeMetadata{
		SampleType:    "cache_load_latency",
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
					samples.SampleKey{ExtraMeta: samples.NewCacheAttrMeta(samples.CacheLevelCodeDRAM, samples.CacheSnoopCodeUnset, samples.CacheOpCodeLoad, 180, 0, 0), TID: 101}: {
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

	var gotPrecise string
	for i := range pr.AttributeIndices().Len() {
		kv := attrTable.At(int(pr.AttributeIndices().At(i)))
		if strTable.At(int(kv.KeyStrindex())) == "cache.precise_ip" {
			gotPrecise = kv.Value().AsString()
		}
	}
	assert.Equal(t, "2", gotPrecise)
}
