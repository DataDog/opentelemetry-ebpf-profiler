// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package samples

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pprofile"

	"go.opentelemetry.io/ebpf-profiler/reporter/internal/orderedset"
)

func TestCacheAttrMetaCompactAndLineHashScope(t *testing.T) {
	assert.Equal(t, uintptr(16), unsafe.Sizeof(CacheAttrMeta{}))

	prod := &CacheSampleAttrProducer{}

	// HITM sample retains LineHash and log2-buckets LatencyCycles (198 -> 128).
	hitm := NewCacheAttrMeta(CacheLevelCodeDRAM, CacheSnoopCodeHITM, CacheOpCodeLoad, 198, 0x0123456789abcdef, 3)
	gotHitm, ok := prod.CollectExtraSampleMeta(nil, &TraceEventMeta{CacheMeta: &hitm}).(CacheAttrMeta)
	require.True(t, ok)
	assert.Equal(t, uint32(128), gotHitm.LatencyCycles)
	assert.Equal(t, uint64(0x0123456789abcdef), gotHitm.LineHash)
	assert.Equal(t, CacheSnoopCodeHITM, gotHitm.Snoop())
	assert.Equal(t, CacheOpCodeLoad, gotHitm.Op())
	assert.Equal(t, uint16(3), gotHitm.CPUID)

	// Non-HITM L3 and DRAM samples retain LineHash for cache-line miss grouping.
	l3Miss := NewCacheAttrMeta(CacheLevelCodeL3, CacheSnoopCodeNone, CacheOpCodeLoad, 60, 0xdeadbeefcafebabe, 5)
	gotL3, ok := prod.CollectExtraSampleMeta(nil, &TraceEventMeta{CacheMeta: &l3Miss}).(CacheAttrMeta)
	require.True(t, ok)
	assert.Equal(t, uint32(32), gotL3.LatencyCycles)
	assert.Equal(t, uint64(0xdeadbeefcafebabe), gotL3.LineHash)

	dramMiss := NewCacheAttrMeta(CacheLevelCodeDRAM, CacheSnoopCodeMiss, CacheOpCodeLoad, 240, 0xfeedface00001111, 2)
	gotDRAM, ok := prod.CollectExtraSampleMeta(nil, &TraceEventMeta{CacheMeta: &dramMiss}).(CacheAttrMeta)
	require.True(t, ok)
	assert.Equal(t, uint32(128), gotDRAM.LatencyCycles)
	assert.Equal(t, uint64(0xfeedface00001111), gotDRAM.LineHash)

	// Non-HITM L1 and L2 samples clear LineHash to bound SampleKey cardinality.
	l1Hit := NewCacheAttrMeta(CacheLevelCodeL1, CacheSnoopCodeNone, CacheOpCodeLoad, 6, 0x1111222233334444, 1)
	gotL1, ok := prod.CollectExtraSampleMeta(nil, &TraceEventMeta{CacheMeta: &l1Hit}).(CacheAttrMeta)
	require.True(t, ok)
	assert.Equal(t, uint32(4), gotL1.LatencyCycles)
	assert.Zero(t, gotL1.LineHash)

	l2Hit := NewCacheAttrMeta(CacheLevelCodeL2, CacheSnoopCodeHit, CacheOpCodeLoad, 18, 0x5555666677778888, 1)
	gotL2, ok := prod.CollectExtraSampleMeta(nil, &TraceEventMeta{CacheMeta: &l2Hit}).(CacheAttrMeta)
	require.True(t, ok)
	assert.Equal(t, uint32(16), gotL2.LatencyCycles)
	assert.Zero(t, gotL2.LineHash)

	// Direct AppendExtraSampleAttrs must match ExtraSampleAttrs output identically.
	dic := pprofile.NewProfilesDictionary()
	strSet := make(orderedset.OrderedSet[string], 16)
	mgr := NewAttrTableManager(strSet, dic.AttributeTable())

	viaSlice := prod.ExtraSampleAttrs(mgr, gotHitm)
	dst := pcommon.NewInt32Slice()
	prod.AppendExtraSampleAttrs(dst, mgr, gotHitm)
	require.Equal(t, len(viaSlice), dst.Len())
	for i, idx := range viaSlice {
		assert.Equal(t, idx, dst.At(i))
	}
}

func BenchmarkExtraSampleAttrs(b *testing.B) {
	dic := pprofile.NewProfilesDictionary()
	strSet := make(orderedset.OrderedSet[string], 64)
	mgr := NewAttrTableManager(strSet, dic.AttributeTable())
	prod := &CacheSampleAttrProducer{}

	var extraMeta any = NewCacheAttrMeta(CacheLevelCodeDRAM, CacheSnoopCodeHITM, CacheOpCodeLoad, 128, 0x0123456789abcdef, 3)
	dst := pcommon.NewInt32Slice()
	dst.EnsureCapacity(8)

	// Warm attribute table cache.
	prod.AppendExtraSampleAttrs(dst, mgr, extraMeta)

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		dst.RemoveIf(func(int32) bool { return true })
		prod.AppendExtraSampleAttrs(dst, mgr, extraMeta)
	}
}
