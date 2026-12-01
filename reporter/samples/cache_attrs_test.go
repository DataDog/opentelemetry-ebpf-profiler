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

	// peer_modified sample retains LineHash and log2-buckets LatencyCycles (198 -> 128).
	hitm := NewCacheAttrMeta(CacheLevelCodeLocalDRAM, CacheCoherenceCodePeerModified, CacheOpCodeLoad, 198, 0x0123456789abcdef, 3)
	gotHitm, ok := prod.CollectExtraSampleMeta(nil, &TraceEventMeta{CacheMeta: &hitm}).(CacheAttrMeta)
	require.True(t, ok)
	assert.Equal(t, uint32(128), gotHitm.LatencyCycles)
	assert.Equal(t, uint64(0x0123456789abcdef), gotHitm.LineHash)
	assert.Equal(t, CacheCoherenceCodePeerModified, gotHitm.Coherence())
	assert.Equal(t, CacheOpCodeLoad, gotHitm.Op())
	assert.Equal(t, uint16(3), gotHitm.CPUID)

	// Non-peer_modified L3, local_dram, remote_cache, remote_dram, and store samples retain LineHash.
	for _, tc := range []struct {
		name string
		meta CacheAttrMeta
	}{
		{"L3", NewCacheAttrMeta(CacheLevelCodeL3, CacheCoherenceCodeNone, CacheOpCodeLoad, 60, 0xdeadbeefcafebabe, 5)},
		{"local_dram", NewCacheAttrMeta(CacheLevelCodeLocalDRAM, CacheCoherenceCodeLocal, CacheOpCodeLoad, 240, 0xfeedface00001111, 2)},
		{"remote_cache", NewCacheAttrMeta(CacheLevelCodeRemoteCache, CacheCoherenceCodePeerShared, CacheOpCodeLoad, 150, 0xaaaa1111bbbb2222, 4)},
		{"remote_dram", NewCacheAttrMeta(CacheLevelCodeRemoteDRAM, CacheCoherenceCodeLocal, CacheOpCodeLoad, 320, 0xcccc3333dddd4444, 6)},
		{"store_L1", NewCacheAttrMeta(CacheLevelCodeL1, CacheCoherenceCodeNone, CacheOpCodeStore, 10, 0xeeee5555ffff6666, 7)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := prod.CollectExtraSampleMeta(nil, &TraceEventMeta{CacheMeta: &tc.meta}).(CacheAttrMeta)
			require.True(t, ok)
			assert.Equal(t, tc.meta.LineHash, got.LineHash)
		})
	}

	// Non-peer_modified L1 and L2 load samples clear LineHash to bound SampleKey cardinality.
	l1Hit := NewCacheAttrMeta(CacheLevelCodeL1, CacheCoherenceCodeNone, CacheOpCodeLoad, 6, 0x1111222233334444, 1)
	gotL1, ok := prod.CollectExtraSampleMeta(nil, &TraceEventMeta{CacheMeta: &l1Hit}).(CacheAttrMeta)
	require.True(t, ok)
	assert.Equal(t, uint32(4), gotL1.LatencyCycles)
	assert.Zero(t, gotL1.LineHash)

	l2Hit := NewCacheAttrMeta(CacheLevelCodeL2, CacheCoherenceCodePeerShared, CacheOpCodeLoad, 18, 0x5555666677778888, 1)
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

func TestAttributionPrecision(t *testing.T) {
	assert.Equal(t, AttributionPrecisionPrecise, AttributionPrecision(3))
	assert.Equal(t, AttributionPrecisionPrecise, AttributionPrecision(2))
	assert.Equal(t, AttributionPrecisionSkid, AttributionPrecision(1))
	assert.Equal(t, AttributionPrecisionSkid, AttributionPrecision(0))
}

func BenchmarkExtraSampleAttrs(b *testing.B) {
	dic := pprofile.NewProfilesDictionary()
	strSet := make(orderedset.OrderedSet[string], 64)
	mgr := NewAttrTableManager(strSet, dic.AttributeTable())
	prod := &CacheSampleAttrProducer{}

	var extraMeta any = NewCacheAttrMeta(CacheLevelCodeLocalDRAM, CacheCoherenceCodePeerModified, CacheOpCodeLoad, 128, 0x0123456789abcdef, 3)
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
