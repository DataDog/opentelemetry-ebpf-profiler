// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager

import (
	"math"
	"math/rand/v2"
	"runtime"
	"slices"
	"testing"
	"unique"
	"unsafe"

	lru "github.com/elastic/go-freelru"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

func makeTestFrameKey(i uint32) frameCacheKey {
	return frameCacheKey{
		pid: libpf.PID(1000 + (i % 64)),
		data: [3]uint64{
			0x0100000000000003,
			0x00007f0000000000 + uint64(i)*64,
			uint64(i/16) + 0x100000,
		},
	}
}

func makeTestFrames(i uint32, count int) libpf.Frames {
	if count == 0 {
		return nil
	}
	frames := make(libpf.Frames, count)
	for j := range count {
		frames[j] = unique.Make(libpf.Frame{
			Type:            libpf.NativeFrame,
			AddressOrLineno: libpf.AddressOrLineno(uint64(i)*16 + uint64(j)),
			FunctionOffset:  uint32(j),
		})
	}
	return frames
}

func verifyRecencyRing(t *testing.T, c *compactFrameCache) {
	t.Helper()
	seen := make([]bool, c.len)
	pos := c.head
	for range c.len {
		require.Less(t, pos, c.len)
		require.False(t, seen[pos], "recency ring cycle at %d", pos)
		seen[pos] = true
		nxt := c.elements[pos].next
		require.Equal(t, pos, c.elements[nxt].prev, "broken recency backlink %d->%d", pos, nxt)
		pos = nxt
	}
	require.Equal(t, c.head, pos, "recency ring did not close at head")
}

func verifyBucketRings(t *testing.T, c *compactFrameCache) {
	t.Helper()
	seen := make([]bool, c.len)
	var total uint16
	for bIdx, startPos := range c.buckets {
		if startPos == emptyCompactBucket {
			continue
		}
		total += verifySingleBucketRing(t, c, uint16(bIdx), startPos, seen)
	}
	require.Equal(t, c.len, total)
}

func verifySingleBucketRing(t *testing.T, c *compactFrameCache, bIdx, startPos uint16, seen []bool) uint16 {
	t.Helper()
	var count uint16
	p := startPos
	for {
		require.Less(t, p, c.len)
		require.False(t, seen[p], "duplicate bucket pos %d", p)
		seen[p] = true
		count++
		require.Equal(t, bIdx, c.elements[p].bucketPos)
		nxt := c.elements[p].nextBucket
		require.Equal(t, p, c.elements[nxt].prevBucket)
		p = nxt
		if p == startPos {
			return count
		}
	}
}

func verifyCompactInvariants(t *testing.T, c *compactFrameCache) {
	t.Helper()
	require.LessOrEqual(t, c.len, c.cap)
	if c.len == 0 {
		for i, b := range c.buckets {
			require.Equal(t, emptyCompactBucket, b, "len=0 but bucket[%d]=%d", i, b)
		}
		return
	}
	verifyRecencyRing(t, c)
	verifyBucketRings(t, c)
}

func TestCompactFrameCache_LayoutAndBounds(t *testing.T) {
	var e compactFrameElement
	require.Equal(t, uintptr(56), unsafe.Sizeof(e), "compactFrameElement must stay 56 bytes")
	require.Equal(t, uintptr(0), unsafe.Offsetof(e.key))
	require.Equal(t, uintptr(32), unsafe.Offsetof(e.valPtr))
	require.Equal(t, uintptr(40), unsafe.Offsetof(e.valLen))
	require.Equal(t, uintptr(42), unsafe.Offsetof(e.nextBucket))
	require.Equal(t, uintptr(44), unsafe.Offsetof(e.prevBucket))
	require.Equal(t, uintptr(46), unsafe.Offsetof(e.bucketPos))
	require.Equal(t, uintptr(48), unsafe.Offsetof(e.next))
	require.Equal(t, uintptr(50), unsafe.Offsetof(e.prev))

	_, err := newFrameCache(0, hashFrameCacheKey)
	require.Error(t, err)
	_, err = newFrameCache(16, nil)
	require.Error(t, err)
	_, err = newCompactFrameCache(maxCompactFrameCacheCap+1, hashFrameCacheKey)
	require.Error(t, err)

	c1, err := newFrameCache(1, hashFrameCacheKey)
	require.NoError(t, err)
	_, isCompact := c1.(*compactFrameCache)
	require.True(t, isCompact)

	cMax, err := newFrameCache(maxCompactFrameCacheCap, hashFrameCacheKey)
	require.NoError(t, err)
	_, isCompact = cMax.(*compactFrameCache)
	require.True(t, isCompact)

	cBig, err := newFrameCache(maxCompactFrameCacheCap+1, hashFrameCacheKey)
	require.NoError(t, err)
	_, isFreelru := cBig.(*lru.LRU[frameCacheKey, libpf.Frames])
	require.True(t, isFreelru)

	// Oversized slice (> math.MaxUint16 frames) is safely skipped without panic.
	huge := make(libpf.Frames, math.MaxUint16+1)
	k := makeTestFrameKey(1)
	assert.False(t, c1.Add(k, huge))
	assert.Equal(t, 0, c1.Len())
	_, ok := c1.Get(k)
	assert.False(t, ok)
}

func TestCompactFrameCache_CapacityOneAndReuse(t *testing.T) {
	hashes := []func(frameCacheKey) uint32{
		hashFrameCacheKey,
		func(frameCacheKey) uint32 { return 0 },
	}
	for _, h := range hashes {
		runCapacityOneTrace(t, h)
	}
}

func runCapacityOneTrace(t *testing.T, h func(frameCacheKey) uint32) {
	t.Helper()
	base, err := lru.New[frameCacheKey, libpf.Frames](1, h)
	require.NoError(t, err)
	comp, err := newCompactFrameCache(1, h)
	require.NoError(t, err)

	for i := range uint32(10) {
		k := makeTestFrameKey(i % 3)
		v := makeTestFrames(i, int(i%3))
		assert.Equal(t, base.Add(k, v), comp.Add(k, v))
		assert.Equal(t, base.Len(), comp.Len())
		verifyCompactInvariants(t, comp)

		for j := range uint32(3) {
			probe := makeTestFrameKey(j)
			bv, bok := base.Get(probe)
			cv, cok := comp.Get(probe)
			assert.Equal(t, bok, cok)
			if bok {
				assert.True(t, slices.Equal(bv, cv))
			}
		}
	}
}

func twoBucketNonPow2Hash(k frameCacheKey) uint32 {
	// With Lemire fastModulo(h, 30) = (h * 30) >> 32:
	// h = 0 maps to bucket 0, h = 0x80000000 maps to bucket 15.
	if (k.data[1]/64)&1 == 0 {
		return 0
	}
	return 0x80000000
}

func runAdversarialTrace(
	t *testing.T,
	capacity uint32,
	hash func(frameCacheKey) uint32,
	wantDistinctBuckets int,
) {
	t.Helper()
	base, err := lru.New[frameCacheKey, libpf.Frames](capacity, hash)
	require.NoError(t, err)
	comp, err := newCompactFrameCache(capacity, hash)
	require.NoError(t, err)

	rng := rand.New(rand.NewPCG(101, 202))
	seenBuckets := make(map[uint16]struct{})
	for step := range 5000 {
		k := makeTestFrameKey(rng.Uint32N(capacity * 2))
		seenBuckets[comp.hashToBucketPos(hash(k))] = struct{}{}
		stepAdversarialOp(t, rng, base, comp, k, step)
		require.Equal(t, base.Len(), comp.Len())
		if step%100 == 0 {
			verifyCompactInvariants(t, comp)
		}
	}
	if wantDistinctBuckets > 0 {
		require.Len(t, seenBuckets, wantDistinctBuckets)
	}
	verifyCompactInvariants(t, comp)
	require.Equal(t, base.Keys(), comp.keys())
}

func stepAdversarialOp(
	t *testing.T,
	rng *rand.Rand,
	base *lru.LRU[frameCacheKey, libpf.Frames],
	comp *compactFrameCache,
	k frameCacheKey,
	step int,
) {
	t.Helper()
	if rng.Uint32N(2) == 0 {
		bv, bok := base.Get(k)
		cv, cok := comp.Get(k)
		require.Equal(t, bok, cok, "step %d Get hit mismatch", step)
		if bok {
			require.True(t, slices.Equal(bv, cv), "step %d Get value mismatch", step)
		}
		return
	}
	v := slices.Clone(makeTestFrames(uint32(step), step%4))
	require.Equal(t, base.Add(k, v), comp.Add(k, v), "step %d Add evicted mismatch", step)
}

func TestCompactFrameCache_AdversarialCollisionsAndEviction(t *testing.T) {
	cases := []struct {
		name            string
		cap             uint32
		hash            func(frameCacheKey) uint32
		distinctBuckets int
	}{
		{"SingleBucket_Pow2", 32, func(frameCacheKey) uint32 { return 7 }, 1},
		{"TwoBuckets_NonPow2", 30, twoBucketNonPow2Hash, 2},
		{"XXH3_NonPow2", 50, hashFrameCacheKey, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runAdversarialTrace(t, tc.cap, tc.hash, tc.distinctBuckets)
		})
	}
}

func TestCompactFrameCache_SliceOwnershipAndGCLifetime(t *testing.T) {
	c, err := newCompactFrameCache(64, hashFrameCacheKey)
	require.NoError(t, err)

	for i := range uint32(64) {
		raw := makeTestFrames(i, int(1+(i%3)))
		c.Add(makeTestFrameKey(i), slices.Clone(raw))
	}

	// Force multiple GC cycles to confirm typed valPtr keeps backing arrays alive.
	runtime.GC()
	runtime.GC()

	for i := range uint32(64) {
		got, ok := c.Get(makeTestFrameKey(i))
		require.True(t, ok)
		want := makeTestFrames(i, int(1+(i%3)))
		require.Len(t, got, len(want))
		require.Equal(t, len(want), cap(got))
		for j := range want {
			require.Equal(t, want[j].Value(), got[j].Value())
		}
	}

	for i := uint32(64); i < 128; i++ {
		evicted := c.Add(makeTestFrameKey(i), slices.Clone(makeTestFrames(i, 1)))
		require.True(t, evicted)
	}
	runtime.GC()
	runtime.GC()
	verifyCompactInvariants(t, c)
}

// --- Synthetic Paired Benchmarks (Deterministic, Precomputed Streams) ---

const (
	benchFrameStreamLen  = 1 << 20 // 1,048,576 ops
	benchFrameStreamMask = benchFrameStreamLen - 1
)

type frameBenchScenario struct {
	name       string
	prefill    []frameCacheKey
	prefillVal []libpf.Frames
	stream     []frameCacheKey
	streamVal  []libpf.Frames
	addOnMiss  bool
}

var (
	frameBenchScenarios []frameBenchScenario
	benchSinkFrames     libpf.Frames
)

func buildBenchUniverse(maxKeys uint32) ([]frameCacheKey, []libpf.Frames) {
	keys := make([]frameCacheKey, maxKeys)
	vals := make([]libpf.Frames, maxKeys)
	for i := range maxKeys {
		keys[i] = makeTestFrameKey(i)
		vals[i] = makeTestFrames(i, 1)
	}
	return keys, vals
}

func buildWarmStream(rng *rand.Rand, keys []frameCacheKey) []frameCacheKey {
	stream := make([]frameCacheKey, benchFrameStreamLen)
	for i := range stream {
		if rng.Uint32N(100) < 80 {
			stream[i] = keys[rng.Uint32N(256)]
		} else {
			stream[i] = keys[256+rng.Uint32N(1792)]
		}
	}
	return stream
}

func buildNearStream(rng *rand.Rand, keys []frameCacheKey) []frameCacheKey {
	stream := make([]frameCacheKey, benchFrameStreamLen)
	for i := range stream {
		stream[i] = keys[rng.Uint32N(16000)]
	}
	return stream
}

func buildChurnStream(rng *rand.Rand, keys []frameCacheKey, vals []libpf.Frames) ([]frameCacheKey, []libpf.Frames) {
	stream := make([]frameCacheKey, benchFrameStreamLen)
	streamVal := make([]libpf.Frames, benchFrameStreamLen)
	maxKeys := uint32(len(keys))
	for i := range stream {
		var idx uint32
		if rng.Uint32N(100) < 85 {
			idx = rng.Uint32N(12000)
		} else {
			idx = 12000 + rng.Uint32N(maxKeys-12000)
		}
		stream[i] = keys[idx]
		streamVal[i] = vals[idx]
	}
	return stream, streamVal
}

func getFrameBenchScenarios() []frameBenchScenario {
	if frameBenchScenarios != nil {
		return frameBenchScenarios
	}
	rng := rand.New(rand.NewPCG(42, 1337))
	keys, vals := buildBenchUniverse(32768)
	churnStream, churnVal := buildChurnStream(rng, keys, vals)

	frameBenchScenarios = []frameBenchScenario{
		{
			name:       "Synthetic_WarmRepeated",
			prefill:    keys[:DefaultFrameCacheSize],
			prefillVal: vals[:DefaultFrameCacheSize],
			stream:     buildWarmStream(rng, keys),
			addOnMiss:  false,
		},
		{
			name:       "Synthetic_NearCapacity",
			prefill:    keys[:DefaultFrameCacheSize],
			prefillVal: vals[:DefaultFrameCacheSize],
			stream:     buildNearStream(rng, keys),
			addOnMiss:  false,
		},
		{
			name:       "Synthetic_Churn",
			prefill:    keys[:DefaultFrameCacheSize],
			prefillVal: vals[:DefaultFrameCacheSize],
			stream:     churnStream,
			streamVal:  churnVal,
			addOnMiss:  true,
		},
	}
	return frameBenchScenarios
}

func verifyScenarioEquivalence(t *testing.T, sc frameBenchScenario) {
	t.Helper()
	base, err := lru.New[frameCacheKey, libpf.Frames](DefaultFrameCacheSize, hashFrameCacheKey)
	require.NoError(t, err)
	comp, err := newCompactFrameCache(DefaultFrameCacheSize, hashFrameCacheKey)
	require.NoError(t, err)

	for i, k := range sc.prefill {
		base.Add(k, sc.prefillVal[i])
		comp.Add(k, sc.prefillVal[i])
	}
	base.ResetMetrics()

	var hits, misses, evictions uint64
	for i, k := range sc.stream {
		bv, bok := base.Get(k)
		cv, cok := comp.Get(k)
		require.Equal(t, bok, cok, "%s op %d hit mismatch", sc.name, i)
		if bok {
			hits++
			require.True(t, slices.Equal(bv, cv), "%s op %d value mismatch", sc.name, i)
			continue
		}
		misses++
		if sc.addOnMiss {
			be := base.Add(k, sc.streamVal[i])
			ce := comp.Add(k, sc.streamVal[i])
			require.Equal(t, be, ce, "%s op %d evicted mismatch", sc.name, i)
			if ce {
				evictions++
			}
		}
	}

	bm := base.Metrics()
	require.Equal(t, bm.Hits, hits)
	require.Equal(t, bm.Misses, misses)
	require.Equal(t, bm.Evictions, evictions)
	require.Equal(t, base.Len(), comp.Len())
	require.Equal(t, base.Keys(), comp.keys())
	verifyCompactInvariants(t, comp)

	t.Logf("%s: Hits=%d (%.2f%%) Misses/Conversions=%d Evictions=%d",
		sc.name, hits, 100*float64(hits)/float64(hits+misses), misses, evictions)
}

func TestCompactFrameCache_FullStreamEquivalence(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 3.15M-op equivalence test in short mode")
	}
	for _, sc := range getFrameBenchScenarios() {
		verifyScenarioEquivalence(t, sc)
	}
}

func runFrameCacheBench(b *testing.B, sc frameBenchScenario, newCache func() frameCache) {
	b.Helper()
	c := newCache()
	for i, k := range sc.prefill {
		c.Add(k, sc.prefillVal[i])
	}
	stream := sc.stream
	vals := sc.streamVal
	addOnMiss := sc.addOnMiss
	var last libpf.Frames

	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		idx := i & benchFrameStreamMask
		k := stream[idx]
		if v, ok := c.Get(k); ok {
			last = v
		} else if addOnMiss {
			c.Add(k, vals[idx])
		}
	}
	b.StopTimer()
	benchSinkFrames = last
}

func BenchmarkFrameCache_Baseline_WarmRepeated(b *testing.B) {
	sc := getFrameBenchScenarios()[0]
	runFrameCacheBench(b, sc, func() frameCache {
		c, _ := lru.New[frameCacheKey, libpf.Frames](DefaultFrameCacheSize, hashFrameCacheKey)
		return c
	})
}

func BenchmarkFrameCache_Baseline_NearCapacity(b *testing.B) {
	sc := getFrameBenchScenarios()[1]
	runFrameCacheBench(b, sc, func() frameCache {
		c, _ := lru.New[frameCacheKey, libpf.Frames](DefaultFrameCacheSize, hashFrameCacheKey)
		return c
	})
}

func BenchmarkFrameCache_Baseline_Churn(b *testing.B) {
	sc := getFrameBenchScenarios()[2]
	runFrameCacheBench(b, sc, func() frameCache {
		c, _ := lru.New[frameCacheKey, libpf.Frames](DefaultFrameCacheSize, hashFrameCacheKey)
		return c
	})
}

func BenchmarkFrameCache_CompactLRU56_WarmRepeated(b *testing.B) {
	sc := getFrameBenchScenarios()[0]
	runFrameCacheBench(b, sc, func() frameCache {
		c, _ := newCompactFrameCache(DefaultFrameCacheSize, hashFrameCacheKey)
		return c
	})
}

func BenchmarkFrameCache_CompactLRU56_NearCapacity(b *testing.B) {
	sc := getFrameBenchScenarios()[1]
	runFrameCacheBench(b, sc, func() frameCache {
		c, _ := newCompactFrameCache(DefaultFrameCacheSize, hashFrameCacheKey)
		return c
	})
}

func BenchmarkFrameCache_CompactLRU56_Churn(b *testing.B) {
	sc := getFrameBenchScenarios()[2]
	runFrameCacheBench(b, sc, func() frameCache {
		c, _ := newCompactFrameCache(DefaultFrameCacheSize, hashFrameCacheKey)
		return c
	})
}
