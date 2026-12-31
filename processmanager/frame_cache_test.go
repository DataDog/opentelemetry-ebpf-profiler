// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager

import (
	"slices"
	"testing"
	"unique"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

func testCacheGet(c *frameCache, key frameCacheKey) (libpf.Frames, bool) {
	var out libpf.Frames
	if !c.AppendTo(&key, &out) {
		return nil, false
	}
	return out, true
}

func makeTestFrameKey(i uint32) frameCacheKey {
	switch i % 10 {
	case 0:
		return kernelFrameCacheKey(libpf.Address(0xffffffff81000000+uint64(i)*16), 0)
	case 1:
		return frameCacheKey{
			pid: libpf.PID(1000 + (i % 64)),
			data: [3]uint64{
				libpf.NewEbpfFrameHeader(libpf.HotSpotFrame, 1, 3, uint64(i)*8),
				0x00007f8000000000 + uint64(i/4)*4096,
				uint64(i)<<32 | 0xdeadbeef,
			},
		}
	default:
		return frameCacheKey{
			data: [3]uint64{
				libpf.NewEbpfFrameHeader(libpf.NativeFrame, 0, 2, 0x400000+uint64(i)*4),
				0xabcdef0123456789 ^ uint64(i%256)*0x9e3779b97f4a7c15,
				0,
			},
		}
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

func TestFrameCacheHashUniformity(t *testing.T) {
	const (
		nSamples = 65536
		nBuckets = 256
	)

	patterns := []struct {
		name string
		key  func(uint32) frameCacheKey
	}{
		{"seq_data0", func(i uint32) frameCacheKey {
			return frameCacheKey{data: [3]uint64{uint64(i), 0, 0}}
		}},
		{"native_pc_step4", func(i uint32) frameCacheKey {
			return frameCacheKey{data: [3]uint64{
				libpf.NewEbpfFrameHeader(libpf.NativeFrame, 0, 2, 0x400000+uint64(i)*4),
				0x123456789abcdef0,
				0,
			}}
		}},
		{"kernel_addr_step16", func(i uint32) frameCacheKey {
			return kernelFrameCacheKey(libpf.Address(0xffffffff81000000+uint64(i)*16), 0)
		}},
		{"seq_data2", func(i uint32) frameCacheKey {
			return frameCacheKey{data: [3]uint64{0, 0, uint64(i)}}
		}},
		{"seq_pid", func(i uint32) frameCacheKey {
			return frameCacheKey{pid: libpf.PID(i), data: [3]uint64{1, 2, 3}}
		}},
		{"mixed_realistic", makeTestFrameKey},
	}

	expected := float64(nSamples) / float64(nBuckets)
	const maxChi2 = 450.0

	for _, pat := range patterns {
		t.Run(pat.name, func(t *testing.T) {
			var lowCounts [nBuckets]int
			var highCounts [nBuckets]int
			for i := range uint32(nSamples) {
				k := pat.key(i)
				h := hashFrameCacheKey64(&k)
				lowCounts[h&(nBuckets-1)]++
				highCounts[h>>56]++
			}
			var chi2Low, chi2High float64
			for b := range nBuckets {
				dl := float64(lowCounts[b]) - expected
				dh := float64(highCounts[b]) - expected
				chi2Low += (dl * dl) / expected
				chi2High += (dh * dh) / expected
			}
			assert.Less(t, chi2Low, maxChi2, "low-bit distribution skewed: chi2=%.1f", chi2Low)
			assert.Less(t, chi2High, maxChi2, "high-byte tag distribution skewed: chi2=%.1f", chi2High)
		})
	}
}

func TestFrameCacheCapacitiesAndBounds(t *testing.T) {
	_, err := newFrameCache(0)
	require.Error(t, err)

	caps := []uint32{1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 100, 1000, 1024}
	for _, capSize := range caps {
		c, err := newFrameCache(capSize)
		require.NoError(t, err, "cap=%d", capSize)
		assert.Equal(t, 0, c.Len())

		for i := range capSize * 4 {
			k := makeTestFrameKey(i)
			f := makeTestFrames(i, 1+int(i%3))
			c.Add(&k, f)
			require.LessOrEqual(t, c.Len(), int(capSize), "cap=%d iter=%d", capSize, i)
		}
		if capSize < frameCacheWays {
			assert.Equal(t, int(capSize), c.Len(), "cap=%d", capSize)
		}

		lastIdx := capSize*4 - 1
		lastKey := makeTestFrameKey(lastIdx)
		want := makeTestFrames(lastIdx, 1+int(lastIdx%3))
		got, ok := testCacheGet(c, lastKey)
		require.True(t, ok, "cap=%d", capSize)
		assert.Equal(t, want, got, "cap=%d", capSize)
	}
}

func TestFrameCacheValueKindsAndTransitions(t *testing.T) {
	c, err := newFrameCache(64)
	require.NoError(t, err)

	k0 := makeTestFrameKey(1)
	k1 := makeTestFrameKey(2)
	kMulti := makeTestFrameKey(3)
	kZeroHandle := makeTestFrameKey(4)

	f1 := makeTestFrames(10, 1)
	f3 := makeTestFrames(20, 3)
	f5 := makeTestFrames(30, 5)

	c.Add(&k0, nil)
	c.Add(&k1, f1)
	c.Add(&kMulti, f3)
	c.Add(&kZeroHandle, libpf.Frames{zeroFrame})
	assert.Equal(t, 4, c.Len())
	assert.Len(t, c.multi, 2)

	got0, ok := testCacheGet(c, k0)
	require.True(t, ok)
	assert.Empty(t, got0)

	got1, ok := testCacheGet(c, k1)
	require.True(t, ok)
	assert.Equal(t, f1, got1)

	gotMulti, ok := testCacheGet(c, kMulti)
	require.True(t, ok)
	assert.Equal(t, f3, gotMulti)

	gotZeroHandle, ok := testCacheGet(c, kZeroHandle)
	require.True(t, ok)
	assert.Equal(t, libpf.Frames{zeroFrame}, gotZeroHandle)

	// Mutating caller slice must not affect cached multi-frame slice.
	f3Mut := slices.Clone(f3)
	kClone := makeTestFrameKey(5)
	c.Add(&kClone, f3Mut)
	f3Mut[0] = f1[0]
	gotClone, ok := testCacheGet(c, kClone)
	require.True(t, ok)
	assert.Equal(t, f3, gotClone)

	// Transition multi -> 1-frame must delete from c.multi without changing Len.
	prevLen := c.Len()
	c.Add(&kMulti, f1)
	assert.Equal(t, prevLen, c.Len())
	assert.Len(t, c.multi, 2)
	gotMulti, ok = testCacheGet(c, kMulti)
	require.True(t, ok)
	assert.Equal(t, f1, gotMulti)

	// Transition 1-frame -> multi -> 0-frame.
	c.Add(&kMulti, f5)
	assert.Len(t, c.multi, 3)
	gotMulti, ok = testCacheGet(c, kMulti)
	require.True(t, ok)
	assert.Equal(t, f5, gotMulti)

	c.Add(&kMulti, libpf.Frames{})
	assert.Len(t, c.multi, 2)
	gotMulti, ok = testCacheGet(c, kMulti)
	require.True(t, ok)
	assert.Empty(t, gotMulti)

	// AppendTo preserves existing prefix.
	dst := libpf.Frames{f1[0]}
	require.True(t, c.AppendTo(&kClone, &dst))
	assert.Equal(t, append(libpf.Frames{f1[0]}, f3...), dst)

	// Miss leaves dst unmodified.
	kMiss := makeTestFrameKey(99999)
	require.False(t, c.AppendTo(&kMiss, &dst))
	assert.Len(t, dst, 1+len(f3))
}

func TestFrameCacheMultiMapCleanedOnEviction(t *testing.T) {
	c, err := newFrameCache(8)
	require.NoError(t, err)

	for i := range uint32(64) {
		k := makeTestFrameKey(i)
		c.Add(&k, makeTestFrames(i, 3))
	}
	assert.Equal(t, 8, c.Len())
	assert.Len(t, c.multi, 8)

	for i := uint32(64); i < 128; i++ {
		k := makeTestFrameKey(i)
		c.Add(&k, makeTestFrames(i, 1))
	}
	assert.Equal(t, 8, c.Len())
	assert.Empty(t, c.multi)
}

func TestFrameCachePIDIsolationAndTagCollisions(t *testing.T) {
	c, err := newFrameCache(8)
	require.NoError(t, err)

	base := frameCacheKey{pid: 1, data: [3]uint64{10, 20, 30}}
	otherPID := frameCacheKey{pid: 2, data: [3]uint64{10, 20, 30}}
	zeroPID := frameCacheKey{pid: 0, data: [3]uint64{10, 20, 30}}

	fBase := makeTestFrames(1, 1)
	fOther := makeTestFrames(2, 1)
	fZero := makeTestFrames(3, 1)

	c.Add(&base, fBase)
	c.Add(&otherPID, fOther)
	c.Add(&zeroPID, fZero)

	got, ok := testCacheGet(c, base)
	require.True(t, ok)
	assert.Equal(t, fBase, got)

	got, ok = testCacheGet(c, otherPID)
	require.True(t, ok)
	assert.Equal(t, fOther, got)

	got, ok = testCacheGet(c, zeroPID)
	require.True(t, ok)
	assert.Equal(t, fZero, got)

	// Verify two distinct keys sharing the same 8-bit tag coexist in set 0.
	kA := frameCacheKey{data: [3]uint64{1, 0, 0}}
	tagA := frameCacheTag(hashFrameCacheKey64(&kA))
	var kB frameCacheKey
	for i := uint64(2); i < 10000; i++ {
		cand := frameCacheKey{data: [3]uint64{i, 0, 0}}
		if frameCacheTag(hashFrameCacheKey64(&cand)) == tagA {
			kB = cand
			break
		}
	}
	require.NotZero(t, kB.data[0], "failed to find tag collision")

	c2, err := newFrameCache(8)
	require.NoError(t, err)
	fA := makeTestFrames(100, 1)
	fB := makeTestFrames(200, 2)
	c2.Add(&kA, fA)
	c2.Add(&kB, fB)

	gotA, ok := testCacheGet(c2, kA)
	require.True(t, ok)
	assert.Equal(t, fA, gotA)
	gotB, ok := testCacheGet(c2, kB)
	require.True(t, ok)
	assert.Equal(t, fB, gotB)
}

func TestFrameCacheSRRIPScanResistance(t *testing.T) {
	c, err := newFrameCache(8)
	require.NoError(t, err)

	hotKeys := make([]frameCacheKey, 4)
	for i := range hotKeys {
		hotKeys[i] = makeTestFrameKey(uint32(i))
		f := makeTestFrames(uint32(i), 1)
		c.Add(&hotKeys[i], f)
		var dst libpf.Frames
		require.True(t, c.AppendTo(&hotKeys[i], &dst))
	}

	// Phase 1: 12 cold misses (1.5x capacity) with zero hot re-references.
	for i := uint32(100); i < 112; i++ {
		k := makeTestFrameKey(i)
		c.Add(&k, makeTestFrames(i, 1))
	}
	for i := range hotKeys {
		var dst libpf.Frames
		assert.True(t, c.AppendTo(&hotKeys[i], &dst), "hot key %d evicted by 1.5x cold burst", i)
	}

	// Phase 2: 100 cold misses interleaved with periodic hot hits every 8 misses.
	for i := uint32(200); i < 300; i++ {
		k := makeTestFrameKey(i)
		c.Add(&k, makeTestFrames(i, 1))
		if i%8 == 0 {
			for j := range hotKeys {
				var dst libpf.Frames
				require.True(t, c.AppendTo(&hotKeys[j], &dst))
			}
		}
	}
	for i := range hotKeys {
		var dst libpf.Frames
		assert.True(t, c.AppendTo(&hotKeys[i], &dst), "hot key %d evicted during sustained scan", i)
	}
}

func TestFrameCacheZeroAllocsSingleFrame(t *testing.T) {
	c, err := newFrameCache(1024)
	require.NoError(t, err)

	k := makeTestFrameKey(42)
	f := makeTestFrames(42, 1)
	dst := make(libpf.Frames, 0, 8)

	assert.Zero(t, testing.AllocsPerRun(1000, func() {
		c.Add(&k, f)
	}), "1-frame Add must not allocate")

	assert.Zero(t, testing.AllocsPerRun(1000, func() {
		c.Add(&k, libpf.Frames{f[0]})
	}), "1-frame literal Add must not allocate")

	assert.Zero(t, testing.AllocsPerRun(1000, func() {
		dst = dst[:0]
		c.AppendTo(&k, &dst)
	}), "AppendTo hit must not allocate")

	kMiss := makeTestFrameKey(9999)
	assert.Zero(t, testing.AllocsPerRun(1000, func() {
		dst = dst[:0]
		c.AppendTo(&kMiss, &dst)
	}), "AppendTo miss must not allocate")
}
