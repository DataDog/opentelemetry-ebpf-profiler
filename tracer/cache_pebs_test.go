// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeDataSrc(t *testing.T) {
	tests := []struct {
		name      string
		raw       uint64
		defaultOp CacheOp
		wantLvl   CacheLevel
		wantSnoop CacheSnoop
		wantOp    CacheOp
	}{
		{
			name:      "L1 load peer_shared",
			raw:       (perfMemOpLoad << perfMemOpShift) | (perfMemLvlL1 << perfMemLvlShift) | (perfMemSnoopHit << perfMemSnoopShift),
			defaultOp: CacheOpLoad,
			wantLvl:   CacheLevelL1,
			wantSnoop: CacheSnoopPeerShared,
			wantOp:    CacheOpLoad,
		},
		{
			name:      "local_dram load local coherence",
			raw:       (perfMemOpLoad << perfMemOpShift) | (perfMemLvlLocRAM << perfMemLvlShift) | (perfMemSnoopMiss << perfMemSnoopShift),
			defaultOp: CacheOpLoad,
			wantLvl:   CacheLevelLocalDRAM,
			wantSnoop: CacheSnoopLocal,
			wantOp:    CacheOpLoad,
		},
		{
			name:      "remote_dram NUMA load",
			raw:       (perfMemOpLoad << perfMemOpShift) | (perfMemLvlRemRAM1 << perfMemLvlShift) | (perfMemSnoopMiss << perfMemSnoopShift),
			defaultOp: CacheOpLoad,
			wantLvl:   CacheLevelRemoteDRAM,
			wantSnoop: CacheSnoopLocal,
			wantOp:    CacheOpLoad,
		},
		{
			name:      "remote_cache NUMA load",
			raw:       (perfMemOpLoad << perfMemOpShift) | (perfMemLvlRemCCE1 << perfMemLvlShift) | (perfMemSnoopHit << perfMemSnoopShift),
			defaultOp: CacheOpLoad,
			wantLvl:   CacheLevelRemoteCache,
			wantSnoop: CacheSnoopPeerShared,
			wantOp:    CacheOpLoad,
		},
		{
			name:      "L3 peer_modified store",
			raw:       (perfMemOpStore << perfMemOpShift) | (perfMemLvlL3 << perfMemLvlShift) | (perfMemSnoopHITM << perfMemSnoopShift),
			defaultOp: CacheOpLoad,
			wantLvl:   CacheLevelL3,
			wantSnoop: CacheSnoopPeerModified,
			wantOp:    CacheOpStore,
		},
		{
			name:      "lvlnum local RAM fallback",
			raw:       (perfMemLvlNumRAM << perfMemLvlNumShift),
			defaultOp: CacheOpLoad,
			wantLvl:   CacheLevelLocalDRAM,
			wantSnoop: CacheSnoopNone,
			wantOp:    CacheOpLoad,
		},
		{
			name:      "lvlnum remote RAM fallback",
			raw:       (perfMemLvlNumRAM << perfMemLvlNumShift) | (perfMemRemoteBit << perfMemRemoteShift),
			defaultOp: CacheOpLoad,
			wantLvl:   CacheLevelRemoteDRAM,
			wantSnoop: CacheSnoopNone,
			wantOp:    CacheOpLoad,
		},
		{
			name:      "lvlnum remote L3 fallback",
			raw:       (perfMemLvlNumL3 << perfMemLvlNumShift) | (perfMemRemoteBit << perfMemRemoteShift),
			defaultOp: CacheOpLoad,
			wantLvl:   CacheLevelRemoteCache,
			wantSnoop: CacheSnoopNone,
			wantOp:    CacheOpLoad,
		},
		{
			name:      "zero raw uses defaults",
			raw:       0,
			defaultOp: CacheOpStore,
			wantLvl:   CacheLevelUnknown,
			wantSnoop: CacheSnoopNone,
			wantOp:    CacheOpStore,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lvl, snoop, op := DecodeDataSrc(tc.raw, tc.defaultOp)
			assert.Equal(t, tc.wantLvl, lvl)
			assert.Equal(t, tc.wantSnoop, snoop)
			assert.Equal(t, tc.wantOp, op)
		})
	}
}

func TestLineHasherCacheLineGranularity(t *testing.T) {
	h := NewLineHasherWithKey(0x0706050403020100, 0x0f0e0d0c0b0a0908)

	// Same 64-byte cache line must hash identically.
	h1 := h.HashAddr(0x7fff12345600)
	h2 := h.HashAddr(0x7fff1234563f)
	assert.NotZero(t, h1)
	assert.Equal(t, h1, h2)
	assert.Len(t, FormatLineHash(h1), 16)

	// Adjacent cache line must hash differently.
	h3 := h.HashAddr(0x7fff12345640)
	assert.NotEqual(t, h1, h3)

	// Zero address produces zero hash and empty string.
	assert.Zero(t, h.HashAddr(0))
	assert.Zero(t, h.HashAddrPID(42, 0))
	assert.Empty(t, FormatLineHash(0))

	// Different PIDs with the same virtual address must hash differently.
	hp1 := h.HashAddrPID(42, 0x7fff12345600)
	hp2 := h.HashAddrPID(42, 0x7fff1234563f)
	hp3 := h.HashAddrPID(99, 0x7fff12345600)
	assert.Equal(t, hp1, hp2)
	assert.NotEqual(t, hp1, hp3)

	// CacheOpUnknown string encoding must be "UNKNOWN".
	assert.Equal(t, "unknown", CacheOpUnknown.String())
	assert.Equal(t, "unknown", CacheOp(99).String())

	// Ephemeral key generation works.
	randHasher, err := NewLineHasher()
	require.NoError(t, err)
	assert.NotEqual(t, h1, randHasher.HashAddr(0x7fff12345600))
}

func TestPEBSCorrelatorMatchExpiryAndFallback(t *testing.T) {
	hasher := NewLineHasherWithKey(1, 2)
	stats := &CacheStats{}
	corr := NewPEBSCorrelator(4, hasher, stats)

	dramRaw := uint64((perfMemOpLoad << perfMemOpShift) | (perfMemLvlLocRAM << perfMemLvlShift) | (perfMemSnoopHITM << perfMemSnoopShift))
	var fallbacks []PEBSFallback
	onFallback := func(fb PEBSFallback) { fallbacks = append(fallbacks, fb) }

	// Insert two records on CPU 1 with different IPs within 100µs.
	corr.InsertPEBS(PEBSRecord{
		KtimeNS: 1_000_000,
		IP:      0x401000,
		Addr:    0xdeadbeef00,
		DataSrc: dramRaw,
		Weight:  198,
		PID:     42,
		TID:     42,
		CPU:     1,
		Op:      CacheOpLoad,
	}, onFallback)

	// Match within 100µs window succeeds once.
	meta, ok := corr.MatchTrace(TraceMatchQuery{CPU: 1, PID: 42, TID: 42, KtimeNS: 1_050_000, LeafIP: 0x401000, Op: CacheOpLoad})
	require.True(t, ok)
	assert.Equal(t, CacheLevelLocalDRAM, meta.Level)
	assert.Equal(t, CacheSnoopPeerModified, meta.Snoop)
	assert.Equal(t, uint32(198), meta.LatencyCycles)
	assert.Equal(t, hasher.HashAddrPID(42, 0xdeadbeef00), meta.LineHash)
	assert.Equal(t, uint64(1), stats.CorrelatedHits.Load())

	// Second match for the same slot fails (already consumed).
	_, ok = corr.MatchTrace(TraceMatchQuery{CPU: 1, PID: 42, TID: 42, KtimeNS: 1_050_000, LeafIP: 0x401000, Op: CacheOpLoad})
	assert.False(t, ok)

	// Insert an unmatched batched record and advance time > 500µs to trigger fallback.
	corr.InsertPEBS(PEBSRecord{
		KtimeNS: 2_000_000,
		IP:      0x402000,
		Addr:    0xdeadbeef40,
		DataSrc: dramRaw,
		Weight:  250,
		PID:     42,
		TID:     99,
		CPU:     1,
		Op:      CacheOpLoad,
	}, onFallback)
	corr.InsertPEBS(PEBSRecord{
		KtimeNS: 2_600_000_000,
		IP:      0x403000,
		Addr:    0xdeadbeef80,
		DataSrc: dramRaw,
		Weight:  120,
		PID:     42,
		TID:     99,
		CPU:     1,
		Op:      CacheOpLoad,
	}, onFallback)

	require.Len(t, fallbacks, 1)
	assert.Equal(t, uint64(0x402000), fallbacks[0].IP)
	assert.Equal(t, uint32(250), fallbacks[0].Meta.LatencyCycles)
	assert.Equal(t, uint64(1), stats.LeafIPFallbacks.Load())
}

func TestRateControllerBackoff(t *testing.T) {
	stats := &CacheStats{}
	rc := NewRateController(RateControllerConfig{NumCPUs: 4, InitialPeriod: 10_000, MaxRatePerSec: 200, Stats: stats})

	// Under 200 samples/s over 5s (500 samples = 100/s): no backoff.
	p, backedOff := rc.Record(RateSample{CPU: 0, NowNS: 1_000_000_000, Count: 250})
	assert.False(t, backedOff)
	assert.Equal(t, uint64(10_000), p)

	p, backedOff = rc.Record(RateSample{CPU: 0, NowNS: 6_000_000_000, Count: 250})
	assert.False(t, backedOff)
	assert.Equal(t, uint64(10_000), p)

	// Over 200 samples/s over 5s on CPU 0 (1500 samples = 300/s): doubles CPU 0 period to 20,000,
	// while CPU 1 remains at 10,000 (per-CPU backoff).
	p, backedOff = rc.Record(RateSample{CPU: 0, NowNS: 11_000_000_000, Count: 1500})
	assert.True(t, backedOff)
	assert.Equal(t, uint64(20_000), p)
	assert.Equal(t, uint64(20_000), rc.CurrentPeriodForCPU(0))
	assert.Equal(t, uint64(10_000), rc.CurrentPeriodForCPU(1))
	assert.Equal(t, uint64(1), stats.BackoffEvents.Load())

	// Repeated backoff on CPU 0 caps at 1,000,000 without affecting CPU 1.
	now := uint64(16_000_000_000)
	for range 15 {
		p, _ = rc.Record(RateSample{CPU: 0, NowNS: now, Count: 2000})
		now += 5_000_000_000
	}
	assert.Equal(t, uint64(maxBackoffPeriod), rc.CurrentPeriodForCPU(0))
	assert.Equal(t, uint64(10_000), rc.CurrentPeriodForCPU(1))
}

func BenchmarkCacheCorrelatorInsertMatch(b *testing.B) {
	hasher := NewLineHasherWithKey(1, 2)
	stats := &CacheStats{}
	corr := NewPEBSCorrelator(8, hasher, stats)
	raw := uint64((perfMemOpLoad << perfMemOpShift) | (perfMemLvlLocRAM << perfMemLvlShift) | (perfMemSnoopHITM << perfMemSnoopShift))
	b.ResetTimer()
	b.ReportAllocs()
	for i := range b.N {
		ts := uint64(i) * 1000
		corr.InsertPEBS(PEBSRecord{
			KtimeNS: ts,
			IP:      0x401000,
			Addr:    0x7fff00000000 + uint64(i)*64,
			DataSrc: raw,
			Weight:  180,
			PID:     100,
			TID:     101,
			CPU:     uint32(i & 7),
			Op:      CacheOpLoad,
		}, nil)
		_, _ = corr.MatchTrace(TraceMatchQuery{CPU: uint32(i & 7), PID: 100, TID: 101, KtimeNS: ts + 500, LeafIP: 0x401000, Op: CacheOpLoad})
	}
}

func TestPEBSCorrelatorOpAndPIDMismatch(t *testing.T) {
	hasher := NewLineHasherWithKey(1, 2)
	stats := &CacheStats{}
	corr := NewPEBSCorrelator(4, hasher, stats)

	loadRaw := uint64((perfMemOpLoad << perfMemOpShift) | (perfMemLvlL3 << perfMemLvlShift))
	storeRaw := uint64((perfMemOpStore << perfMemOpShift) | (perfMemLvlL3 << perfMemLvlShift))

	corr.InsertPEBS(PEBSRecord{
		KtimeNS: 1_000_000, IP: 0x401000, Addr: 0x1000,
		DataSrc: storeRaw, Weight: 80, PID: 100, TID: 101, CPU: 0, Op: CacheOpStore,
	}, nil)

	// Load trace must NOT consume a store slot.
	_, ok := corr.MatchTrace(TraceMatchQuery{
		CPU: 0, PID: 100, TID: 101, KtimeNS: 1_010_000, LeafIP: 0x401000, Op: CacheOpLoad,
	})
	assert.False(t, ok, "load trace must not match store PEBS slot")

	// Different PID with same TID must NOT consume the slot.
	_, ok = corr.MatchTrace(TraceMatchQuery{
		CPU: 0, PID: 200, TID: 101, KtimeNS: 1_010_000, LeafIP: 0x401000, Op: CacheOpStore,
	})
	assert.False(t, ok, "different PID must not match PEBS slot")

	// Matching PID + TID + Op succeeds.
	meta, ok := corr.MatchTrace(TraceMatchQuery{
		CPU: 0, PID: 100, TID: 101, KtimeNS: 1_010_000, LeafIP: 0x401000, Op: CacheOpStore,
	})
	require.True(t, ok)
	assert.Equal(t, CacheOpStore, meta.Op)

	// Trace-first op/PID mismatch: defer a load trace for PID 100, insert store PEBS -> no match.
	_, ok = corr.MatchOrDeferTrace(TraceMatchQuery{
		CPU: 1, PID: 100, TID: 202, KtimeNS: 2_000_000, LeafIP: 0x501000, Op: CacheOpLoad,
	}, "load-payload")
	assert.False(t, ok)

	var matched []MatchedTrace
	corr.InsertPEBSWithMatch(PEBSRecord{
		KtimeNS: 2_010_000, IP: 0x501000, Addr: 0x2000,
		DataSrc: storeRaw, Weight: 60, PID: 100, TID: 202, CPU: 1, Op: CacheOpStore,
	}, func(mt MatchedTrace) { matched = append(matched, mt) }, nil)
	assert.Empty(t, matched, "store PEBS must not match deferred load trace")

	// Matching load PEBS joins with the deferred load trace.
	corr.InsertPEBSWithMatch(PEBSRecord{
		KtimeNS: 2_015_000, IP: 0x501000, Addr: 0x2040,
		DataSrc: loadRaw, Weight: 175, PID: 100, TID: 202, CPU: 1, Op: CacheOpLoad,
	}, func(mt MatchedTrace) { matched = append(matched, mt) }, nil)
	require.Len(t, matched, 1)
	assert.Equal(t, "load-payload", matched[0].Payload)
	assert.Equal(t, uint32(175), matched[0].Meta.LatencyCycles)
}

func TestPEBSCorrelatorTraceFirstNoDuplicateAndCallbacksOutsideLock(t *testing.T) {
	hasher := NewLineHasherWithKey(3, 4)
	stats := &CacheStats{}
	corr := NewPEBSCorrelator(2, hasher, stats)
	dramRaw := uint64((perfMemOpLoad << perfMemOpShift) | (perfMemLvlLocRAM << perfMemLvlShift) | (perfMemSnoopHITM << perfMemSnoopShift))

	// Trace arrives first -> deferred.
	_, ok := corr.MatchOrDeferTrace(TraceMatchQuery{
		CPU: 0, PID: 42, TID: 101, KtimeNS: 1_000_000, LeafIP: 0x401234, Op: CacheOpLoad,
	}, "deferred-trace")
	assert.False(t, ok)

	var matched []MatchedTrace
	var fallbacks []PEBSFallback
	// Re-enter correlator inside callbacks to prove ring.mu is NOT held (F-8).
	onMatched := func(mt MatchedTrace) {
		_, _ = corr.MatchTrace(TraceMatchQuery{CPU: 0, PID: 42, TID: 101, KtimeNS: 1_000_000, Op: CacheOpLoad})
		matched = append(matched, mt)
	}
	onFallback := func(fb PEBSFallback) {
		_, _ = corr.MatchTrace(TraceMatchQuery{CPU: 0, PID: 42, TID: 101, KtimeNS: 1_000_000, Op: CacheOpLoad})
		fallbacks = append(fallbacks, fb)
	}

	// PEBS arrives 20µs later -> matches deferred trace, does NOT enter fallback ring.
	corr.InsertPEBSWithMatch(PEBSRecord{
		KtimeNS: 1_020_000, IP: 0x401234, Addr: 0x7fff12345600,
		DataSrc: dramRaw, Weight: 210, PID: 42, TID: 101, CPU: 0, Op: CacheOpLoad,
	}, onMatched, onFallback)

	require.Len(t, matched, 1)
	assert.Equal(t, uint32(210), matched[0].Meta.LatencyCycles)

	// Advance time past 500µs and run ExpireStale -> must NOT emit a fallback for the matched PEBS.
	corr.ExpireStale(2_000_000_000, onFallback)
	assert.Empty(t, fallbacks, "matched PEBS must not also emit a fallback sample")
	assert.Equal(t, uint64(1), stats.CorrelatedHits.Load())
	assert.Equal(t, uint64(0), stats.LeafIPFallbacks.Load())

	// Insert an unmatched PEBS and expire via ExpireStale (outside InsertPEBS) -> 1 fallback.
	corr.InsertPEBS(PEBSRecord{
		KtimeNS: 3_000_000_000, IP: 0x409999, Addr: 0x7fff12345640,
		DataSrc: dramRaw, Weight: 150, PID: 42, TID: 102, CPU: 0, Op: CacheOpLoad,
	}, onFallback)
	corr.ExpireStale(3_600_000_000, onFallback)
	require.Len(t, fallbacks, 1)
	assert.Equal(t, uint32(150), fallbacks[0].Meta.LatencyCycles)

	// Defer an unmatched trace and expire via ExpireStale -> dropped, no fake sample.
	_, ok = corr.MatchOrDeferTrace(TraceMatchQuery{
		CPU: 0, PID: 42, TID: 103, KtimeNS: 4_000_000_000, LeafIP: 0x40aaaa, Op: CacheOpLoad,
	}, "orphan-trace")
	assert.False(t, ok)
	corr.ExpireStale(4_600_000_000, onFallback)
	assert.Equal(t, uint64(1), stats.UnmatchedTracesDropped.Load())
}

func TestRateControllerCombinedBudgetAndCommitSemantics(t *testing.T) {
	stats := &CacheStats{}
	rc := NewRateController(RateControllerConfig{
		NumCPUs:            2,
		InitialLoadPeriod:  10_000,
		InitialStorePeriod: 200_000,
		MaxRatePerSec:      200,
		Stats:              stats,
	})

	// 110/s load + 110/s store on CPU 0 over 5s = 1100 samples = 220/s > 200/s combined budget.
	_, backedOff := rc.CheckBackoff(RateSample{CPU: 0, NowNS: 1_000_000_000, Count: 550, Op: CacheOpLoad})
	assert.False(t, backedOff)
	nextPeriod, backedOff := rc.CheckBackoff(RateSample{CPU: 0, NowNS: 6_000_000_000, Count: 550, Op: CacheOpStore})
	require.True(t, backedOff, "combined load+store rate exceeding 200/s must trigger backoff")
	assert.Equal(t, uint64(400_000), nextPeriod)

	// CheckBackoff must NOT mutate period or BackoffEvents before CommitPeriod.
	assert.Equal(t, uint64(200_000), rc.CurrentPeriodForOp(0, CacheOpStore))
	assert.Equal(t, uint64(0), stats.BackoffEvents.Load())

	// CommitPeriod applies the update.
	rc.CommitPeriod(0, CacheOpStore, nextPeriod)
	assert.Equal(t, uint64(400_000), rc.CurrentPeriodForOp(0, CacheOpStore))
	assert.Equal(t, uint64(400_000), rc.EffectivePeriodForOp(CacheOpStore))
	assert.Equal(t, uint64(1), stats.BackoffEvents.Load())
}

func TestPEBSCorrelatorDelayedTraceDelivery300ms(t *testing.T) {
	hasher := NewLineHasherWithKey(7, 8)
	stats := &CacheStats{}
	corr := NewPEBSCorrelator(2, hasher, stats)
	dramRaw := uint64((perfMemOpLoad << perfMemOpShift) | (perfMemLvlLocRAM << perfMemLvlShift) | (perfMemSnoopHITM << perfMemSnoopShift))

	var fallbacks []PEBSFallback
	onFallback := func(fb PEBSFallback) { fallbacks = append(fallbacks, fb) }

	// PEBS record captured at t = 1.000s.
	const pebsTS = 1_000_000_000
	corr.InsertPEBS(PEBSRecord{
		KtimeNS: pebsTS, IP: 0x401234, Addr: 0x7fff12345600,
		DataSrc: dramRaw, Weight: 185, PID: 42, TID: 101, CPU: 0, Op: CacheOpLoad,
	}, onFallback)

	// Simulate expiry ticks up to 300ms later (eBPF trace ring poll is 250ms).
	corr.ExpireStale(pebsTS+300_000_000, onFallback)
	assert.Empty(t, fallbacks, "PEBS slot must survive 300ms trace poll delay (N-1)")

	// eBPF trace arrives 300ms later with its original ktime within 100µs of PEBS.
	meta, ok := corr.MatchTrace(TraceMatchQuery{
		CPU: 0, PID: 42, TID: 101, KtimeNS: pebsTS + 25_000, LeafIP: 0x401234, Op: CacheOpLoad,
	})
	require.True(t, ok, "delayed eBPF trace must still correlate with PEBS slot")
	assert.Equal(t, uint32(185), meta.LatencyCycles)
	assert.Equal(t, uint64(1), stats.CorrelatedHits.Load())

	// Unmatched PEBS record expires after >500ms.
	corr.InsertPEBS(PEBSRecord{
		KtimeNS: pebsTS + 400_000_000, IP: 0x409999, Addr: 0x7fff12345640,
		DataSrc: dramRaw, Weight: 130, PID: 42, TID: 102, CPU: 0, Op: CacheOpLoad,
	}, onFallback)
	corr.ExpireStale(pebsTS+1_000_000_000, onFallback)
	require.Len(t, fallbacks, 1)
	assert.Equal(t, uint32(130), fallbacks[0].Meta.LatencyCycles)
}
