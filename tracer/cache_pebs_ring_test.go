// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"context"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/elastic/go-perf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

func encodeTestPEBSSample(
	ip uint64, pid, tid uint32, ts, addr uint64, cpu uint32,
	callchain []uint64, weight, dataSrc uint64,
) []byte {
	payloadLen := pebsMinSamplePayload + len(callchain)*8
	total := perfRecordHeaderSize + payloadLen
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], perfRecordTypeSample)
	binary.LittleEndian.PutUint16(buf[4:6], 0)
	binary.LittleEndian.PutUint16(buf[6:8], uint16(total))

	off := perfRecordHeaderSize
	binary.LittleEndian.PutUint64(buf[off:off+8], ip)
	binary.LittleEndian.PutUint32(buf[off+8:off+12], pid)
	binary.LittleEndian.PutUint32(buf[off+12:off+16], tid)
	binary.LittleEndian.PutUint64(buf[off+16:off+24], ts)
	binary.LittleEndian.PutUint64(buf[off+24:off+32], addr)
	binary.LittleEndian.PutUint32(buf[off+32:off+36], cpu)
	binary.LittleEndian.PutUint32(buf[off+36:off+40], 0)
	binary.LittleEndian.PutUint64(buf[off+40:off+48], uint64(len(callchain)))
	off += 48
	for _, frame := range callchain {
		binary.LittleEndian.PutUint64(buf[off:off+8], frame)
		off += 8
	}
	binary.LittleEndian.PutUint64(buf[off:off+8], weight)
	binary.LittleEndian.PutUint64(buf[off+8:off+16], dataSrc)
	return buf
}

func encodeTestLostRecord(id, lost uint64) []byte {
	total := perfRecordHeaderSize + pebsMinLostPayload
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], perfRecordTypeLost)
	binary.LittleEndian.PutUint16(buf[6:8], uint16(total))
	binary.LittleEndian.PutUint64(buf[8:16], id)
	binary.LittleEndian.PutUint64(buf[16:24], lost)
	return buf
}

func encodeTestLostSamplesRecord(lost uint64) []byte {
	total := perfRecordHeaderSize + pebsMinLostSamplesPayload
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], perfRecordTypeLostSamples)
	binary.LittleEndian.PutUint16(buf[6:8], uint16(total))
	binary.LittleEndian.PutUint64(buf[8:16], lost)
	return buf
}

func encodeTestThrottleRecord(recType uint32, ts, id, streamID uint64) []byte {
	total := perfRecordHeaderSize + pebsMinThrottlePayload
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], recType)
	binary.LittleEndian.PutUint16(buf[6:8], uint16(total))
	binary.LittleEndian.PutUint64(buf[8:16], ts)
	binary.LittleEndian.PutUint64(buf[16:24], id)
	binary.LittleEndian.PutUint64(buf[24:32], streamID)
	return buf
}

func writeToSyntheticRing(meta *unix.PerfEventMmapPage, data []byte, rec []byte) {
	head := atomic.LoadUint64(&meta.Data_head)
	mask := uint64(len(data) - 1)
	for i, b := range rec {
		data[(head+uint64(i))&mask] = b
	}
	atomic.StoreUint64(&meta.Data_head, head+uint64(len(rec)))
}

func TestDecodePEBSSamplePayloadAndBounds(t *testing.T) {
	dramHitmRaw := uint64((perfMemOpLoad << perfMemOpShift) | (perfMemLvlLocRAM << perfMemLvlShift) | (perfMemSnoopHITM << perfMemSnoopShift))
	raw := encodeTestPEBSSample(
		0x401234, 42, 101, 9_876_543_210, 0x7fff12345600, 7,
		[]uint64{0xffffffff81000001, 0x401234, 0x401100}, 215, dramHitmRaw,
	)

	rec, ok := decodePEBSSamplePayload(raw[perfRecordHeaderSize:], CacheOpLoad)
	require.True(t, ok)
	assert.Equal(t, uint64(0x401234), rec.IP)
	assert.Equal(t, uint32(42), rec.PID)
	assert.Equal(t, uint32(101), rec.TID)
	assert.Equal(t, uint64(9_876_543_210), rec.KtimeNS)
	assert.Equal(t, uint64(0x7fff12345600), rec.Addr)
	assert.Equal(t, uint32(7), rec.CPU)
	assert.Equal(t, uint64(215), rec.Weight)
	assert.Equal(t, dramHitmRaw, rec.DataSrc)
	assert.Equal(t, CacheOpLoad, rec.Op)

	// Truncated payload must fail cleanly.
	_, ok = decodePEBSSamplePayload(raw[perfRecordHeaderSize:perfRecordHeaderSize+32], CacheOpLoad)
	assert.False(t, ok)

	// Overflow callchain count must fail cleanly without panic or huge alloc.
	bad := append([]byte(nil), raw[perfRecordHeaderSize:]...)
	binary.LittleEndian.PutUint64(bad[40:48], ^uint64(0))
	_, ok = decodePEBSSamplePayload(bad, CacheOpLoad)
	assert.False(t, ok)
}

func TestDrainPEBSMmapRingWrapThrottleLostAndZeroAlloc(t *testing.T) {
	cp, err := NewCacheProfiler(4)
	require.NoError(t, err)

	var updatedPeriods []uint64
	const ringSize = 256 // power of 2 small enough to force wrap-around
	meta := &unix.PerfEventMmapPage{}
	data := make([]byte, ringSize)
	ring := &pebsMmapRing{
		meta: meta,
		data: data,
		mask: ringSize - 1,
		spec: pebsReaderSpec{
			cpu:  1,
			op:   CacheOpLoad,
			rate: cp.rate,
			updatePeriod: func(p uint64) error {
				updatedPeriods = append(updatedPeriods, p)
				return nil
			},
		},
	}
	scratch := make([]byte, pebsDefaultScratchSize)
	batch := make([]decodedPEBSRecord, 0, pebsDefaultBatchCap)

	// Pre-advance head/tail near end of ring to force wrap-around on the sample record.
	atomic.StoreUint64(&meta.Data_head, ringSize-24)
	atomic.StoreUint64(&meta.Data_tail, ringSize-24)

	dramRaw := uint64((perfMemOpLoad << perfMemOpShift) | (perfMemLvlLocRAM << perfMemLvlShift) | (perfMemSnoopHITM << perfMemSnoopShift))
	sampleBytes := encodeTestPEBSSample(0x401234, 42, 101, 1_000_000_000, 0x7fff00001000, 1, []uint64{0x1, 0x2, 0x3, 0x4}, 190, dramRaw)
	lostBytes := encodeTestLostRecord(1, 5)
	lostSamplesBytes := encodeTestLostSamplesRecord(7)
	throttleBytes := encodeTestThrottleRecord(perfRecordTypeThrottle, 2_000_000_000, 1, 1)
	unthrottleBytes := encodeTestThrottleRecord(perfRecordTypeUnthrottle, 2_000_100_000, 1, 1)

	writeToSyntheticRing(meta, data, sampleBytes)
	writeToSyntheticRing(meta, data, lostBytes)
	writeToSyntheticRing(meta, data, lostSamplesBytes)
	writeToSyntheticRing(meta, data, throttleBytes)
	writeToSyntheticRing(meta, data, unthrottleBytes)

	drainPEBSMmapRing(ring, &scratch, &batch, cp.stats, cp.dispatchDecodedPEBSRecord)

	assert.Equal(t, atomic.LoadUint64(&meta.Data_head), atomic.LoadUint64(&meta.Data_tail))
	assert.Equal(t, uint64(1), cp.stats.PMIsReceived.Load())
	assert.Equal(t, uint64(5), cp.stats.MmapLostRecords.Load())
	assert.Equal(t, uint64(7), cp.stats.HardwareLostSamples.Load())
	assert.Equal(t, uint64(0), cp.stats.DecoderDiscards.Load())
	assert.Equal(t, uint64(1), cp.stats.ThrottleEvents.Load())
	assert.Equal(t, []uint64{2 * cacheMemLoadsPeriod}, updatedPeriods)
	assert.Equal(t, uint64(2*cacheMemLoadsPeriod), cp.rate.CurrentPeriodForOp(1, CacheOpLoad))

	// Steady-state sample drain must allocate 0 bytes/op (including wrapped records + callchain).
	allocs := testing.AllocsPerRun(200, func() {
		writeToSyntheticRing(meta, data, sampleBytes)
		drainPEBSMmapRing(ring, &scratch, &batch, cp.stats, cp.dispatchDecodedPEBSRecord)
	})
	assert.Zero(t, allocs, "steady-state PEBS mmap ring drain must perform 0 heap allocations")

	// Corrupt record size (< header) must reset tail to head cleanly and increment DecoderDiscards.
	corrupt := make([]byte, 16)
	binary.LittleEndian.PutUint32(corrupt[0:4], perfRecordTypeSample)
	binary.LittleEndian.PutUint16(corrupt[6:8], 4) // invalid size < 8
	writeToSyntheticRing(meta, data, corrupt)
	drainPEBSMmapRing(ring, &scratch, &batch, cp.stats, cp.dispatchDecodedPEBSRecord)
	assert.Equal(t, atomic.LoadUint64(&meta.Data_head), atomic.LoadUint64(&meta.Data_tail))
	assert.Equal(t, uint64(1), cp.stats.DecoderDiscards.Load())
}

func TestPEBSRingPollerWakeAndClose(t *testing.T) {
	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)

	poller, err := newPEBSRingPoller(nil, cachePEBSMmapPages)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		poller.run(ctx, cp)
	}()

	// Let epoll_wait enter kernel sleep, then cancel context -> must wake promptly (< 500ms).
	time.Sleep(15 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("pebsRingPoller.run did not exit promptly after context cancellation")
	}

	// Idempotent close & wake after close must not race or panic.
	poller.wake()
	poller.close()
}

func TestRateControllerThrottleBackoffRateLimitedAnd19HzBudget(t *testing.T) {
	// Verify 19 Hz combined cache budget constants: 19 - (2 + 2) = 15 >= 10.
	assert.Equal(t, uint64(19), uint64(defaultMaxPMIRatePerSec))
	assert.Equal(t, uint64(10), uint64(cacheMinPEBSBudgetHz))
	assert.Equal(t, uint64(2), uint64(cacheL1IFreqHz))
	assert.Equal(t, uint64(2), uint64(cacheDTLBFreqHz))
	pebsBudget := uint64(max(int64(defaultMaxPMIRatePerSec)-int64(cacheL1IFreqHz+cacheDTLBFreqHz), cacheMinPEBSBudgetHz))
	assert.Equal(t, uint64(15), pebsBudget)
	assert.Equal(t, uint64(2_000_000), uint64(cacheMemLoadsPeriod))
	assert.Equal(t, uint64(20_000_000), uint64(cacheMemStoresPeriod))
	assert.Equal(t, 8, cachePEBSWakeupEvents)
	assert.Equal(t, 16, cachePEBSMmapPages)

	cp, err := NewCacheProfiler(4)
	require.NoError(t, err)
	var clockNS uint64
	cp.clock = func() uint64 { return clockNS }

	var updates []uint64
	spec := pebsReaderSpec{
		cpu:  2,
		op:   CacheOpLoad,
		rate: cp.rate,
		updatePeriod: func(p uint64) error {
			updates = append(updates, p)
			return nil
		},
	}

	// First throttle at t=1.0s triggers immediate doubling (2M -> 4M).
	clockNS = 1_000_000_000
	cp.handlePEBSRecord(&perf.ThrottleRecord{Time: clockNS}, spec)
	require.Equal(t, []uint64{4_000_000}, updates)
	assert.Equal(t, uint64(4_000_000), cp.rate.CurrentPeriodForOp(2, CacheOpLoad))
	assert.Equal(t, uint64(1), cp.stats.ThrottleEvents.Load())
	assert.Equal(t, uint64(1), cp.stats.BackoffEvents.Load())

	// Second throttle 200ms later (within 1s windowNS) must be counted but rate-limited (no double-backoff).
	clockNS = 1_200_000_000
	cp.handlePEBSRecord(&perf.ThrottleRecord{Time: clockNS}, spec)
	assert.Equal(t, []uint64{4_000_000}, updates)
	assert.Equal(t, uint64(2), cp.stats.ThrottleEvents.Load())
	assert.Equal(t, uint64(1), cp.stats.BackoffEvents.Load())

	// Third throttle >= 1s later triggers next doubling (4M -> 8M).
	clockNS = 2_100_000_000
	cp.handlePEBSRecord(&perf.ThrottleRecord{Time: clockNS}, spec)
	require.Equal(t, []uint64{4_000_000, 8_000_000}, updates)
	assert.Equal(t, uint64(8_000_000), cp.rate.CurrentPeriodForOp(2, CacheOpLoad))
	assert.Equal(t, uint64(3), cp.stats.ThrottleEvents.Load())
	assert.Equal(t, uint64(2), cp.stats.BackoffEvents.Load())

	// Failed UpdatePeriod ioctl must NOT mutate period or BackoffEvents.
	failSpec := pebsReaderSpec{
		cpu:  3,
		op:   CacheOpStore,
		rate: cp.rate,
		updatePeriod: func(uint64) error {
			return unix.EINVAL
		},
	}
	cp.handlePEBSRecord(&perf.ThrottleRecord{Time: 3_000_000_000}, failSpec)
	assert.Equal(t, uint64(cacheMemStoresPeriod), cp.rate.CurrentPeriodForOp(3, CacheOpStore))
	assert.Equal(t, uint64(2), cp.stats.BackoffEvents.Load())
}

func TestTopdownRoundingSkipsUnchangedPublish(t *testing.T) {
	assert.Equal(t, 5*time.Second, cacheTopdownPollPeriod)

	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)

	// Initial valid snapshot publishes and bumps attrGen.
	changed := cp.updateTopdownSnapshot(TopdownSnapshot{
		RetiringPct: 28.04, BEBoundPct: 46.12, FEBoundPct: 17.81, BadSpecPct: 8.03, Valid: true,
	})
	require.True(t, changed)
	_, gen1 := cp.ResourceAttrsWithGenForPID(0)
	td := cp.Topdown()
	assert.InDelta(t, 28.0, td.RetiringPct, 1e-9)
	assert.InDelta(t, 46.1, td.BEBoundPct, 1e-9)
	assert.InDelta(t, 17.8, td.FEBoundPct, 1e-9)
	assert.InDelta(t, 8.0, td.BadSpecPct, 1e-9)

	// Sub-0.1% jitter rounds to identical snapshot -> must NOT bump attrGen.
	changed = cp.updateTopdownSnapshot(TopdownSnapshot{
		RetiringPct: 28.01, BEBoundPct: 46.14, FEBoundPct: 17.78, BadSpecPct: 8.04, Valid: true,
	})
	assert.False(t, changed)
	_, gen2 := cp.ResourceAttrsWithGenForPID(0)
	assert.Equal(t, gen1, gen2)

	// Material >=0.1% shift publishes and bumps attrGen.
	changed = cp.updateTopdownSnapshot(TopdownSnapshot{
		RetiringPct: 28.2, BEBoundPct: 46.1, FEBoundPct: 17.7, BadSpecPct: 8.0, Valid: true,
	})
	assert.True(t, changed)
	_, gen3 := cp.ResourceAttrsWithGenForPID(0)
	assert.Greater(t, gen3, gen2)
}


func TestRateControllerSaturatedStreamAndInterleavedThrottles(t *testing.T) {
	stats := &CacheStats{}
	rc := NewRateController(RateControllerConfig{
		NumCPUs:            2,
		InitialLoadPeriod:  2_000_000,
		InitialStorePeriod: 20_000_000,
		MaxRatePerSec:      15,
		Stats:              stats,
	})

	// 1. Interleaved load/store throttle events must NOT clear the combined 1s rate window.
	// Start rate window at t=1.0s with 10 load samples.
	_, _, backedOff := rc.CheckBackoffTarget(RateSample{CPU: 0, NowNS: 1_000_000_000, Count: 10, Op: CacheOpLoad}, true)
	require.False(t, backedOff)

	// Interleaved throttle on load at t=1.3s and store at t=1.6s.
	op, nextP, ok := rc.CheckThrottleBackoffTarget(0, CacheOpLoad, 1_300_000_000, true)
	require.True(t, ok)
	assert.Equal(t, CacheOpLoad, op)
	assert.Equal(t, uint64(4_000_000), nextP)
	rc.CommitPeriod(0, op, nextP)

	op, nextP, ok = rc.CheckThrottleBackoffTarget(0, CacheOpStore, 1_600_000_000, true)
	require.True(t, ok)
	assert.Equal(t, CacheOpStore, op)
	assert.Equal(t, uint64(40_000_000), nextP)
	rc.CommitPeriod(0, op, nextP)

	// At t=2.0s, 10 more load samples close the 1s window: combined count=20 > 15 Hz must still trigger backoff.
	op, nextP, ok = rc.CheckBackoffTarget(RateSample{CPU: 0, NowNS: 2_000_000_000, Count: 10, Op: CacheOpLoad}, true)
	require.True(t, ok, "interleaved throttles must not clear combined rate-measurement window")
	assert.Equal(t, CacheOpLoad, op)
	assert.Equal(t, uint64(8_000_000), nextP)
	rc.CommitPeriod(0, op, nextP)

	// 2. When triggering stream (Load) is saturated at maxBackoffPeriod, rate backoff must
	// fall back to backing off the peer PEBS stream (Store) via peerUpdatePeriod.
	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)
	cp.rate.SetMaxRatePerSec(15)
	cp.rate.CommitPeriod(1, CacheOpLoad, maxBackoffPeriod)

	var loadUpdates, storeUpdates []uint64
	loadSpec := pebsReaderSpec{
		cpu:  1,
		op:   CacheOpLoad,
		rate: cp.rate,
		updatePeriod: func(p uint64) error {
			loadUpdates = append(loadUpdates, p)
			return nil
		},
		peerUpdatePeriod: func(p uint64) error {
			storeUpdates = append(storeUpdates, p)
			return nil
		},
	}

	// Window starts at t=10s (10 samples) and closes at t=11s (10 samples -> 20/s > 15/s).
	cp.applyRateBackoff(RateSample{CPU: 1, NowNS: 10_000_000_000, Count: 10, Op: CacheOpLoad}, loadSpec)
	cp.applyRateBackoff(RateSample{CPU: 1, NowNS: 11_000_000_000, Count: 10, Op: CacheOpLoad}, loadSpec)

	assert.Empty(t, loadUpdates, "saturated load stream should not be updated past maxBackoffPeriod")
	require.Equal(t, []uint64{2 * cacheMemStoresPeriod}, storeUpdates, "peer store stream must be backed off when load is saturated")
	assert.Equal(t, uint64(2*cacheMemStoresPeriod), cp.rate.CurrentPeriodForOp(1, CacheOpStore))

	// 3. Throttle on saturated Load stream also falls back to peer Store stream.
	cp.handlePEBSThrottle(12_000_000_000, loadSpec)
	require.Equal(t, []uint64{2 * cacheMemStoresPeriod, 4 * cacheMemStoresPeriod}, storeUpdates)
	assert.Equal(t, uint64(4*cacheMemStoresPeriod), cp.rate.CurrentPeriodForOp(1, CacheOpStore))
}

func TestPEBSRingMultiRingDeliveryAndDataTailBeforeCallback(t *testing.T) {
	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)

	const ringSize = 4096
	var metas [3]unix.PerfEventMmapPage
	var datas [3][]byte
	for i := range datas {
		datas[i] = make([]byte, ringSize)
	}

	// Simulate pmTraceMu contention inside the first callback: block until test checks all Data_tail values.
	callbackEntered := make(chan struct{})
	releaseCallback := make(chan struct{})
	var delivered atomic.Int64
	var firstCallback atomic.Bool

	onMatched := func(mt MatchedTrace) {
		if firstCallback.CompareAndSwap(false, true) {
			// All 3 rings must ALREADY have Data_tail == Data_head before this callback runs.
			for i := range metas {
				assert.Equal(t, atomic.LoadUint64(&metas[i].Data_head), atomic.LoadUint64(&metas[i].Data_tail),
					"ring %d Data_tail must be published before reporting callbacks execute", i)
			}
			close(callbackEntered)
			<-releaseCallback
		}
		delivered.Add(1)
	}

	rings := []pebsMmapRing{
		{meta: &metas[0], data: datas[0], mask: ringSize - 1, spec: pebsReaderSpec{cpu: 0, op: CacheOpLoad, rate: cp.rate, onMatched: onMatched}},
		{meta: &metas[1], data: datas[1], mask: ringSize - 1, spec: pebsReaderSpec{cpu: 0, op: CacheOpStore, rate: cp.rate, onMatched: onMatched}},
		{meta: &metas[2], data: datas[2], mask: ringSize - 1, spec: pebsReaderSpec{cpu: 1, op: CacheOpLoad, rate: cp.rate, onMatched: onMatched}},
	}

	// Pre-register deferred eBPF traces so every PEBS sample triggers onMatched.
	loadRaw := uint64((perfMemOpLoad << perfMemOpShift) | (perfMemLvlLocRAM << perfMemLvlShift) | (perfMemSnoopHITM << perfMemSnoopShift))
	storeRaw := uint64((perfMemOpStore << perfMemOpShift) | (perfMemLvlL3 << perfMemLvlShift))

	type sampleCfg struct {
		ringIdx int
		cpu     uint32
		op      CacheOp
		ts      uint64
		dataSrc uint64
	}
	cfgs := []sampleCfg{
		{0, 0, CacheOpLoad, 1_000_000_000, loadRaw},
		{0, 0, CacheOpLoad, 1_000_010_000, loadRaw},
		{1, 0, CacheOpStore, 1_000_020_000, storeRaw},
		{2, 1, CacheOpLoad, 1_000_030_000, loadRaw},
		{2, 1, CacheOpLoad, 1_000_040_000, loadRaw},
	}
	for _, c := range cfgs {
		_, matched := cp.corr.MatchOrDeferTrace(TraceMatchQuery{
			CPU: c.cpu, KtimeNS: c.ts, PID: 42, TID: 101, Op: c.op,
		}, deferredCacheTrace{pid: 42, tid: 101})
		require.False(t, matched)
		rec := encodeTestPEBSSample(0x401234, 42, 101, c.ts, 0x7fff00001000, c.cpu, []uint64{0x1, 0x2}, 180, c.dataSrc)
		writeToSyntheticRing(&metas[c.ringIdx], datas[c.ringIdx], rec)
	}

	poller := &pebsRingPoller{
		rings:   rings,
		scratch: make([]byte, pebsDefaultScratchSize),
		batch:   make([]decodedPEBSRecord, 0, pebsDefaultBatchCap),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		poller.sweepAndDispatch(cp)
	}()

	select {
	case <-callbackEntered:
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for first callback")
	}
	close(releaseCallback)

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for sweepAndDispatch to finish")
	}

	assert.Equal(t, int64(len(cfgs)), delivered.Load())
	assert.Equal(t, uint64(len(cfgs)), cp.stats.PMIsReceived.Load())
	assert.Equal(t, uint64(0), cp.stats.MmapLostRecords.Load())
	assert.Equal(t, uint64(0), cp.stats.DecoderDiscards.Load())
}

func TestPEBSRingWorstCaseCallchainBurstNoOverflow(t *testing.T) {
	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)

	// 64 KiB ring (16 * 4 KiB pages) must hold a burst of 32 worst-case 120-entry callchain
	// records (1,032 bytes each = 33,024 bytes, 4x wakeup=8) with zero drops.
	const ringSize = cachePEBSMmapPages * 4096
	require.GreaterOrEqual(t, ringSize, 65536)

	meta := &unix.PerfEventMmapPage{}
	data := make([]byte, ringSize)
	ring := &pebsMmapRing{
		meta: meta,
		data: data,
		mask: ringSize - 1,
		spec: pebsReaderSpec{cpu: 0, op: CacheOpLoad, rate: cp.rate},
	}
	scratch := make([]byte, pebsDefaultScratchSize)
	batch := make([]decodedPEBSRecord, 0, pebsDefaultBatchCap)

	callchain := make([]uint64, 120)
	for i := range callchain {
		callchain[i] = 0x400000 + uint64(i*8)
	}
	dramRaw := uint64((perfMemOpLoad << perfMemOpShift) | (perfMemLvlLocRAM << perfMemLvlShift) | (perfMemSnoopHITM << perfMemSnoopShift))
	rec := encodeTestPEBSSample(0x401234, 42, 101, 1_000_000_000, 0x7fff00001000, 0, callchain, 220, dramRaw)
	require.Equal(t, 1032, len(rec))

	const burstCount = 32
	require.Less(t, burstCount*len(rec), ringSize, "burst must fit comfortably in 64 KiB ring")
	for range burstCount {
		writeToSyntheticRing(meta, data, rec)
	}

	drainPEBSMmapRing(ring, &scratch, &batch, cp.stats, cp.dispatchDecodedPEBSRecord)

	assert.Equal(t, atomic.LoadUint64(&meta.Data_head), atomic.LoadUint64(&meta.Data_tail))
	assert.Equal(t, uint64(burstCount), cp.stats.PMIsReceived.Load())
	assert.Equal(t, uint64(0), cp.stats.MmapLostRecords.Load())
	assert.Equal(t, uint64(0), cp.stats.HardwareLostSamples.Load())
	assert.Equal(t, uint64(0), cp.stats.DecoderDiscards.Load())
}

func TestPEBSHardwareLostSamplesAndDecoderDiscardsSeparated(t *testing.T) {
	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)

	const ringSize = 4096
	meta := &unix.PerfEventMmapPage{}
	data := make([]byte, ringSize)
	ring := &pebsMmapRing{
		meta: meta,
		data: data,
		mask: ringSize - 1,
		spec: pebsReaderSpec{cpu: 0, op: CacheOpLoad, rate: cp.rate},
	}
	scratch := make([]byte, pebsDefaultScratchSize)
	batch := make([]decodedPEBSRecord, 0, pebsDefaultBatchCap)

	// 1. PERF_RECORD_LOST -> MmapLostRecords (3).
	writeToSyntheticRing(meta, data, encodeTestLostRecord(99, 3))
	// 2. PERF_RECORD_LOST_SAMPLES -> HardwareLostSamples (11).
	writeToSyntheticRing(meta, data, encodeTestLostSamplesRecord(11))
	// 3. Truncated PERF_RECORD_SAMPLE payload (size=24 < 8+64) -> DecoderDiscards (1).
	malformedSample := make([]byte, 24)
	binary.LittleEndian.PutUint32(malformedSample[0:4], perfRecordTypeSample)
	binary.LittleEndian.PutUint16(malformedSample[6:8], 24)
	writeToSyntheticRing(meta, data, malformedSample)
	// 4. Truncated PERF_RECORD_LOST_SAMPLES payload (size=12 < 8+8) -> DecoderDiscards (2).
	malformedLostSamples := make([]byte, 12)
	binary.LittleEndian.PutUint32(malformedLostSamples[0:4], perfRecordTypeLostSamples)
	binary.LittleEndian.PutUint16(malformedLostSamples[6:8], 12)
	writeToSyntheticRing(meta, data, malformedLostSamples)

	drainPEBSMmapRing(ring, &scratch, &batch, cp.stats, cp.dispatchDecodedPEBSRecord)

	assert.Equal(t, uint64(3), cp.stats.MmapLostRecords.Load())
	assert.Equal(t, uint64(11), cp.stats.HardwareLostSamples.Load())
	assert.Equal(t, uint64(2), cp.stats.DecoderDiscards.Load())

	// 5. go-perf *perf.LostSamplesRecord path also increments HardwareLostSamples separately.
	cp.handlePEBSRecord(&perf.LostSamplesRecord{Lost: 4}, ring.spec)
	assert.Equal(t, uint64(3), cp.stats.MmapLostRecords.Load())
	assert.Equal(t, uint64(15), cp.stats.HardwareLostSamples.Load())
}


func TestPEBSRingPollerBlockedCallbackDoesNotStallOtherRingAndExposesOverflow(t *testing.T) {
	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)

	const ringSize = 4096
	const queueCap = 4

	var metas [2]unix.PerfEventMmapPage
	datas := [2][]byte{make([]byte, ringSize), make([]byte, ringSize)}

	ring0CallbackEntered := make(chan struct{}, 1)
	releaseRing0Callback := make(chan struct{})
	var deliveredRing0 atomic.Int64
	var deliveredRing1 atomic.Int64

	disp := newPEBSReportDispatcher(
		queueCap,
		func(mt MatchedTrace) {
			if mt.Meta.CPU == 0 {
				select {
				case ring0CallbackEntered <- struct{}{}:
				default:
				}
				<-releaseRing0Callback
				deliveredRing0.Add(1)
				return
			}
			deliveredRing1.Add(1)
		},
		nil,
		cp.stats,
	)

	epollFD, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	require.NoError(t, err)
	wakeupFD, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	require.NoError(t, err)
	require.NoError(t, unix.EpollCtl(epollFD, unix.EPOLL_CTL_ADD, wakeupFD, &unix.EpollEvent{
		Events: unix.EPOLLIN,
		Fd:     pebsWakeupSentinelFD,
	}))

	poller := &pebsRingPoller{
		epollFD:        epollFD,
		epollTimeoutMS: 10,
		wakeupFD:       wakeupFD,
		rings: []pebsMmapRing{
			{
				fd:   -1,
				meta: &metas[0],
				data: datas[0],
				mask: ringSize - 1,
				spec: pebsReaderSpec{cpu: 0, op: CacheOpLoad, rate: cp.rate, onMatched: disp.enqueueMatched},
			},
			{
				fd:   -1,
				meta: &metas[1],
				data: datas[1],
				mask: ringSize - 1,
				spec: pebsReaderSpec{cpu: 1, op: CacheOpLoad, rate: cp.rate, onMatched: disp.enqueueMatched},
			},
		},
		scratch: make([]byte, pebsDefaultScratchSize),
		batch:   make([]decodedPEBSRecord, 0, pebsDefaultBatchCap),
	}

	loadRaw := uint64((perfMemOpLoad << perfMemOpShift) | (perfMemLvlLocRAM << perfMemLvlShift) | (perfMemSnoopHITM << perfMemSnoopShift))

	// Register a deferred trace for Ring 0 (CPU 0) and enqueue its PEBS sample so the
	// dispatcher enters onMatched and blocks (simulating pmTraceMu contention).
	_, matched := cp.corr.MatchOrDeferTrace(TraceMatchQuery{
		CPU: 0, KtimeNS: 1_000_000_000, PID: 42, TID: 101, Op: CacheOpLoad,
	}, deferredCacheTrace{pid: 42, tid: 101})
	require.False(t, matched)
	writeToSyntheticRing(&metas[0], datas[0],
		encodeTestPEBSSample(0x401000, 42, 101, 1_000_000_000, 0x7fff00001000, 0, []uint64{0x1}, 190, loadRaw))

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		disp.run(ctx)
	}()
	go func() {
		defer wg.Done()
		poller.run(ctx, cp)
	}()

	select {
	case <-ring0CallbackEntered:
	case <-time.After(1 * time.Second):
		cancel()
		t.Fatal("timed out waiting for Ring 0 callback to block")
	}

	// WHILE Ring 0's reporting callback is STILL blocked:
	// 1. Arrive a brand-new sample on Ring 1 (CPU 1) and verify poller drains it
	//    (advancing Data_tail) and correlates it without stalling.
	_, matched = cp.corr.MatchOrDeferTrace(TraceMatchQuery{
		CPU: 1, KtimeNS: 1_000_010_000, PID: 42, TID: 202, Op: CacheOpLoad,
	}, deferredCacheTrace{pid: 42, tid: 202})
	require.False(t, matched)
	writeToSyntheticRing(&metas[1], datas[1],
		encodeTestPEBSSample(0x402000, 42, 202, 1_000_010_000, 0x7fff00002000, 1, []uint64{0x2}, 210, loadRaw))

	require.Eventually(t, func() bool {
		return atomic.LoadUint64(&metas[1].Data_tail) == atomic.LoadUint64(&metas[1].Data_head) &&
			cp.stats.CorrelatedHits.Load() >= 2
	}, 1*time.Second, 5*time.Millisecond, "Ring 1 must drain and correlate while Ring 0 callback is blocked")
	assert.Zero(t, deliveredRing0.Load(), "Ring 0 callback must still be blocked")

	// 2. Burst more records than queueCap onto Ring 1 while Ring 0 remains blocked:
	//    Ring 1 must still drain cleanly and overflow must be counted in ReportQueueOverflows.
	const overflowBurst = 12
	for i := range overflowBurst {
		ts := uint64(1_000_020_000 + i*10_000)
		_, m := cp.corr.MatchOrDeferTrace(TraceMatchQuery{
			CPU: 1, KtimeNS: ts, PID: 42, TID: uint32(300 + i), Op: CacheOpLoad,
		}, deferredCacheTrace{pid: 42, tid: libpf.PID(300 + i)})
		require.False(t, m)
		writeToSyntheticRing(&metas[1], datas[1],
			encodeTestPEBSSample(0x403000, 42, uint32(300+i), ts, 0x7fff00003000, 1, []uint64{0x3}, 180, loadRaw))
	}

	require.Eventually(t, func() bool {
		return atomic.LoadUint64(&metas[1].Data_tail) == atomic.LoadUint64(&metas[1].Data_head) &&
			cp.stats.ReportQueueOverflows.Load() > 0
	}, 1*time.Second, 5*time.Millisecond, "bounded handoff must drop overflow without stalling Ring 1")

	overflows := cp.stats.ReportQueueOverflows.Load()
	assert.GreaterOrEqual(t, overflows, uint64(overflowBurst+1-queueCap))

	// 3. Unblock Ring 0 callback and confirm buffered Ring 1 items deliver cleanly.
	close(releaseRing0Callback)
	require.Eventually(t, func() bool {
		return deliveredRing0.Load() == 1 && deliveredRing1.Load() == int64(queueCap)
	}, 1*time.Second, 5*time.Millisecond)

	cancel()
	wg.Wait()
}

func TestPEBSRingOutOfOrderTimestampsMonotonicRateAndThrottle(t *testing.T) {
	// Part A: Direct RateController out-of-order throttle guard (nowNS < last must never
	// bypass cooldown or rewind lastThrottleBackoffNS).
	rc := NewRateController(RateControllerConfig{
		NumCPUs:            2,
		InitialLoadPeriod:  maxBackoffPeriod,
		InitialStorePeriod: 20_000_000,
		MaxRatePerSec:      15,
	})
	targetOp, nextP, ok := rc.CheckThrottleBackoffTarget(0, CacheOpLoad, 2_000_000_000, true)
	require.True(t, ok)
	assert.Equal(t, CacheOpStore, targetOp)
	assert.Equal(t, uint64(40_000_000), nextP)
	rc.CommitPeriod(0, targetOp, nextP)

	// Older store throttle (1.9s < 2.0s) must NOT bypass cooldown or rewind timestamp.
	_, _, ok = rc.CheckThrottleBackoffTarget(0, CacheOpStore, 1_900_000_000, true)
	assert.False(t, ok, "older throttle timestamp must not bypass peer cooldown")

	// Throttle at 2.5s (0.5s after 2.0s; would look >=1s after 1.9s if rewound) must STILL be blocked.
	_, _, ok = rc.CheckThrottleBackoffTarget(0, CacheOpStore, 2_500_000_000, true)
	assert.False(t, ok, "stored throttle timestamp must not have been rewound to 1.9s")

	// Throttle at 3.0s (1.0s after 2.0s) is now allowed.
	targetOp, nextP, ok = rc.CheckThrottleBackoffTarget(0, CacheOpStore, 3_000_000_000, true)
	require.True(t, ok)
	assert.Equal(t, CacheOpStore, targetOp)
	assert.Equal(t, uint64(80_000_000), nextP)

	// Part B: Two-ring delivery (Ring 0 = saturated load, Ring 1 = store on same CPU 0)
	// with out-of-order event timestamps (load at 2.0s before store at 1.9s).
	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)
	var monoTick atomic.Uint64
	monoTick.Store(10_000_000_000)
	cp.clock = func() uint64 { return monoTick.Add(1_000) } // monotonically advancing accounting clock

	// Saturate load stream on CPU 0.
	cp.rate.CommitPeriod(0, CacheOpLoad, maxBackoffPeriod)

	var loadUpdates, storeUpdates int
	const ringSize = 4096
	var metas [2]unix.PerfEventMmapPage
	datas := [2][]byte{make([]byte, ringSize), make([]byte, ringSize)}

	loadSpec := pebsReaderSpec{
		cpu: 0, op: CacheOpLoad, rate: cp.rate,
		updatePeriod:     func(uint64) error { loadUpdates++; return nil },
		peerUpdatePeriod: func(uint64) error { storeUpdates++; return nil },
	}
	storeSpec := pebsReaderSpec{
		cpu: 0, op: CacheOpStore, rate: cp.rate,
		updatePeriod:     func(uint64) error { storeUpdates++; return nil },
		peerUpdatePeriod: func(uint64) error { loadUpdates++; return nil },
	}

	// Ring 0 has newer load throttle (2.0s); Ring 1 has older store throttle (1.9s).
	writeToSyntheticRing(&metas[0], datas[0], encodeTestThrottleRecord(perfRecordTypeThrottle, 2_000_000_000, 1, 1))
	writeToSyntheticRing(&metas[1], datas[1], encodeTestThrottleRecord(perfRecordTypeThrottle, 1_900_000_000, 2, 2))

	// Also append out-of-order samples (load at 3.5s, store at 1.5s) to verify monotonic accounting.
	loadRaw := uint64((perfMemOpLoad << perfMemOpShift) | (perfMemLvlLocRAM << perfMemLvlShift))
	storeRaw := uint64((perfMemOpStore << perfMemOpShift) | (perfMemLvlL3 << perfMemLvlShift))
	writeToSyntheticRing(&metas[0], datas[0],
		encodeTestPEBSSample(0x401000, 42, 101, 3_500_000_000, 0x1000, 0, []uint64{0x1}, 120, loadRaw))
	writeToSyntheticRing(&metas[1], datas[1],
		encodeTestPEBSSample(0x402000, 42, 101, 1_500_000_000, 0x2000, 0, []uint64{0x2}, 40, storeRaw))

	poller := &pebsRingPoller{
		rings: []pebsMmapRing{
			{meta: &metas[0], data: datas[0], mask: ringSize - 1, spec: loadSpec},
			{meta: &metas[1], data: datas[1], mask: ringSize - 1, spec: storeSpec},
		},
		scratch: make([]byte, pebsDefaultScratchSize),
		batch:   make([]decodedPEBSRecord, 0, pebsDefaultBatchCap),
	}

	poller.sweepAndDispatch(cp)

	assert.Equal(t, 0, loadUpdates, "saturated load stream must not update")
	assert.Equal(t, 1, storeUpdates, "older store throttle after peer backoff must not double-backoff store")
	assert.Equal(t, uint64(2*cacheMemStoresPeriod), cp.rate.CurrentPeriodForOp(0, CacheOpStore))
	assert.Equal(t, uint64(2), cp.stats.ThrottleEvents.Load())
	assert.Equal(t, uint64(2), cp.stats.PMIsReceived.Load())
}
