// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer // import "go.opentelemetry.io/ebpf-profiler/tracer"

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/elastic/go-perf"
	"go.opentelemetry.io/otel/attribute"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/times"
)

const (
	// Worst-case PEBS records with a 120-127 entry PERF_SAMPLE_CALLCHAIN are 1,032-1,088 B
	// (72 B header+fields + nr*8). 16 data pages (64 KiB on 4 KiB-page hosts) hold >= 60
	// worst-case records (>7x wakeup=8) so bursts never overflow before wakeup.
	// Combined cache target is 19 Hz/CPU (15 Hz PEBS fixed-period budget + 2 Hz L1I + 2 Hz dTLB),
	// drained by a single epoll goroutine with a 100 ms periodic sweep (<< 500 ms pebsExpiryNS).
	cachePEBSMmapPages     = 16
	cachePEBSWakeupEvents  = 8
	cacheMemLoadsPeriod    = 2_000_000
	cacheMemStoresPeriod   = 20_000_000
	cacheL1IFreqHz         = 2
	cacheDTLBFreqHz        = 2
	cacheMinPEBSBudgetHz   = 10
	cacheTopdownPollPeriod = 5 * time.Second
	cacheTHPCacheTTL       = 5 * time.Minute
	cacheTHPPollPeriod     = 30 * time.Second
	maxTHPCacheEntries     = 4096
	maxTHPRefreshesPerTick = 32
	cacheExpiryTickPeriod  = 250 * time.Millisecond
	cacheReadErrBackoff    = 10 * time.Millisecond
	maxConsecutiveReadErrs = 10
	cacheMaxPEBSPrecise    = 3
	cacheL1IMaxPrecise     = 2
	cacheMinPEBSPrecise    = 2

	// Contract 1 v2 architecture-neutral OTLP sample types.
	uarchSampleTypeLoadLatency  = "uarch_memory_load_latency"
	uarchSampleTypeStoreSamples = "uarch_memory_store_samples"
	uarchSampleTypeICacheMisses = "uarch_icache_misses"
	uarchSampleTypeDTLBMisses   = "uarch_dtlb_misses"
)

type hostCacheSnapshot struct {
	attrs []attribute.KeyValue
	gen   uint64
}

type thpSnapshot struct {
	pct       float64
	ok        bool
	populated bool
	attr      attribute.KeyValue
	gen       uint64
}

type pidCacheAttrsSnapshot struct {
	hostGen uint64
	thpGen  uint64
	gen     uint64
	attrs   []attribute.KeyValue
}

type thpCacheEntry struct {
	lastSeenUnix atomic.Int64
	snap         atomic.Pointer[thpSnapshot]
	cachedAttrs  atomic.Pointer[pidCacheAttrsSnapshot]
	refreshed    time.Time
}

type cachePMUState struct {
	mu           sync.Mutex
	caps         PMUCaps
	events       IceLakeEventSet
	perfEvents   []*perf.Event
	topdownGroup []*perf.Event
	topdown      TopdownSnapshot
	loadPrecise  int
	storePrecise int
	l1iPrecise   int
	dtlbPrecise  int
	cancel       context.CancelFunc
	active       bool
}

// CacheProfiler manages Intel Ice Lake PMU/PEBS perf events, mmap ring drainers,
// per-CPU CLOCK_MONOTONIC correlation, and counting-mode topdown polling.
type CacheProfiler struct {
	backend      MicroarchBackend
	clock        func() uint64
	sysfsRoot    string
	procRoot     string
	stats        *CacheStats
	corr         *PEBSCorrelator
	rate         *RateController
	state        cachePMUState
	attrGen      atomic.Uint64
	hostSnap     atomic.Pointer[hostCacheSnapshot]
	thpMu        sync.RWMutex
	thpCache     map[int]*thpCacheEntry
	thpCapWarned atomic.Bool
	wg           sync.WaitGroup
}

// NewCacheProfiler constructs a CacheProfiler with an ephemeral SipHash-2-4 key.
func NewCacheProfiler(numCPUs int) (*CacheProfiler, error) {
	hasher, err := NewLineHasher()
	if err != nil {
		return nil, fmt.Errorf("init cache line hasher: %w", err)
	}
	stats := &CacheStats{}
	cp := &CacheProfiler{
		backend:   IntelPEBSBackend{},
		clock:     monoNowNS,
		sysfsRoot: "/sys",
		procRoot:  "/proc",
		stats:     stats,
		corr:      NewPEBSCorrelator(numCPUs, hasher, stats),
		rate: NewRateController(RateControllerConfig{
			NumCPUs:            numCPUs,
			InitialPeriod:      cacheMemLoadsPeriod,
			InitialLoadPeriod:  cacheMemLoadsPeriod,
			InitialStorePeriod: cacheMemStoresPeriod,
			MaxRatePerSec:      defaultMaxPMIRatePerSec,
			Stats:              stats,
		}),
		thpCache: make(map[int]*thpCacheEntry),
	}
	cp.state.loadPrecise = cacheMaxPEBSPrecise
	cp.state.storePrecise = cacheMaxPEBSPrecise
	cp.state.l1iPrecise = cacheL1IMaxPrecise
	cp.state.dtlbPrecise = cacheMaxPEBSPrecise
	return cp, nil
}

// Active reports whether hardware cache PMU profiling is running on this host.
func (cp *CacheProfiler) Active() bool {
	cp.state.mu.Lock()
	defer cp.state.mu.Unlock()
	return cp.state.active
}

// Stats returns the internal cache-profiling observability counters.
func (cp *CacheProfiler) Stats() *CacheStats { return cp.stats }

// Correlator returns the bounded per-CPU PEBS correlator.
func (cp *CacheProfiler) Correlator() *PEBSCorrelator { return cp.corr }

// Rate returns the shared per-CPU adaptive rate controller.
func (cp *CacheProfiler) Rate() *RateController { return cp.rate }

// EffectivePeriod returns the current active sampling period for op (reflecting backoff).
func (cp *CacheProfiler) EffectivePeriod(op CacheOp) uint64 {
	if cp.rate == nil {
		if op == CacheOpStore {
			return cacheMemStoresPeriod
		}
		return cacheMemLoadsPeriod
	}
	return cp.rate.EffectivePeriodForOp(op)
}

// NegotiatedPreciseIP returns the kernel-accepted precise_ip level for load/store PEBS events.
func (cp *CacheProfiler) NegotiatedPreciseIP(op CacheOp) int {
	cp.state.mu.Lock()
	defer cp.state.mu.Unlock()
	if op == CacheOpStore {
		return cp.state.storePrecise
	}
	return cp.state.loadPrecise
}

// NegotiatedL1IPreciseIP returns the kernel-accepted precise_ip level for L1I miss events.
func (cp *CacheProfiler) NegotiatedL1IPreciseIP() int {
	cp.state.mu.Lock()
	defer cp.state.mu.Unlock()
	return cp.state.l1iPrecise
}

// NegotiatedDTLBPreciseIP returns the kernel-accepted precise_ip level for DTLB miss events.
func (cp *CacheProfiler) NegotiatedDTLBPreciseIP() int {
	cp.state.mu.Lock()
	defer cp.state.mu.Unlock()
	return cp.state.dtlbPrecise
}

// Caps returns the detected CPU PMU capabilities.
func (cp *CacheProfiler) Caps() PMUCaps {
	cp.state.mu.Lock()
	defer cp.state.mu.Unlock()
	return cp.state.caps
}

// Topdown returns the latest Level-1 Top-Down snapshot.
func (cp *CacheProfiler) Topdown() TopdownSnapshot {
	cp.state.mu.Lock()
	defer cp.state.mu.Unlock()
	return cp.state.topdown
}

func (cp *CacheProfiler) backendName() string {
	if cp.backend != nil {
		return cp.backend.Name()
	}
	return uarchBackendIntelPEBS
}

func (cp *CacheProfiler) nowNS() uint64 {
	if cp.clock != nil {
		return cp.clock()
	}
	return monoNowNS()
}

func (cp *CacheProfiler) publishHostSnapshotLocked() *hostCacheSnapshot {
	backendName := ""
	if cp.state.active || cp.state.caps.Model != "" || cp.state.topdown.Valid {
		backendName = cp.backendName()
	}
	info := samples.CacheResourceInfo{
		Backend:           backendName,
		PMUModel:          cp.state.caps.Model,
		TMAMaxLevel:       int64(cp.state.topdown.MaxLevel),
		RetiringPct:       cp.state.topdown.RetiringPct,
		FEBoundPct:        cp.state.topdown.FEBoundPct,
		BadSpecPct:        cp.state.topdown.BadSpecPct,
		BEBoundPct:        cp.state.topdown.BEBoundPct,
		HasTopdown:        cp.state.topdown.Valid,
		MemBoundPct:       cp.state.topdown.MemBoundPct,
		CoreBoundPct:      cp.state.topdown.CoreBoundPct,
		FetchLatencyPct:   cp.state.topdown.FetchLatencyPct,
		FetchBandwidthPct: cp.state.topdown.FetchBandwidthPct,
		HasTopdownL2:      cp.state.topdown.HasL2,
	}
	snap := &hostCacheSnapshot{
		attrs: samples.CacheResourceAttrs(info),
		gen:   cp.attrGen.Add(1),
	}
	cp.hostSnap.Store(snap)
	return snap
}

func (cp *CacheProfiler) loadHostSnapshot() *hostCacheSnapshot {
	if snap := cp.hostSnap.Load(); snap != nil {
		return snap
	}
	cp.state.mu.Lock()
	defer cp.state.mu.Unlock()
	if snap := cp.hostSnap.Load(); snap != nil {
		return snap
	}
	return cp.publishHostSnapshotLocked()
}

// ResourceAttrsForPID returns Contract 1 Resource-level OTLP attributes (PMU model,
// Level-1 Top-Down percentages, and cached per-PID THP percentage).
// The returned slice is an immutable snapshot and must not be mutated by callers.
func (cp *CacheProfiler) ResourceAttrsForPID(pid int) []attribute.KeyValue {
	attrs, _ := cp.ResourceAttrsWithGenForPID(pid)
	return attrs
}

// ResourceAttrsWithGenForPID returns an immutable slice of Contract 1 Resource-level
// OTLP attributes for pid together with a monotonic generation counter that advances
// whenever host topdown or this PID's THP attributes change. Steady-state calls perform
// zero heap allocations, zero map writes, and no procfs I/O.
func (cp *CacheProfiler) ResourceAttrsWithGenForPID(pid int) ([]attribute.KeyValue, uint64) {
	host := cp.loadHostSnapshot()
	if pid <= 0 {
		return host.attrs, host.gen
	}
	entry := cp.touchTHPEntry(pid)
	if entry == nil {
		return host.attrs, host.gen
	}
	thp := entry.snap.Load()
	if thp == nil || !thp.populated || !thp.ok {
		return host.attrs, host.gen
	}
	if cached := entry.cachedAttrs.Load(); cached != nil &&
		cached.hostGen == host.gen && cached.thpGen == thp.gen {
		return cached.attrs, cached.gen
	}
	attrs := make([]attribute.KeyValue, 0, len(host.attrs)+1)
	attrs = append(attrs, host.attrs...)
	attrs = append(attrs, thp.attr)
	snap := &pidCacheAttrsSnapshot{
		hostGen: host.gen,
		thpGen:  thp.gen,
		gen:     cp.attrGen.Add(1),
		attrs:   attrs,
	}
	entry.cachedAttrs.Store(snap)
	return snap.attrs, snap.gen
}

func (cp *CacheProfiler) touchTHPEntry(pid int) *thpCacheEntry {
	nowUnix := time.Now().UnixNano()
	cp.thpMu.RLock()
	entry := cp.thpCache[pid]
	cp.thpMu.RUnlock()
	if entry != nil {
		entry.lastSeenUnix.Store(nowUnix)
		return entry
	}

	cp.thpMu.Lock()
	defer cp.thpMu.Unlock()
	if cp.thpCache == nil {
		cp.thpCache = make(map[int]*thpCacheEntry)
	}
	if entry = cp.thpCache[pid]; entry != nil {
		entry.lastSeenUnix.Store(nowUnix)
		return entry
	}
	if len(cp.thpCache) >= maxTHPCacheEntries {
		if cp.thpCapWarned.CompareAndSwap(false, true) {
			log.Warnf("cache profiling: THP cache reached cap (%d PIDs); new PIDs will omit THP attrs until stale entries evict", maxTHPCacheEntries)
		}
		return nil
	}
	entry = &thpCacheEntry{}
	entry.lastSeenUnix.Store(nowUnix)
	cp.thpCache[pid] = entry
	return entry
}

func (cp *CacheProfiler) cachedTHPPercent(pid int) (float64, bool) {
	entry := cp.touchTHPEntry(pid)
	if entry == nil {
		return 0, false
	}
	if thp := entry.snap.Load(); thp != nil && thp.populated {
		return thp.pct, thp.ok
	}
	return 0, false
}

// RefreshTHPCache evicts stale PIDs and refreshes /proc/<pid>/smaps_rollup for
// up to maxTHPRefreshesPerTick newly seen or expired entries outside thpMu so
// PID bursts do not spike mmap_lock contention across target processes.
func (cp *CacheProfiler) RefreshTHPCache(now time.Time) {
	toRefresh := make([]int, 0, maxTHPRefreshesPerTick)

	cp.thpMu.Lock()
	evictBeforeUnix := now.Add(-2 * cacheTHPCacheTTL).UnixNano()
	for pid, entry := range cp.thpCache {
		lastSeen := entry.lastSeenUnix.Load()
		if lastSeen != 0 && lastSeen < evictBeforeUnix {
			delete(cp.thpCache, pid)
			continue
		}
		if len(toRefresh) >= maxTHPRefreshesPerTick {
			continue
		}
		thp := entry.snap.Load()
		if thp == nil || !thp.populated || now.Sub(entry.refreshed) >= cacheTHPCacheTTL {
			toRefresh = append(toRefresh, pid)
		}
	}
	cp.thpMu.Unlock()

	for _, pid := range toRefresh {
		pct, ok := ReadTHPPercent(cp.procRoot, pid)
		cp.thpMu.Lock()
		if entry, exists := cp.thpCache[pid]; exists {
			entry.refreshed = now
			prev := entry.snap.Load()
			if prev == nil || !prev.populated || prev.ok != ok || prev.pct != pct {
				snap := &thpSnapshot{
					pct:       pct,
					ok:        ok,
					populated: true,
					gen:       cp.attrGen.Add(1),
				}
				if ok {
					snap.attr = samples.AttrMemoryTHPAnonHugePct.Float64(pct)
				}
				entry.snap.Store(snap)
			}
		}
		cp.thpMu.Unlock()
	}
}

func (cp *CacheProfiler) startTHPRefresher(ctx context.Context) {
	cp.wg.Add(1)
	go func() {
		defer cp.wg.Done()
		ticker := time.NewTicker(cacheTHPPollPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				cp.RefreshTHPCache(now)
			}
		}
	}()
}

// AttachCacheProfiler initializes and attaches Intel Ice Lake PMU/PEBS cache profiling
// on targetCPUs. Unsupported hosts or setup errors fall back gracefully (log + nil)
// without affecting CPUClock profiling.
func (t *Tracer) AttachCacheProfiler(ctx context.Context, targetCPUs []int) error {
	onlineCPUs, err := onlineCPUsOnce()
	if err != nil {
		log.Warnf("cache profiling disabled: failed to get online cpus: %v", err)
		return nil
	}
	if len(targetCPUs) == 0 {
		targetCPUs = onlineCPUs
	} else {
		targetCPUs, err = intersectCPURanges(onlineCPUs, targetCPUs)
		if err != nil {
			log.Warnf("cache profiling disabled: failed to intersect target cpus: %v", err)
			return nil
		}
	}
	if len(targetCPUs) == 0 {
		log.Warnf("cache profiling disabled: no target CPUs available")
		return nil
	}
	maxCPU := 0
	for _, id := range targetCPUs {
		maxCPU = max(maxCPU, id)
	}
	cp, err := NewCacheProfiler(maxCPU + 1)
	if err != nil {
		log.Warnf("cache profiling disabled: failed to initialize: %v", err)
		return nil
	}
	t.cacheProfiler.Store(cp)
	if err := cp.AttachWithMatch(ctx, t.ebpfProgs, targetCPUs, t.handleMatchedDeferredTrace, t.handlePEBSFallback); err != nil {
		log.Warnf("cache profiling disabled: attach failed: %v", err)
		t.cacheProfiler.Store(nil)
		return nil
	}
	if !cp.Active() {
		t.cacheProfiler.Store(nil)
	}
	return nil
}

// CacheProfiler returns the active CacheProfiler, or nil when cache profiling is disabled.
func (t *Tracer) CacheProfiler() *CacheProfiler {
	return t.cacheProfiler.Load()
}

func (t *Tracer) dynamicCacheInt64(fallback int64, fn func(*CacheProfiler) int64) func() int64 {
	return func() int64 {
		if cp := t.cacheProfiler.Load(); cp != nil {
			return fn(cp)
		}
		return fallback
	}
}

func (t *Tracer) bindOriginDynamicMeta(sampleType string, periodFn, preciseFn func() int64) {
	pt := t.origins.lookupBySampleType(sampleType)
	if pt == nil {
		return
	}
	if periodFn != nil {
		pt.PeriodFunc = periodFn
	}
	if preciseFn != nil {
		pt.PreciseIPFunc = preciseFn
	}
}

func (t *Tracer) bindCacheOriginMetadata() {
	if t.origins == nil {
		return
	}
	t.bindOriginDynamicMeta(uarchSampleTypeLoadLatency,
		t.dynamicCacheInt64(cacheMemLoadsPeriod, func(cp *CacheProfiler) int64 { return int64(cp.EffectivePeriod(CacheOpLoad)) }),
		t.dynamicCacheInt64(cacheMaxPEBSPrecise, func(cp *CacheProfiler) int64 { return int64(cp.NegotiatedPreciseIP(CacheOpLoad)) }),
	)
	t.bindOriginDynamicMeta(uarchSampleTypeStoreSamples,
		t.dynamicCacheInt64(cacheMemStoresPeriod, func(cp *CacheProfiler) int64 { return int64(cp.EffectivePeriod(CacheOpStore)) }),
		t.dynamicCacheInt64(cacheMaxPEBSPrecise, func(cp *CacheProfiler) int64 { return int64(cp.NegotiatedPreciseIP(CacheOpStore)) }),
	)
	t.bindOriginDynamicMeta(uarchSampleTypeICacheMisses, nil,
		t.dynamicCacheInt64(cacheL1IMaxPrecise, func(cp *CacheProfiler) int64 { return int64(cp.NegotiatedL1IPreciseIP()) }),
	)
	t.bindOriginDynamicMeta(uarchSampleTypeDTLBMisses, nil,
		t.dynamicCacheInt64(cacheMaxPEBSPrecise, func(cp *CacheProfiler) int64 { return int64(cp.NegotiatedDTLBPreciseIP()) }),
	)
}

func isCacheProfileType(pt *samples.TypeMetadata) bool {
	if pt == nil {
		return false
	}
	switch pt.SampleType {
	case uarchSampleTypeLoadLatency, uarchSampleTypeStoreSamples,
		uarchSampleTypeICacheMisses, uarchSampleTypeDTLBMisses:
		return true
	default:
		return false
	}
}

var cacheLevelToAttrCode = [...]samples.CacheLevelCode{
	CacheLevelUnknown:     samples.CacheLevelCodeUnknown,
	CacheLevelL1:          samples.CacheLevelCodeL1,
	CacheLevelL2:          samples.CacheLevelCodeL2,
	CacheLevelL3:          samples.CacheLevelCodeL3,
	CacheLevelLocalDRAM:   samples.CacheLevelCodeLocalDRAM,
	CacheLevelRemoteCache: samples.CacheLevelCodeRemoteCache,
	CacheLevelRemoteDRAM:  samples.CacheLevelCodeRemoteDRAM,
}

var cacheSnoopToAttrCode = [...]samples.CacheCoherenceCode{
	CacheSnoopNone:         samples.CacheCoherenceCodeNone,
	CacheSnoopLocal:        samples.CacheCoherenceCodeLocal,
	CacheSnoopPeerShared:   samples.CacheCoherenceCodePeerShared,
	CacheSnoopPeerModified: samples.CacheCoherenceCodePeerModified,
}

var cacheOpToAttrCode = [...]samples.CacheOpCode{
	CacheOpUnknown: samples.CacheOpCodeUnknown,
	CacheOpLoad:    samples.CacheOpCodeLoad,
	CacheOpStore:   samples.CacheOpCodeStore,
}

func cacheSampleMetaToAttr(meta CacheSampleMeta) *samples.CacheAttrMeta {
	lvl := samples.CacheLevelCodeUnknown
	if int(meta.Level) < len(cacheLevelToAttrCode) {
		lvl = cacheLevelToAttrCode[meta.Level]
	}
	coherence := samples.CacheCoherenceCodeNone
	if int(meta.Snoop) < len(cacheSnoopToAttrCode) {
		coherence = cacheSnoopToAttrCode[meta.Snoop]
	}
	op := samples.CacheOpCodeUnknown
	if int(meta.Op) < len(cacheOpToAttrCode) {
		op = cacheOpToAttrCode[meta.Op]
	}
	cm := samples.NewCacheAttrMeta(lvl, coherence, op, meta.LatencyCycles, meta.LineHash, meta.CPU)
	return &cm
}

func extractLeafIP(bpfTrace *libpf.EbpfTrace) uint64 {
	numKernel := int(bpfTrace.NumKernelFrames)
	if numKernel > 0 && len(bpfTrace.FrameData) > 0 {
		return bpfTrace.FrameData[0]
	}
	if len(bpfTrace.FrameData) > numKernel {
		ef := libpf.EbpfFrame(bpfTrace.FrameData[numKernel:])
		if len(ef) > 0 && !ef.Flags().Error() {
			return ef.Data()
		}
	}
	return 0
}

// deferredCacheTrace stores only the compact metadata and used frame slice
// of an unmatched eBPF trace, avoiding copying the 24 KB FrameDataBuf array (N-5).
type deferredCacheTrace struct {
	customLabels     map[libpf.String]libpf.String
	comm             libpf.Comm
	frameData        []uint64
	kTime            int64
	cpuID            uint32
	tid              libpf.PID
	pid              libpf.PID
	numFrames        uint16
	numKernelFrames  uint16
	origin           uint16
	apmTraceID       libpf.APMTraceID
	apmTransactionID libpf.APMTransactionID
	profileType      *samples.TypeMetadata
}

func newDeferredCacheTrace(src *libpf.EbpfTrace, profileType *samples.TypeMetadata) *deferredCacheTrace {
	return &deferredCacheTrace{
		customLabels:     src.CustomLabels,
		comm:             src.Comm,
		frameData:        slices.Clone(src.FrameData),
		kTime:            src.KTime,
		cpuID:            src.CpuID,
		tid:              src.TID,
		pid:              src.PID,
		numFrames:        src.NumFrames,
		numKernelFrames:  src.NumKernelFrames,
		origin:           src.Origin,
		apmTraceID:       src.APMTraceID,
		apmTransactionID: src.APMTransactionID,
		profileType:      profileType,
	}
}

func (dt *deferredCacheTrace) toEbpfTrace(value int64) *libpf.EbpfTrace {
	return &libpf.EbpfTrace{
		CustomLabels:     dt.customLabels,
		Comm:             dt.comm,
		FrameData:        dt.frameData,
		Value:            value,
		KTime:            dt.kTime,
		CpuID:            dt.cpuID,
		TID:              dt.tid,
		PID:              dt.pid,
		NumFrames:        dt.numFrames,
		NumKernelFrames:  dt.numKernelFrames,
		Origin:           dt.origin,
		APMTraceID:       dt.apmTraceID,
		APMTransactionID: dt.apmTransactionID,
	}
}

func cacheSampleValue(sampleType string, meta CacheSampleMeta) int64 {
	if sampleType == uarchSampleTypeLoadLatency {
		return max(int64(meta.LatencyCycles), 1)
	}
	return 1
}

// enrichCacheTrace correlates PEBS metadata for cache traces.
// For non-cache profile types (e.g. CPUClock, OffCPU) it returns (nil, nil, true).
// For PEBS-backed cache traces whose PEBS record has not arrived yet, it defers the
// trace in the correlator and returns (nil, nil, false) so no duplicate or fabricated
// value-1 sample is emitted.
func (t *Tracer) enrichCacheTrace(
	bpfTrace *libpf.EbpfTrace, profileType *samples.TypeMetadata,
) (*samples.CacheAttrMeta, []attribute.KeyValue, uint64, bool) {
	if !isCacheProfileType(profileType) {
		return nil, nil, 0, true
	}
	cp := t.cacheProfiler.Load()
	if cp == nil {
		return nil, nil, 0, true
	}

	switch profileType.SampleType {
	case uarchSampleTypeLoadLatency, uarchSampleTypeStoreSamples:
		op := CacheOpLoad
		if profileType.SampleType == uarchSampleTypeStoreSamples {
			op = CacheOpStore
		}
		q := TraceMatchQuery{
			KtimeNS: uint64(bpfTrace.KTime),
			LeafIP:  extractLeafIP(bpfTrace),
			CPU:     bpfTrace.CpuID,
			PID:     uint32(bpfTrace.PID),
			TID:     uint32(bpfTrace.TID),
			Op:      op,
		}
		meta, ok := cp.Correlator().MatchOrDeferTraceLazy(q, func() any {
			return newDeferredCacheTrace(bpfTrace, profileType)
		})
		if !ok {
			return nil, nil, 0, false
		}
		var extraRes []attribute.KeyValue
		var extraGen uint64
		if cp.Active() {
			extraRes, extraGen = cp.ResourceAttrsWithGenForPID(int(bpfTrace.PID))
		}
		bpfTrace.Value = cacheSampleValue(profileType.SampleType, meta)
		return cacheSampleMetaToAttr(meta), extraRes, extraGen, true
	default:
		var extraRes []attribute.KeyValue
		var extraGen uint64
		if cp.Active() {
			extraRes, extraGen = cp.ResourceAttrsWithGenForPID(int(bpfTrace.PID))
		}
		bpfTrace.Value = 1
		cm := samples.NewCacheAttrMeta(
			samples.CacheLevelCodeUnknown,
			samples.CacheCoherenceCodeNone,
			samples.CacheOpCodeLoad,
			0, 0, bpfTrace.CpuID,
		)
		return &cm, extraRes, extraGen, true
	}
}

func (t *Tracer) handleMatchedDeferredTrace(mt MatchedTrace) {
	dt, ok := mt.Payload.(*deferredCacheTrace)
	if !ok || dt == nil || dt.profileType == nil {
		return
	}
	val := cacheSampleValue(dt.profileType.SampleType, mt.Meta)
	bpfTrace := dt.toEbpfTrace(val)
	cacheMeta := cacheSampleMetaToAttr(mt.Meta)

	var extraRes []attribute.KeyValue
	var extraGen uint64
	if cp := t.cacheProfiler.Load(); cp != nil && cp.Active() {
		extraRes, extraGen = cp.ResourceAttrsWithGenForPID(int(dt.pid))
	}

	if t.processManager != nil {
		t.pmTraceMu.Lock()
		t.processManager.HandleTraceWithCacheMeta(bpfTrace, dt.profileType, cacheMeta, extraRes, extraGen)
		t.pmTraceMu.Unlock()
		return
	}
	if t.traceReporter == nil {
		return
	}
	trace := &libpf.Trace{}
	if ip := extractLeafIP(bpfTrace); ip != 0 {
		trace.Frames.Append(&libpf.Frame{
			Type:            libpf.NativeFrame,
			AddressOrLineno: libpf.AddressOrLineno(ip),
		})
	}
	meta := &samples.TraceEventMeta{
		Timestamp:             libpf.UnixTime64(times.KTime(dt.kTime).UnixNano()),
		PID:                   dt.pid,
		TID:                   dt.tid,
		CPU:                   dt.cpuID,
		ProfileType:           dt.profileType,
		CacheMeta:             cacheMeta,
		Value:                 val,
		CacheResourceAttrs:    extraRes,
		CacheResourceAttrsGen: extraGen,
	}
	if err := t.traceReporter.ReportTraceEvent(trace, meta); err != nil {
		log.Errorf("Failed to report deferred cache trace event: %v", err)
	}
}

func (t *Tracer) handlePEBSFallback(fb PEBSFallback) {
	if t.origins == nil || (t.processManager == nil && t.traceReporter == nil) {
		return
	}
	sampleType := uarchSampleTypeLoadLatency
	val := max(int64(fb.Meta.LatencyCycles), 1)
	if fb.Meta.Op == CacheOpStore {
		sampleType = uarchSampleTypeStoreSamples
		val = 1
	}
	profileType := t.origins.lookupBySampleType(sampleType)
	if profileType == nil {
		return
	}

	var extraRes []attribute.KeyValue
	var extraGen uint64
	if cp := t.cacheProfiler.Load(); cp != nil {
		extraRes, extraGen = cp.ResourceAttrsWithGenForPID(int(fb.PID))
	}
	cacheMeta := cacheSampleMetaToAttr(fb.Meta)

	if t.processManager != nil {
		t.pmTraceMu.Lock()
		t.processManager.HandleLeafIPTrace(
			libpf.PID(fb.PID), libpf.PID(fb.TID), fb.KtimeNS, fb.Meta.CPU, fb.IP,
			profileType, cacheMeta, val, extraRes, extraGen,
		)
		t.pmTraceMu.Unlock()
		return
	}

	trace := &libpf.Trace{
		Frames: make(libpf.Frames, 0, 1),
	}
	if fb.IP != 0 {
		trace.Frames.Append(&libpf.Frame{
			Type:            libpf.NativeFrame,
			AddressOrLineno: libpf.AddressOrLineno(fb.IP),
		})
	}
	meta := &samples.TraceEventMeta{
		Timestamp:             libpf.UnixTime64(times.KTime(fb.KtimeNS).UnixNano()),
		PID:                   libpf.PID(fb.PID),
		TID:                   libpf.PID(fb.TID),
		CPU:                   fb.Meta.CPU,
		ProfileType:           profileType,
		CacheMeta:             cacheMeta,
		Value:                 val,
		CacheResourceAttrs:    extraRes,
		CacheResourceAttrsGen: extraGen,
	}
	if err := t.traceReporter.ReportTraceEvent(trace, meta); err != nil {
		log.Errorf("Failed to report PEBS fallback trace event: %v", err)
	}
}

func registerCacheOriginIDs(coll *cebpf.CollectionSpec, origins *originRegistry) error {
	cacheOrigins := []struct {
		varName string
		meta    *samples.TypeMetadata
	}{
		{
			varName: "origin_id_cache_load",
			meta: &samples.TypeMetadata{
				SampleType:   uarchSampleTypeLoadLatency,
				SampleUnit:   "cycles",
				ReportValues: true,
				Period:       cacheMemLoadsPeriod,
				PMUEvent:     "mem-loads (ldlat=30)",
				PreciseIP:    cacheMaxPEBSPrecise,
			},
		},
		{
			varName: "origin_id_cache_store",
			meta: &samples.TypeMetadata{
				SampleType:   uarchSampleTypeStoreSamples,
				SampleUnit:   "count",
				ReportValues: true,
				Period:       cacheMemStoresPeriod,
				PMUEvent:     "mem-stores",
				PreciseIP:    cacheMaxPEBSPrecise,
			},
		},
		{
			varName: "origin_id_cache_l1i",
			meta: &samples.TypeMetadata{
				SampleType:   uarchSampleTypeICacheMisses,
				SampleUnit:   "count",
				ReportValues: true,
				PMUEvent:     "FRONTEND_RETIRED.L1I_MISS",
				PreciseIP:    cacheL1IMaxPrecise,
			},
		},
		{
			varName: "origin_id_cache_dtlb",
			meta: &samples.TypeMetadata{
				SampleType:   uarchSampleTypeDTLBMisses,
				SampleUnit:   "count",
				ReportValues: true,
				PMUEvent:     "MEM_INST_RETIRED.STLB_MISS_LOADS",
				PreciseIP:    cacheMaxPEBSPrecise,
			},
		},
	}
	for _, co := range cacheOrigins {
		id, err := origins.Register(co.meta)
		if err != nil {
			return err
		}
		if variable, ok := coll.Variables[co.varName]; ok {
			if err := variable.Set(id); err != nil {
				return fmt.Errorf("failed to set %s: %v", co.varName, err)
			}
		}
	}
	return nil
}

func cacheEntrypointProgs(enabled bool) []ProgLoaderHelper {
	return []ProgLoaderHelper{
		{Name: "cache_load_entry", NoTailCallTarget: true, Enable: enabled},
		{Name: "cache_store_entry", NoTailCallTarget: true, Enable: enabled},
		{Name: "cache_l1i_entry", NoTailCallTarget: true, Enable: enabled},
		{Name: "cache_dtlb_entry", NoTailCallTarget: true, Enable: enabled},
	}
}

type pebsAttachResult struct {
	loadEvs      []*perf.Event
	storeEvs     []*perf.Event
	loadPrecise  int
	storePrecise int
}

type freqAttachResult struct {
	events       []*perf.Event
	l1iPrecise   int
	dtlbPrecise  int
	freqBudgetHz uint64
}

// Attach opens Ice Lake PMU/PEBS events on targetCPUs and attaches the eBPF entrypoints.
func (cp *CacheProfiler) Attach(
	ctx context.Context,
	ebpfProgs map[string]*cebpf.Program,
	targetCPUs []int,
	onFallback func(PEBSFallback),
) error {
	return cp.AttachWithMatch(ctx, ebpfProgs, targetCPUs, nil, onFallback)
}

// AttachWithMatch opens Ice Lake PMU/PEBS events on targetCPUs and starts PEBS readers
// with both deferred-trace match and leaf-IP fallback callbacks.
func (cp *CacheProfiler) AttachWithMatch(
	ctx context.Context,
	ebpfProgs map[string]*cebpf.Program,
	targetCPUs []int,
	onMatched func(MatchedTrace),
	onFallback func(PEBSFallback),
) error {
	caps, ok := cp.probeHostPMU()
	if !ok {
		return nil
	}

	evSet := cp.backend.ResolveEvents(cp.sysfsRoot)
	pebsRes, err := cp.attachPEBSEvents(caps, evSet, ebpfProgs, targetCPUs)
	if err != nil {
		log.Warnf("cache profiling disabled: PEBS open failed: %v", err)
		return nil
	}

	freqRes := cp.attachFreqEvents(caps, evSet, ebpfProgs, targetCPUs)
	pebsBudget := uint64(max(int64(defaultMaxPMIRatePerSec)-int64(freqRes.freqBudgetHz), cacheMinPEBSBudgetHz))
	cp.rate.SetMaxRatePerSec(pebsBudget)

	opened := make([]*perf.Event, 0, len(pebsRes.loadEvs)+len(pebsRes.storeEvs)+len(freqRes.events))
	opened = append(opened, pebsRes.loadEvs...)
	opened = append(opened, pebsRes.storeEvs...)
	opened = append(opened, freqRes.events...)

	// Decouple reporting callbacks (which contend on pmTraceMu) from the epoll ring
	// poller and expiry worker via a bounded handoff queue so reporting stalls never
	// block mmap ring draining or correlation.
	dispatcher := newPEBSReportDispatcher(defaultPEBSReportQueueCap, onMatched, onFallback, cp.stats)
	pebsSpecs := cp.buildPEBSReaderSpecs(
		pebsRes.loadEvs, pebsRes.storeEvs, targetCPUs,
		dispatcher.enqueueMatched, dispatcher.enqueueFallback,
	)
	poller, err := newPEBSRingPoller(pebsSpecs, cachePEBSMmapPages)
	if err != nil {
		terminatePerfEvents(opened)
		log.Warnf("cache profiling disabled: PEBS epoll ring setup failed: %v", err)
		return nil
	}

	runCtx, cancel := context.WithCancel(ctx)
	cp.activateState(caps, evSet, pebsRes, freqRes, opened, cancel)
	cp.startWorkers(runCtx, poller, dispatcher, targetCPUs)
	log.Infof("cache profiling enabled on %d CPUs (backend=%s, pmu=%s, max_precise=%d, tma_l2=%v, pebs_budget=%d/s/core)",
		len(targetCPUs), cp.backendName(), caps.Model, caps.MaxPrecise, evSet.HasTopdownL2, pebsBudget)
	return nil
}

func (cp *CacheProfiler) probeHostPMU() (PMUCaps, bool) {
	if cp.backend == nil {
		cp.backend = IntelPEBSBackend{}
	}
	if !cp.backend.Supported() {
		log.Warnf("cache profiling disabled: backend %s unsupported on this host", cp.backend.Name())
		return PMUCaps{}, false
	}
	caps, err := cp.backend.ProbeCaps(cp.sysfsRoot)
	if err != nil || caps.Model == "" || caps.MaxPrecise < cacheMinPEBSPrecise {
		log.Warnf("cache profiling disabled: unsupported host PMU (caps=%+v, err=%v)", caps, err)
		return PMUCaps{}, false
	}
	return caps, true
}

func (cp *CacheProfiler) attachPEBSEvents(
	caps PMUCaps, evSet IceLakeEventSet, progs map[string]*cebpf.Program, cpus []int,
) (pebsAttachResult, error) {
	var res pebsAttachResult
	var loadErr, storeErr error

	res.loadEvs, res.loadPrecise, loadErr = cp.openPEBSEvent(pmuOpenSpec{
		cpus:       cpus,
		evSpec:     evSet.MemLoads,
		period:     cacheMemLoadsPeriod,
		maxPrecise: min(caps.MaxPrecise, cacheMaxPEBSPrecise),
		prog:       progs["cache_load_entry"],
	})
	if loadErr != nil {
		log.Warnf("cache profiling: mem-loads PEBS unavailable, continuing: %v", loadErr)
	}

	res.storeEvs, res.storePrecise, storeErr = cp.openPEBSEvent(pmuOpenSpec{
		cpus:       cpus,
		evSpec:     evSet.MemStores,
		period:     cacheMemStoresPeriod,
		maxPrecise: min(caps.MaxPrecise, cacheMaxPEBSPrecise),
		prog:       progs["cache_store_entry"],
	})
	if storeErr != nil {
		log.Warnf("cache profiling: mem-stores PEBS unavailable, continuing with load events: %v", storeErr)
	}

	if len(res.loadEvs) == 0 && len(res.storeEvs) == 0 {
		if loadErr != nil {
			return pebsAttachResult{}, loadErr
		}
		return pebsAttachResult{}, storeErr
	}
	return res, nil
}

func (cp *CacheProfiler) attachFreqEvents(
	caps PMUCaps, evSet IceLakeEventSet, progs map[string]*cebpf.Program, cpus []int,
) freqAttachResult {
	res := freqAttachResult{
		l1iPrecise:  min(caps.MaxPrecise, cacheL1IMaxPrecise),
		dtlbPrecise: min(caps.MaxPrecise, cacheMaxPEBSPrecise),
	}
	if evs, prec, err := cp.openFreqEvent(pmuOpenSpec{
		cpus: cpus, evSpec: evSet.L1IMiss, period: cacheL1IFreqHz,
		maxPrecise: min(caps.MaxPrecise, cacheL1IMaxPrecise), prog: progs["cache_l1i_entry"],
	}); err != nil {
		log.Warnf("cache profiling: %s unavailable, skipping: %v", evSet.L1IMiss.Name, err)
	} else {
		res.events = append(res.events, evs...)
		res.l1iPrecise = prec
		res.freqBudgetHz += cacheL1IFreqHz
	}

	if evs, prec, err := cp.openFreqEvent(pmuOpenSpec{
		cpus: cpus, evSpec: evSet.DTLBMiss, period: cacheDTLBFreqHz,
		maxPrecise: min(caps.MaxPrecise, cacheMaxPEBSPrecise), prog: progs["cache_dtlb_entry"],
	}); err != nil {
		log.Warnf("cache profiling: %s unavailable, skipping: %v", evSet.DTLBMiss.Name, err)
	} else {
		res.events = append(res.events, evs...)
		res.dtlbPrecise = prec
		res.freqBudgetHz += cacheDTLBFreqHz
	}
	return res
}

func (cp *CacheProfiler) activateState(
	caps PMUCaps, evSet IceLakeEventSet, pebsRes pebsAttachResult, freqRes freqAttachResult,
	opened []*perf.Event, cancel context.CancelFunc,
) {
	cp.state.mu.Lock()
	defer cp.state.mu.Unlock()
	cp.state.caps = caps
	cp.state.events = evSet
	cp.state.perfEvents = opened
	if len(pebsRes.loadEvs) > 0 {
		cp.state.loadPrecise = pebsRes.loadPrecise
	}
	if len(pebsRes.storeEvs) > 0 {
		cp.state.storePrecise = pebsRes.storePrecise
	}
	cp.state.l1iPrecise = freqRes.l1iPrecise
	cp.state.dtlbPrecise = freqRes.dtlbPrecise
	cp.state.cancel = cancel
	cp.state.active = true
	cp.publishHostSnapshotLocked()
}

func (cp *CacheProfiler) buildPEBSReaderSpecs(
	loadEvs, storeEvs []*perf.Event, cpus []int,
	onMatched func(MatchedTrace), onFallback func(PEBSFallback),
) []pebsReaderSpec {
	specs := make([]pebsReaderSpec, 0, len(loadEvs)+len(storeEvs))
	for i, ev := range loadEvs {
		var cpuID uint32
		if i < len(cpus) {
			cpuID = uint32(cpus[i])
		}
		var peerEv *perf.Event
		if i < len(storeEvs) {
			peerEv = storeEvs[i]
		}
		specs = append(specs, pebsReaderSpec{
			ev: ev, peerEv: peerEv, cpu: cpuID, op: CacheOpLoad, rate: cp.rate,
			onMatched: onMatched, onFallback: onFallback,
		})
	}
	for i, ev := range storeEvs {
		var cpuID uint32
		if i < len(cpus) {
			cpuID = uint32(cpus[i])
		}
		var peerEv *perf.Event
		if i < len(loadEvs) {
			peerEv = loadEvs[i]
		}
		specs = append(specs, pebsReaderSpec{
			ev: ev, peerEv: peerEv, cpu: cpuID, op: CacheOpStore, rate: cp.rate,
			onMatched: onMatched, onFallback: onFallback,
		})
	}
	return specs
}

func (cp *CacheProfiler) startWorkers(
	ctx context.Context, poller *pebsRingPoller, dispatcher *pebsReportDispatcher, cpus []int,
) {
	var onFallback func(PEBSFallback)
	if dispatcher != nil {
		onFallback = dispatcher.enqueueFallback
		cp.wg.Add(1)
		go func() {
			defer cp.wg.Done()
			dispatcher.run(ctx)
		}()
	}
	if poller != nil {
		cp.wg.Add(1)
		go func() {
			defer cp.wg.Done()
			poller.run(ctx, cp)
		}()
	}
	cp.startExpiryWorker(ctx, onFallback)
	cp.startTHPRefresher(ctx)
	if cp.state.events.HasTopdown && len(cpus) > 0 {
		cp.startTopdownPoller(ctx, cpus)
	}
}

func (cp *CacheProfiler) startExpiryWorker(ctx context.Context, onFallback func(PEBSFallback)) {
	cp.wg.Add(1)
	go func() {
		defer cp.wg.Done()
		ticker := time.NewTicker(cacheExpiryTickPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cp.corr.ExpireStale(monoNowNS(), onFallback)
			}
		}
	}()
}

// Close cancels all worker goroutines, waits for them to exit cleanly before
// closing/unmapping any perf events, and then releases all PMU FDs.
func (cp *CacheProfiler) Close() {
	cp.state.mu.Lock()
	cancel := cp.state.cancel
	evs := cp.state.perfEvents
	td := cp.state.topdownGroup
	cp.state.cancel = nil
	cp.state.perfEvents = nil
	cp.state.topdownGroup = nil
	cp.state.active = false
	cp.state.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	cp.wg.Wait()
	terminatePerfEvents(evs)
	terminatePerfEvents(td)
}

type rawPMUConfigurator struct {
	config uint64
}

func (r rawPMUConfigurator) Configure(a *perf.Attr) error {
	a.Type = perf.RawEvent
	a.Config = r.config
	return nil
}

type pmuOpenSpec struct {
	cpus       []int
	evSpec     RawPMUEvent
	period     uint64
	maxPrecise int
	prog       *cebpf.Program
}

type pebsReaderSpec struct {
	ev               *perf.Event
	peerEv           *perf.Event
	cpu              uint32
	op               CacheOp
	rate             *RateController
	onMatched        func(MatchedTrace)
	onFallback       func(PEBSFallback)
	readRecord       func(context.Context) (perf.Record, error)
	updatePeriod     func(uint64) error
	peerUpdatePeriod func(uint64) error
}

var unsupportedPMUErrs = []error{
	unix.EPERM, unix.EACCES, unix.ENOENT, unix.ENOTSUP, unix.EOPNOTSUPP, unix.EINVAL,
}

func isUnsupportedPMUErr(err error) bool {
	for _, target := range unsupportedPMUErrs {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

func (cp *CacheProfiler) openPEBSEvent(spec pmuOpenSpec) ([]*perf.Event, int, error) {
	if spec.prog == nil {
		return nil, 0, fmt.Errorf("missing eBPF program for %s", spec.evSpec.Name)
	}
	for prec := spec.maxPrecise; prec >= cacheMinPEBSPrecise; prec-- {
		attr := buildPEBSAttr(spec.evSpec, spec.period, prec)
		evs, err := openPerfOnCPUs(attr, spec.cpus, uint32(spec.prog.FD()))
		if err == nil {
			return evs, prec, nil
		}
		if !isUnsupportedPMUErr(err) {
			return nil, 0, err
		}
	}
	return nil, 0, fmt.Errorf("unable to open PEBS event %s: %w", spec.evSpec.Name, unix.ENOTSUP)
}

func buildPEBSAttr(evSpec RawPMUEvent, period uint64, prec int) *perf.Attr {
	attr := &perf.Attr{
		Type:    perf.RawEvent,
		Config:  evSpec.Config,
		Config1: evSpec.Config1,
		Sample:  period,
		ClockID: unix.CLOCK_MONOTONIC,
		SampleFormat: perf.SampleFormat{
			IP: true, Tid: true, Time: true, Addr: true,
			// Callchain is required: precise_ip + bpf_get_stack returns EPROTO without PERF_SAMPLE_CALLCHAIN.
			CPU: true, Weight: true, DataSource: true, Callchain: true,
		},
		Options: perf.Options{
			PreciseIP:  perf.Skid(prec),
			UseClockID: true,
		},
	}
	attr.SetWakeupEvents(cachePEBSWakeupEvents)
	return attr
}

func (cp *CacheProfiler) openFreqEvent(spec pmuOpenSpec) ([]*perf.Event, int, error) {
	if spec.prog == nil {
		return nil, 0, fmt.Errorf("missing eBPF program for %s", spec.evSpec.Name)
	}
	var lastErr error
	for _, prec := range []int{spec.maxPrecise, 0} {
		attr := &perf.Attr{
			Type:    perf.RawEvent,
			Config:  spec.evSpec.Config,
			Config1: spec.evSpec.Config1,
			SampleFormat: perf.SampleFormat{
				Callchain: prec > 0,
			},
			Options: perf.Options{PreciseIP: perf.Skid(prec)},
		}
		attr.SetSampleFreq(spec.period)
		evs, err := openPerfOnCPUs(attr, spec.cpus, uint32(spec.prog.FD()))
		if err == nil {
			return evs, prec, nil
		}
		lastErr = err
		if errors.Is(err, unix.EINVAL) {
			log.Warnf("cache profiling: %s open with precise_ip=%d returned EINVAL: %v",
				spec.evSpec.Name, prec, err)
		}
	}
	if lastErr == nil {
		lastErr = unix.ENOTSUP
	}
	return nil, 0, fmt.Errorf("unable to open frequency event %s: %w", spec.evSpec.Name, lastErr)
}

func openPerfOnCPUs(attr *perf.Attr, cpus []int, progFD uint32) ([]*perf.Event, error) {
	evs := make([]*perf.Event, 0, len(cpus))
	for _, cpuID := range cpus {
		ev, err := perf.Open(attr, perf.AllThreads, cpuID, nil)
		if err != nil {
			terminatePerfEvents(evs)
			return nil, err
		}
		if err := ev.SetBPF(progFD); err != nil {
			_ = ev.Close()
			terminatePerfEvents(evs)
			return nil, err
		}
		evs = append(evs, ev)
	}
	return evs, nil
}

func (cp *CacheProfiler) startPEBSReader(ctx context.Context, spec pebsReaderSpec) {
	readFn := spec.readRecord
	if readFn == nil && spec.ev != nil {
		readFn = spec.ev.ReadRecord
	}
	if readFn == nil {
		return
	}
	cp.wg.Add(1)
	go func() {
		defer cp.wg.Done()
		consecutiveErrs := 0
		for {
			rec, err := readFn(ctx)
			if err != nil {
				if !shouldContinueAfterReadErr(ctx, err, spec, &consecutiveErrs) {
					return
				}
				continue
			}
			consecutiveErrs = 0
			cp.handlePEBSRecord(rec, spec)
		}
	}()
}

func shouldContinueAfterReadErr(
	ctx context.Context, err error, spec pebsReaderSpec, consecutiveErrs *int,
) bool {
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
		return true
	}
	if errors.Is(err, perf.ErrDisabled) || errors.Is(err, unix.EBADF) {
		log.Warnf("cache profiling: PEBS reader (cpu=%d, op=%s) stopping: %v", spec.cpu, spec.op, err)
		return false
	}
	*consecutiveErrs++
	log.Warnf("cache profiling: transient PEBS ReadRecord error (cpu=%d, op=%s, count=%d): %v",
		spec.cpu, spec.op, *consecutiveErrs, err)
	if *consecutiveErrs >= maxConsecutiveReadErrs {
		log.Errorf("cache profiling: PEBS reader (cpu=%d, op=%s) exiting after %d consecutive errors",
			spec.cpu, spec.op, *consecutiveErrs)
		return false
	}
	timer := time.NewTimer(cacheReadErrBackoff)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (cp *CacheProfiler) dispatchDecodedPEBSRecord(rec decodedPEBSRecord, spec pebsReaderSpec) {
	switch rec.recType {
	case perfRecordTypeSample:
		cp.handlePEBSSample(rec.sample, spec)
	case perfRecordTypeLost:
		cp.handlePEBSLost(rec.lost, spec)
	case perfRecordTypeLostSamples:
		cp.handlePEBSHardwareLost(rec.lost, spec)
	case perfRecordTypeThrottle:
		// Use consistent monotonic accounting time rather than per-ring event time
		// so out-of-order ring records cannot rewind throttle cooldowns.
		cp.handlePEBSThrottle(cp.nowNS(), spec)
	}
}

func (cp *CacheProfiler) handlePEBSRecord(rec perf.Record, spec pebsReaderSpec) {
	switch sample := rec.(type) {
	case *perf.SampleRecord:
		cp.handlePEBSSample(PEBSRecord{
			KtimeNS: sample.Time, IP: sample.IP, Addr: sample.Addr,
			DataSrc: uint64(sample.DataSource), Weight: sample.Weight,
			PID: sample.Pid, TID: sample.Tid, CPU: sample.CPU, Op: spec.op,
		}, spec)
	case *perf.LostRecord:
		cp.handlePEBSLost(sample.Lost, spec)
	case *perf.LostSamplesRecord:
		cp.handlePEBSHardwareLost(sample.Lost, spec)
	case *perf.ThrottleRecord:
		cp.handlePEBSThrottle(cp.nowNS(), spec)
	}
}

func (cp *CacheProfiler) handlePEBSSample(rec PEBSRecord, spec pebsReaderSpec) {
	cp.stats.PMIsReceived.Add(1)
	cp.corr.InsertPEBSWithMatch(rec, spec.onMatched, spec.onFallback)
	// Use consistent monotonic accounting time for shared rate/throttle windows
	// while retaining rec.KtimeNS strictly for PEBS-to-eBPF trace correlation.
	cp.applyRateBackoff(RateSample{
		CPU: rec.CPU, NowNS: cp.nowNS(), Count: 1, Op: spec.op,
	}, spec)
}

func (cp *CacheProfiler) handlePEBSLost(lost uint64, spec pebsReaderSpec) {
	cp.stats.MmapLostRecords.Add(lost)
	cp.applyRateBackoff(RateSample{
		CPU: spec.cpu, NowNS: cp.nowNS(), Count: lost, Op: spec.op,
	}, spec)
}

func (cp *CacheProfiler) handlePEBSHardwareLost(lost uint64, spec pebsReaderSpec) {
	cp.stats.HardwareLostSamples.Add(lost)
	cp.applyRateBackoff(RateSample{
		CPU: spec.cpu, NowNS: cp.nowNS(), Count: lost, Op: spec.op,
	}, spec)
}

func (cp *CacheProfiler) handlePEBSThrottle(nowNS uint64, spec pebsReaderSpec) {
	cp.stats.ThrottleEvents.Add(1)
	if spec.rate == nil {
		return
	}
	hasPeer := spec.peerUpdatePeriod != nil || spec.peerEv != nil
	targetOp, nextPeriod, shouldBackoff := spec.rate.CheckThrottleBackoffTarget(spec.cpu, spec.op, nowNS, hasPeer)
	if !shouldBackoff {
		return
	}
	cp.commitTargetPeriodUpdate(spec.cpu, targetOp, nextPeriod, spec, "kernel PMU throttle")
}

func (cp *CacheProfiler) applyRateBackoff(rs RateSample, spec pebsReaderSpec) {
	if spec.rate == nil {
		return
	}
	hasPeer := spec.peerUpdatePeriod != nil || spec.peerEv != nil
	targetOp, nextPeriod, shouldBackoff := spec.rate.CheckBackoffTarget(rs, hasPeer)
	if !shouldBackoff {
		return
	}
	cp.commitTargetPeriodUpdate(rs.CPU, targetOp, nextPeriod, spec, "rate budget exceeded")
}

func (cp *CacheProfiler) commitTargetPeriodUpdate(
	cpu uint32, targetOp CacheOp, nextPeriod uint64, spec pebsReaderSpec, reason string,
) {
	var updateFn func(uint64) error
	if targetOp == spec.op {
		updateFn = spec.updatePeriod
		if updateFn == nil && spec.ev != nil {
			updateFn = spec.ev.UpdatePeriod
		}
	} else {
		updateFn = spec.peerUpdatePeriod
		if updateFn == nil && spec.peerEv != nil {
			updateFn = spec.peerEv.UpdatePeriod
		}
		reason += " (peer stream)"
	}
	if updateFn != nil {
		if err := updateFn(nextPeriod); err != nil {
			log.Warnf("cache profiling: failed to update period on CPU %d (op=%s) to %d (%s): %v",
				cpu, targetOp, nextPeriod, reason, err)
			return
		}
	}
	spec.rate.CommitPeriod(cpu, targetOp, nextPeriod)
	log.Warnf("cache profiling: CPU %d (op=%s) %s; backed off period to %d",
		cpu, targetOp, reason, nextPeriod)
}

func monoNowNS() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Nano())
}

type topdownLeader struct {
	ev    *perf.Event
	hasL2 bool
}

func (cp *CacheProfiler) startTopdownPoller(ctx context.Context, cpus []int) {
	leaders := make([]topdownLeader, 0, len(cpus))
	rawEvents := make([]*perf.Event, 0, len(cpus))
	for _, cpuID := range cpus {
		leader, hasL2, err := cp.openTopdownGroup(cpuID)
		if err != nil {
			log.Debugf("cache profiling: topdown counting group unavailable on CPU %d: %v", cpuID, err)
			continue
		}
		leaders = append(leaders, topdownLeader{ev: leader, hasL2: hasL2})
		rawEvents = append(rawEvents, leader)
	}
	if len(leaders) == 0 {
		log.Warnf("cache profiling: topdown counting group unavailable on all %d CPUs", len(cpus))
		return
	}
	cp.state.mu.Lock()
	cp.state.topdownGroup = append(cp.state.topdownGroup, rawEvents...)
	cp.state.mu.Unlock()

	cp.wg.Add(1)
	go cp.runTopdownLoop(ctx, leaders)
}

func (cp *CacheProfiler) openTopdownGroup(cpuID int) (*perf.Event, bool, error) {
	l1Events := []RawPMUEvent{
		cp.state.events.TopdownSlots,
		cp.state.events.TopdownRetiring,
		cp.state.events.TopdownBEBound,
		cp.state.events.TopdownFEBound,
		cp.state.events.TopdownBadSpec,
	}
	if cp.state.events.HasTopdownL2 {
		l2Events := append(slices.Clone(l1Events),
			cp.state.events.TopdownMemBound,
			cp.state.events.TopdownFetchLat,
		)
		if leader, err := openRawPerfGroup(cpuID, l2Events); err == nil {
			return leader, true, nil
		}
	}
	leader, err := openRawPerfGroup(cpuID, l1Events)
	return leader, false, err
}

func openRawPerfGroup(cpuID int, events []RawPMUEvent) (*perf.Event, error) {
	group := &perf.Group{
		CountFormat: perf.CountFormat{Enabled: true, Running: true, ID: true},
	}
	for _, ev := range events {
		group.Add(rawPMUConfigurator{config: ev.Config})
	}
	return group.Open(perf.AllThreads, cpuID)
}

func (cp *CacheProfiler) runTopdownLoop(ctx context.Context, leaders []topdownLeader) {
	defer cp.wg.Done()
	ticker := time.NewTicker(cacheTopdownPollPeriod)
	defer ticker.Stop()

	prev := make([][topdownL2CounterCount]uint64, len(leaders))
	hasPrev := make([]bool, len(leaders))
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if snap := pollTopdownLeaders(leaders, prev, hasPrev); snap.Valid {
				cp.updateTopdownSnapshot(snap)
			}
		}
	}
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func roundTopdownSnapshot(snap TopdownSnapshot) TopdownSnapshot {
	snap.RetiringPct = round1(snap.RetiringPct)
	snap.BEBoundPct = round1(snap.BEBoundPct)
	snap.FEBoundPct = round1(snap.FEBoundPct)
	snap.BadSpecPct = round1(snap.BadSpecPct)
	if snap.HasL2 {
		snap.MemBoundPct = round1(snap.MemBoundPct)
		snap.CoreBoundPct = round1(max(0.0, snap.BEBoundPct-snap.MemBoundPct))
		snap.FetchLatencyPct = round1(snap.FetchLatencyPct)
		snap.FetchBandwidthPct = round1(max(0.0, snap.FEBoundPct-snap.FetchLatencyPct))
	}
	return snap
}

// updateTopdownSnapshot rounds percentages to 1 decimal place and skips
// bumping attrGen / republishing host snapshots when the rounded reading is unchanged.
func (cp *CacheProfiler) updateTopdownSnapshot(snap TopdownSnapshot) bool {
	if !snap.Valid {
		return false
	}
	rounded := roundTopdownSnapshot(snap)
	cp.state.mu.Lock()
	defer cp.state.mu.Unlock()
	if cp.state.topdown == rounded {
		return false
	}
	cp.state.topdown = rounded
	cp.publishHostSnapshotLocked()
	return true
}

func pollTopdownLeaders(
	leaders []topdownLeader,
	prev [][topdownL2CounterCount]uint64,
	hasPrev []bool,
) TopdownSnapshot {
	var totalDeltas [topdownL2CounterCount]uint64
	allL2 := len(leaders) > 0
	for i, leader := range leaders {
		if !leader.hasL2 {
			allL2 = false
		}
		count := topdownCounterCount
		if leader.hasL2 {
			count = topdownL2CounterCount
		}
		curr, ok := readTopdownCounters(leader.ev, count)
		if !ok {
			continue
		}
		if hasPrev[i] && curr[topdownIdxSlots] > prev[i][topdownIdxSlots] {
			for k := range count {
				if curr[k] >= prev[i][k] {
					totalDeltas[k] += curr[k] - prev[i][k]
				}
			}
		}
		prev[i] = curr
		hasPrev[i] = true
	}
	var zero [topdownL2CounterCount]uint64
	return ComputeTopdownDeltasL2(zero, totalDeltas, allL2)
}

func readTopdownCounters(leader *perf.Event, count int) ([topdownL2CounterCount]uint64, bool) {
	var out [topdownL2CounterCount]uint64
	gc, err := leader.ReadGroupCount()
	if err != nil || len(gc.Values) < count {
		return out, false
	}
	for i := range count {
		out[i] = gc.Values[i].Value
	}
	return out, true
}
