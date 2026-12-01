// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	cebpf "github.com/cilium/ebpf"
	"github.com/elastic/go-perf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/times"
)

type captureProfilesConsumer struct {
	ch chan pprofile.Profiles
}

func (c *captureProfilesConsumer) Capabilities() consumer.Capabilities {
	return consumer.Capabilities{}
}

func (c *captureProfilesConsumer) ConsumeProfiles(_ context.Context, ld pprofile.Profiles) error {
	cp := pprofile.NewProfiles()
	ld.CopyTo(cp)
	select {
	case c.ch <- cp:
	default:
	}
	return nil
}

func TestCachePipelineEndToEndOTLP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Prepare fake /proc/<pid>/smaps_rollup for THP percent = 4.0%.
	procRoot := t.TempDir()
	pidDir := filepath.Join(procRoot, "42")
	require.NoError(t, os.MkdirAll(pidDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pidDir, "smaps_rollup"),
		[]byte("Rss:               10000 kB\nAnonHugePages:       400 kB\n"), 0o600))

	// Configure real CollectorReporter with CacheSampleAttrProducer.
	next := &captureProfilesConsumer{ch: make(chan pprofile.Profiles, 4)}
	rep, err := reporter.NewCollector(&reporter.Config{
		Name:                "ebpf-profiler-test",
		Version:             "0.1",
		ReportInterval:      20 * time.Millisecond,
		SamplesPerSecond:    20,
		ExtraSampleAttrProd: &samples.CacheSampleAttrProducer{},
	}, next)
	require.NoError(t, err)
	require.NoError(t, rep.Start(ctx))
	defer rep.Stop()

	// Register Contract 1 cache origins.
	origins := &originRegistry{}
	loadType := &samples.TypeMetadata{
		SampleType: "uarch_memory_load_latency", SampleUnit: "cycles", ReportValues: true,
		Period: cacheMemLoadsPeriod, PMUEvent: "mem-loads (ldlat=30)", PreciseIP: cacheMaxPEBSPrecise,
	}
	storeType := &samples.TypeMetadata{
		SampleType: "uarch_memory_store_samples", SampleUnit: "count", ReportValues: true,
		Period: cacheMemStoresPeriod, PMUEvent: "mem-stores", PreciseIP: cacheMaxPEBSPrecise,
	}
	l1iType := &samples.TypeMetadata{
		SampleType: "uarch_icache_misses", SampleUnit: "count", ReportValues: true,
		PMUEvent: "FRONTEND_RETIRED.L1I_MISS", PreciseIP: cacheL1IMaxPrecise,
	}
	dtlbType := &samples.TypeMetadata{
		SampleType: "uarch_dtlb_misses", SampleUnit: "count", ReportValues: true,
		PMUEvent: "MEM_INST_RETIRED.STLB_MISS_LOADS", PreciseIP: cacheMaxPEBSPrecise,
	}
	loadOrigin, err := origins.Register(loadType)
	require.NoError(t, err)
	storeOrigin, err := origins.Register(storeType)
	require.NoError(t, err)
	l1iOrigin, err := origins.Register(l1iType)
	require.NoError(t, err)
	dtlbOrigin, err := origins.Register(dtlbType)
	require.NoError(t, err)

	// Set up CacheProfiler with deterministic LineHasher, PMU caps, and Topdown snapshot.
	hasher := NewLineHasherWithKey(0x0102030405060708, 0x1112131415161718)
	stats := &CacheStats{}
	cp := &CacheProfiler{
		sysfsRoot: t.TempDir(),
		procRoot:  procRoot,
		stats:     stats,
		corr:      NewPEBSCorrelator(8, hasher, stats),
		thpCache:  make(map[int]*thpCacheEntry),
	}
	cp.state.caps = PMUCaps{Model: "icelake", MaxPrecise: 3}
	cp.state.topdown = TopdownSnapshot{
		RetiringPct: 28.0, BEBoundPct: 46.0, FEBoundPct: 18.0, BadSpecPct: 8.0,
		MemBoundPct: 37.5, CoreBoundPct: 8.5, FetchLatencyPct: 13.0, FetchBandwidthPct: 5.0,
		MaxLevel: 2, Valid: true, HasL2: true,
	}
	cp.state.active = true
	// Register PID 42 and populate THP cache off the hot path (F-7).
	cp.cachedTHPPercent(42)
	cp.RefreshTHPCache(time.Now())

	trc := &Tracer{
		origins:       origins,
		traceReporter: rep,
	}
	trc.cacheProfiler.Store(cp)

	// Insert PEBS load/HITM record (DRAM, HITM, LOAD, weight=198) and store record.
	dramHitmRaw := uint64((perfMemOpLoad << perfMemOpShift) | (perfMemLvlLocRAM << perfMemLvlShift) | (perfMemSnoopHITM << perfMemSnoopShift))
	l3StoreRaw := uint64((perfMemOpStore << perfMemOpShift) | (perfMemLvlL3 << perfMemLvlShift))

	cp.Correlator().InsertPEBS(PEBSRecord{
		KtimeNS: 1_000_000, IP: 0x401234, Addr: 0x7fff12345600,
		DataSrc: dramHitmRaw, Weight: 198, PID: 42, TID: 101, CPU: 3, Op: CacheOpLoad,
	}, trc.handlePEBSFallback)
	cp.Correlator().InsertPEBS(PEBSRecord{
		KtimeNS: 2_000_000, IP: 0x405678, Addr: 0x7fff12345640,
		DataSrc: l3StoreRaw, Weight: 45, PID: 42, TID: 101, CPU: 5, Op: CacheOpStore,
	}, trc.handlePEBSFallback)

	reportEnriched := func(origin uint16, ktime int64, cpu uint32, ip uint64) {
		pt := origins.lookup(origin)
		bpfTrace := &libpf.EbpfTrace{
			PID: 42, TID: 101, CpuID: cpu, KTime: ktime, Origin: origin, Value: 0,
			NumKernelFrames: 1, FrameData: []uint64{ip},
		}
		cacheMeta, extraRes, extraGen, emit := trc.enrichCacheTrace(bpfTrace, pt)
		require.True(t, emit)
		require.NotNil(t, cacheMeta)
		require.NotZero(t, bpfTrace.Value, "sample value must never be 0 for %s", pt.SampleType)

		trace := &libpf.Trace{}
		trace.Frames.Append(&libpf.Frame{Type: libpf.NativeFrame, AddressOrLineno: libpf.AddressOrLineno(ip)})
		meta := &samples.TraceEventMeta{
			Timestamp:             libpf.UnixTime64(times.KTime(bpfTrace.KTime).UnixNano()),
			PID:                   bpfTrace.PID,
			TID:                   bpfTrace.TID,
			CPU:                   bpfTrace.CpuID,
			ProfileType:           pt,
			CacheMeta:             cacheMeta,
			Value:                 bpfTrace.Value,
			CacheResourceAttrs:    extraRes,
			CacheResourceAttrsGen: extraGen,
		}
		require.NoError(t, rep.ReportTraceEvent(trace, meta))
	}

	reportEnriched(loadOrigin, 1_020_000, 3, 0x401234)
	reportEnriched(storeOrigin, 2_010_000, 5, 0x405678)
	reportEnriched(l1iOrigin, 3_000_000, 2, 0x409999)
	reportEnriched(dtlbOrigin, 4_000_000, 4, 0x40aaaa)

	// Also exercise PEBS fallback expiry (>500µs unmatched) via non-nil onFallback handler.
	cp.Correlator().InsertPEBS(PEBSRecord{
		KtimeNS: 5_000_000_000, IP: 0x40bbbb, Addr: 0x7fff12345680,
		DataSrc: dramHitmRaw, Weight: 222, PID: 42, TID: 102, CPU: 1, Op: CacheOpLoad,
	}, trc.handlePEBSFallback)
	cp.Correlator().InsertPEBS(PEBSRecord{
		KtimeNS: 5_700_000_000, IP: 0x40cccc, Addr: 0x7fff123456c0,
		DataSrc: dramHitmRaw, Weight: 111, PID: 42, TID: 102, CPU: 1, Op: CacheOpLoad,
	}, trc.handlePEBSFallback)
	assert.Equal(t, uint64(1), stats.LeafIPFallbacks.Load())

	var profiles pprofile.Profiles
	select {
	case profiles = <-next.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for CollectorReporter to emit OTLP profiles")
	}

	require.GreaterOrEqual(t, profiles.ResourceProfiles().Len(), 1)
	rAttrs := profiles.ResourceProfiles().At(0).Resource().Attributes()

	backend, ok := rAttrs.Get("uarch.backend")
	require.True(t, ok)
	assert.Equal(t, "intel_pebs", backend.Str())

	pmuModel, ok := rAttrs.Get("uarch.pmu_model")
	require.True(t, ok)
	assert.Equal(t, "icelake", pmuModel.Str())

	tmaMaxLevel, ok := rAttrs.Get("uarch.tma.max_level")
	require.True(t, ok)
	assert.Equal(t, int64(2), tmaMaxLevel.Int())

	beBound, ok := rAttrs.Get("uarch.tma.backend_bound_pct")
	require.True(t, ok)
	assert.InDelta(t, 46.0, beBound.Double(), 0.001)

	memBound, ok := rAttrs.Get("uarch.tma.memory_bound_pct")
	require.True(t, ok)
	assert.InDelta(t, 37.5, memBound.Double(), 0.001)

	coreBound, ok := rAttrs.Get("uarch.tma.core_bound_pct")
	require.True(t, ok)
	assert.InDelta(t, 8.5, coreBound.Double(), 0.001)

	thpPct, ok := rAttrs.Get("memory.thp.anon_hugepages_pct")
	require.True(t, ok)
	assert.InDelta(t, 4.0, thpPct.Double(), 0.001)

	dic := profiles.Dictionary()
	strTable := dic.StringTable()
	attrTable := dic.AttributeTable()
	profs := profiles.ResourceProfiles().At(0).ScopeProfiles().At(0).Profiles()
	require.Equal(t, 4, profs.Len())

	wantLineHash := FormatLineHash(hasher.HashAddrPID(42, 0x7fff12345600))
	foundCorrelatedLoad := false
	foundFallbackLoad := false

	for i := range profs.Len() {
		pr := profs.At(i)
		st := strTable.At(int(pr.SampleType().TypeStrindex()))
		for s := range pr.Samples().Len() {
			smp := pr.Samples().At(s)
			require.GreaterOrEqual(t, smp.Values().Len(), 1)
			val := smp.Values().At(0)
			assert.Positive(t, val, "sample value must be positive for %s", st)

			attrs := map[string]string{}
			for j := range smp.AttributeIndices().Len() {
				kv := attrTable.At(int(smp.AttributeIndices().At(j)))
				attrs[strTable.At(int(kv.KeyStrindex()))] = kv.Value().AsString()
			}

			switch st {
			case "uarch_memory_load_latency":
				if val == 198 {
					foundCorrelatedLoad = true
					assert.Equal(t, "local_dram", attrs["mem.level"])
					assert.Equal(t, "peer_modified", attrs["mem.coherence"])
					assert.Equal(t, "load", attrs["mem.op"])
					assert.Equal(t, "128", attrs["mem.latency_cycles"])
					assert.Equal(t, wantLineHash, attrs["mem.line_hash"])
					assert.Equal(t, "3", attrs["cpu.id"])
				} else if val == 222 {
					foundFallbackLoad = true
					assert.Equal(t, "local_dram", attrs["mem.level"])
					assert.Equal(t, "peer_modified", attrs["mem.coherence"])
					assert.Equal(t, "1", attrs["cpu.id"])
				}
			case "uarch_memory_store_samples", "uarch_icache_misses", "uarch_dtlb_misses":
				assert.Equal(t, int64(1), val)
			}
		}
	}

	assert.True(t, foundCorrelatedLoad, "expected correlated uarch_memory_load_latency sample with value=198")
	assert.True(t, foundFallbackLoad, "expected fallback uarch_memory_load_latency sample with value=222")
}

func TestHandlePEBSRecordPerCPUPeriodUpdate(t *testing.T) {
	cp, err := NewCacheProfiler(4)
	require.NoError(t, err)

	var clockNS uint64
	cp.clock = func() uint64 { return clockNS }

	// 1. Failed UpdatePeriod ioctl must NOT mutate period or increment BackoffEvents (F-6).
	failSpec := pebsReaderSpec{
		cpu:  1,
		op:   CacheOpLoad,
		rate: cp.rate,
		updatePeriod: func(uint64) error {
			return unix.EINVAL
		},
	}
	for i := range 1001 {
		clockNS = 1_000_000_000
		if i == 1000 {
			clockNS = 6_000_000_000
		}
		cp.handlePEBSRecord(&perf.SampleRecord{
			Time: clockNS, IP: 0x401000, Addr: 0x1000, Weight: 50, Pid: 10, Tid: 10, CPU: 1,
		}, failSpec)
	}
	assert.Equal(t, uint64(cacheMemLoadsPeriod), cp.rate.CurrentPeriodForOp(1, CacheOpLoad))
	assert.Equal(t, uint64(0), cp.stats.BackoffEvents.Load())

	// 2. Successful UpdatePeriod ioctl commits backoff on CPU 2 only.
	var updatedPeriods []uint64
	spec := pebsReaderSpec{
		cpu:  2,
		op:   CacheOpLoad,
		rate: cp.rate,
		updatePeriod: func(p uint64) error {
			updatedPeriods = append(updatedPeriods, p)
			return nil
		},
	}
	for i := range 1001 {
		clockNS = 1_000_000_000
		if i == 1000 {
			clockNS = 6_000_000_000
		}
		cp.handlePEBSRecord(&perf.SampleRecord{
			Time: clockNS, IP: 0x401000, Addr: 0x1000, Weight: 50, Pid: 10, Tid: 10, CPU: 2,
		}, spec)
	}
	require.Equal(t, []uint64{2 * cacheMemLoadsPeriod}, updatedPeriods)
	assert.Equal(t, uint64(2*cacheMemLoadsPeriod), cp.rate.CurrentPeriodForOp(2, CacheOpLoad))
	assert.Equal(t, uint64(cacheMemLoadsPeriod), cp.rate.CurrentPeriodForOp(0, CacheOpLoad))
	assert.Equal(t, uint64(1), cp.stats.BackoffEvents.Load())

	// 3. LostRecord increments MmapLostRecords and counts toward rate budget (F-6).
	cp.handlePEBSRecord(&perf.LostRecord{Lost: 42}, spec)
	assert.Equal(t, uint64(42), cp.stats.MmapLostRecords.Load())
}

func TestCacheProfilerAttachBestEffort(t *testing.T) {
	// Fake Ice Lake sysfs so probeHostPMU succeeds, but pass empty ebpfProgs so
	// attachPEBSEvents returns a non-errno failure ("missing eBPF program").
	// Attach must still be best-effort: log warning, return nil, Active() == false.
	sysfsRoot := t.TempDir()
	capsDir := filepath.Join(sysfsRoot, "bus", "event_source", "devices", "cpu", "caps")
	require.NoError(t, os.MkdirAll(capsDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(capsDir, "pmu_name"), []byte("icelake\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(capsDir, "max_precise"), []byte("3\n"), 0o600))

	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)
	cp.sysfsRoot = sysfsRoot

	err = cp.Attach(context.Background(), map[string]*cebpf.Program{}, []int{0}, nil)
	assert.NoError(t, err)
	assert.False(t, cp.Active())
}

func TestCachePipelineTraceFirstNoDuplicate(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	next := &captureProfilesConsumer{ch: make(chan pprofile.Profiles, 4)}
	rep, err := reporter.NewCollector(&reporter.Config{
		Name:                "ebpf-profiler-test",
		Version:             "0.1",
		ReportInterval:      20 * time.Millisecond,
		SamplesPerSecond:    20,
		ExtraSampleAttrProd: &samples.CacheSampleAttrProducer{},
	}, next)
	require.NoError(t, err)
	require.NoError(t, rep.Start(ctx))
	defer rep.Stop()

	origins := &originRegistry{}
	loadType := &samples.TypeMetadata{
		SampleType: "uarch_memory_load_latency", SampleUnit: "cycles", ReportValues: true,
		Period: cacheMemLoadsPeriod, PMUEvent: "mem-loads (ldlat=30)", PreciseIP: cacheMaxPEBSPrecise,
	}
	loadOrigin, err := origins.Register(loadType)
	require.NoError(t, err)

	cp, err := NewCacheProfiler(4)
	require.NoError(t, err)
	cp.state.active = true

	trc := &Tracer{origins: origins, traceReporter: rep}
	trc.cacheProfiler.Store(cp)

	// Trace arrives BEFORE PEBS record -> deferred, emit == false (no fake value 1).
	bpfTrace := &libpf.EbpfTrace{
		PID: 77, TID: 88, CpuID: 2, KTime: 10_000_000, Origin: loadOrigin,
		NumKernelFrames: 1, FrameData: []uint64{0x405555},
	}
	meta, res, _, emit := trc.enrichCacheTrace(bpfTrace, loadType)
	assert.False(t, emit, "unmatched PEBS trace must be deferred, not emitted with fake value 1")
	assert.Nil(t, meta)
	assert.Nil(t, res)

	// PEBS arrives 30µs later -> joins with deferred trace and emits exactly 1 sample.
	dramRaw := uint64((perfMemOpLoad << perfMemOpShift) | (perfMemLvlLocRAM << perfMemLvlShift) | (perfMemSnoopHITM << perfMemSnoopShift))
	cp.Correlator().InsertPEBSWithMatch(PEBSRecord{
		KtimeNS: 10_030_000, IP: 0x405555, Addr: 0x7fff00001000,
		DataSrc: dramRaw, Weight: 240, PID: 77, TID: 88, CPU: 2, Op: CacheOpLoad,
	}, trc.handleMatchedDeferredTrace, trc.handlePEBSFallback)

	// Expire stale well past 500µs -> zero fallbacks.
	cp.Correlator().ExpireStale(12_000_000_000, trc.handlePEBSFallback)
	assert.Equal(t, uint64(1), cp.Stats().CorrelatedHits.Load())
	assert.Equal(t, uint64(0), cp.Stats().LeafIPFallbacks.Load())

	var profiles pprofile.Profiles
	select {
	case profiles = <-next.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for deferred trace OTLP export")
	}
	profs := profiles.ResourceProfiles().At(0).ScopeProfiles().At(0).Profiles()
	require.Equal(t, 1, profs.Len())
	require.Equal(t, 1, profs.At(0).Samples().Len())
	assert.Equal(t, int64(240), profs.At(0).Samples().At(0).Values().At(0))
}

func TestEnrichCacheTraceSkipsNonCacheTypes(t *testing.T) {
	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)
	cp.state.caps = PMUCaps{Model: "icelake", MaxPrecise: 3}
	cp.state.active = true

	trc := &Tracer{}
	trc.cacheProfiler.Store(cp)

	cpuType := &samples.TypeMetadata{SampleType: "samples", SampleUnit: "count"}
	bpfTrace := &libpf.EbpfTrace{PID: 42, TID: 42, CpuID: 0, KTime: 1_000_000}
	meta, extraRes, _, emit := trc.enrichCacheTrace(bpfTrace, cpuType)
	assert.True(t, emit)
	assert.Nil(t, meta)
	assert.Nil(t, extraRes, "non-cache traces must not receive cache resource attributes")
}

func TestTHPCacheOffHotPathBoundedAndEvicted(t *testing.T) {
	procRoot := t.TempDir()
	pidDir := filepath.Join(procRoot, "123")
	require.NoError(t, os.MkdirAll(pidDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pidDir, "smaps_rollup"),
		[]byte("Rss:               20000 kB\nAnonHugePages:      2000 kB\n"), 0o600))

	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)
	cp.procRoot = procRoot

	// Hot path lookup must NOT read /proc synchronously.
	pct, ok := cp.cachedTHPPercent(123)
	assert.False(t, ok)
	assert.Zero(t, pct)

	// Background RefreshTHPCache populates the entry.
	base := time.Now()
	cp.RefreshTHPCache(base)
	pct, ok = cp.cachedTHPPercent(123)
	require.True(t, ok)
	assert.InDelta(t, 10.0, pct, 0.001)

	// Evicts stale entries older than 2 * cacheTHPCacheTTL.
	cp.RefreshTHPCache(base.Add(3 * cacheTHPCacheTTL))
	cp.thpMu.Lock()
	_, stillPresent := cp.thpCache[123]
	cp.thpMu.Unlock()
	assert.False(t, stillPresent, "stale THP cache entry must be evicted")
}

func TestPEBSReaderTransientErrorsAndCleanClose(t *testing.T) {
	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)

	runCtx, cancel := context.WithCancel(context.Background())
	cp.state.mu.Lock()
	cp.state.cancel = cancel
	cp.state.active = true
	cp.state.mu.Unlock()

	var calls atomic.Int32
	var receivedSample atomic.Bool
	spec := pebsReaderSpec{
		cpu:  0,
		op:   CacheOpLoad,
		rate: cp.rate,
		readRecord: func(ctx context.Context) (perf.Record, error) {
			n := calls.Add(1)
			switch n {
			case 1:
				return nil, unix.EINTR
			case 2:
				return nil, unix.EAGAIN
			case 3:
				return nil, errors.New("transient ring error")
			case 4:
				receivedSample.Store(true)
				return &perf.SampleRecord{Time: 1_000_000, IP: 0x401000, Weight: 99, Pid: 10, Tid: 10, CPU: 0}, nil
			default:
				<-ctx.Done()
				return nil, ctx.Err()
			}
		},
	}

	cp.startPEBSReader(runCtx, spec)
	cp.startExpiryWorker(runCtx, nil)
	cp.startTHPRefresher(runCtx)

	require.Eventually(t, func() bool {
		return receivedSample.Load() && cp.Stats().PMIsReceived.Load() == 1
	}, 2*time.Second, 5*time.Millisecond, "PEBS reader must recover from transient errors")

	// Close must cancel workers, wait for wg.Wait(), and be idempotent.
	cp.Close()
	cp.Close()
	assert.False(t, cp.Active())
}

func TestAttachCacheProfilerBestEffortInvalidCPUs(t *testing.T) {
	trc := &Tracer{}
	// Request an out-of-range CPU ID so intersectCPURanges returns an error;
	// AttachCacheProfiler must log and return nil (F-5).
	err := trc.AttachCacheProfiler(context.Background(), []int{999999})
	assert.NoError(t, err)
	assert.Nil(t, trc.CacheProfiler())
}

func TestCacheResourceAttrsDoNotFlapOnCPUClockTrace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	next := &captureProfilesConsumer{ch: make(chan pprofile.Profiles, 4)}
	rep, err := reporter.NewCollector(&reporter.Config{
		Name:                "ebpf-profiler-test",
		Version:             "0.1",
		ReportInterval:      20 * time.Millisecond,
		SamplesPerSecond:    20,
		ExtraSampleAttrProd: &samples.CacheSampleAttrProducer{},
	}, next)
	require.NoError(t, err)
	require.NoError(t, rep.Start(ctx))
	defer rep.Stop()

	loadType := &samples.TypeMetadata{
		SampleType: "uarch_memory_load_latency", SampleUnit: "cycles", ReportValues: true,
		Period: cacheMemLoadsPeriod, PMUEvent: "mem-loads (ldlat=30)", PreciseIP: cacheMaxPEBSPrecise,
	}
	cpuType := &samples.TypeMetadata{
		SampleType: "samples", SampleUnit: "count", PeriodType: "cpu", PeriodUnit: "nanoseconds",
	}

	trace := &libpf.Trace{}
	trace.Frames.Append(&libpf.Frame{Type: libpf.NativeFrame, AddressOrLineno: 0x401000})

	cacheRes := attribute.NewSet(samples.CacheResourceAttrs(samples.CacheResourceInfo{
		Backend: "intel_pebs", PMUModel: "icelake", TMAMaxLevel: 1, BEBoundPct: 42.0, HasTopdown: true,
	})...)

	// 1. Report cache trace with cache.* resource attrs.
	require.NoError(t, rep.ReportTraceEvent(trace, &samples.TraceEventMeta{
		Timestamp:          1_000_000,
		PID:                42,
		TID:                101,
		CPU:                0,
		ProfileType:        loadType,
		CacheMeta:          testDRAMHitmMeta(180),
		Value:              180,
		CacheResourceAttrs: cacheRes.ToSlice(),
	}))

	// 2. Report non-cache CPUClock trace for the SAME PID without cache.* attrs.
	require.NoError(t, rep.ReportTraceEvent(trace, &samples.TraceEventMeta{
		Timestamp:     2_000_000,
		PID:           42,
		TID:           101,
		CPU:           0,
		ProfileType:   cpuType,
		Value:         1,
		ResourceAttrs: attribute.NewSet(attribute.String("service.name", "app")),
	}))

	var profiles pprofile.Profiles
	select {
	case profiles = <-next.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OTLP profiles")
	}

	rAttrs := profiles.ResourceProfiles().At(0).Resource().Attributes()
	pmuModel, ok := rAttrs.Get("uarch.pmu_model")
	require.True(t, ok, "CPUClock trace must not clobber cache.pmu.model (N-4)")
	assert.Equal(t, "icelake", pmuModel.Str())
	svc, ok := rAttrs.Get("service.name")
	require.True(t, ok)
	assert.Equal(t, "app", svc.Str())
}

func TestBuildPEBSAttrSetsWakeupEvents(t *testing.T) {
	attr := buildPEBSAttr(DefaultIceLakeEvents().MemLoads, cacheMemLoadsPeriod, cacheMaxPEBSPrecise)
	assert.Equal(t, uint32(cachePEBSWakeupEvents), attr.Wakeup)
	assert.False(t, attr.Options.Watermark)
	assert.True(t, attr.SampleFormat.Callchain)
}

func TestCacheResourceAttrsPreservedOnClearedBaseContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	next := &captureProfilesConsumer{ch: make(chan pprofile.Profiles, 4)}
	rep, err := reporter.NewCollector(&reporter.Config{
		Name:                "ebpf-profiler-test",
		Version:             "0.1",
		ReportInterval:      20 * time.Millisecond,
		SamplesPerSecond:    20,
		ExtraSampleAttrProd: &samples.CacheSampleAttrProducer{},
	}, next)
	require.NoError(t, err)
	require.NoError(t, rep.Start(ctx))
	defer rep.Stop()

	loadType := &samples.TypeMetadata{
		SampleType: "uarch_memory_load_latency", SampleUnit: "cycles", ReportValues: true,
		Period: cacheMemLoadsPeriod, PMUEvent: "mem-loads (ldlat=30)", PreciseIP: cacheMaxPEBSPrecise,
	}
	cpuType := &samples.TypeMetadata{
		SampleType: "samples", SampleUnit: "count", PeriodType: "cpu", PeriodUnit: "nanoseconds",
	}

	trace := &libpf.Trace{}
	trace.Frames.Append(&libpf.Frame{Type: libpf.NativeFrame, AddressOrLineno: 0x401000})

	cacheAttrs := samples.CacheResourceAttrs(samples.CacheResourceInfo{
		Backend: "intel_pebs", PMUModel: "icelake", TMAMaxLevel: 1, BEBoundPct: 42.0, HasTopdown: true,
	})

	// 1. Report cache trace with both base service.name and cache.* attrs.
	require.NoError(t, rep.ReportTraceEvent(trace, &samples.TraceEventMeta{
		Timestamp:             1_000_000,
		PID:                   42,
		TID:                   101,
		CPU:                   0,
		ProfileType:           loadType,
		CacheMeta:             testDRAMHitmMeta(180),
		Value:                 180,
		ResourceAttrs:         attribute.NewSet(attribute.String("service.name", "old-app")),
		CacheResourceAttrs:    cacheAttrs,
		CacheResourceAttrsGen: 1,
	}))

	// 2. Clear base process context (empty ResourceAttrs) -> old base attr must be
	// dropped while cache.* attrs remain preserved.
	require.NoError(t, rep.ReportTraceEvent(trace, &samples.TraceEventMeta{
		Timestamp:     2_000_000,
		PID:           42,
		TID:           101,
		CPU:           0,
		ProfileType:   cpuType,
		Value:         1,
		ResourceAttrs: attribute.Set{},
	}))

	var profiles pprofile.Profiles
	select {
	case profiles = <-next.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OTLP profiles")
	}

	rAttrs := profiles.ResourceProfiles().At(0).Resource().Attributes()
	pmuModel, ok := rAttrs.Get("uarch.pmu_model")
	require.True(t, ok, "cleared base context must preserve cache.pmu.model")
	assert.Equal(t, "icelake", pmuModel.Str())
	_, hasOldSvc := rAttrs.Get("service.name")
	assert.False(t, hasOldSvc, "cleared base context must drop stale service.name")
}

func TestCacheResourceAttrsRefreshMidWindowOnGenChange(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	procRoot := t.TempDir()
	pidDir := filepath.Join(procRoot, "42")
	require.NoError(t, os.MkdirAll(pidDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pidDir, "smaps_rollup"),
		[]byte("Rss:               20000 kB\nAnonHugePages:      5000 kB\n"), 0o600))

	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)
	cp.procRoot = procRoot
	cp.state.mu.Lock()
	cp.state.caps = PMUCaps{Model: "icelake", MaxPrecise: 3}
	cp.state.active = true
	cp.publishHostSnapshotLocked()
	cp.state.mu.Unlock()

	next := &captureProfilesConsumer{ch: make(chan pprofile.Profiles, 4)}
	rep, err := reporter.NewCollector(&reporter.Config{
		Name:                "ebpf-profiler-test",
		Version:             "0.1",
		ReportInterval:      40 * time.Millisecond,
		SamplesPerSecond:    20,
		ExtraSampleAttrProd: &samples.CacheSampleAttrProducer{},
	}, next)
	require.NoError(t, err)
	require.NoError(t, rep.Start(ctx))
	defer rep.Stop()

	loadType := &samples.TypeMetadata{
		SampleType: "uarch_memory_load_latency", SampleUnit: "cycles", ReportValues: true,
		Period: cacheMemLoadsPeriod, PMUEvent: "mem-loads (ldlat=30)", PreciseIP: cacheMaxPEBSPrecise,
	}
	trace := &libpf.Trace{}
	trace.Frames.Append(&libpf.Frame{Type: libpf.NativeFrame, AddressOrLineno: 0x401000})

	// 1. First trace before THP & topdown are populated.
	attrs1, gen1 := cp.ResourceAttrsWithGenForPID(42)
	require.NoError(t, rep.ReportTraceEvent(trace, &samples.TraceEventMeta{
		Timestamp:             1_000_000,
		PID:                   42,
		TID:                   101,
		CPU:                   0,
		ProfileType:           loadType,
		CacheMeta:             testDRAMHitmMeta(180),
		Value:                 180,
		CacheResourceAttrs:    attrs1,
		CacheResourceAttrsGen: gen1,
	}))

	// 2. THP refreshes and topdown ticks mid-window -> generation advances.
	cp.RefreshTHPCache(time.Now())
	cp.state.mu.Lock()
	cp.state.topdown = TopdownSnapshot{RetiringPct: 30, BEBoundPct: 45, FEBoundPct: 15, BadSpecPct: 10, Valid: true}
	cp.publishHostSnapshotLocked()
	cp.state.mu.Unlock()

	attrs2, gen2 := cp.ResourceAttrsWithGenForPID(42)
	require.NotEqual(t, gen1, gen2, "generation must advance when THP/topdown refreshes")

	require.NoError(t, rep.ReportTraceEvent(trace, &samples.TraceEventMeta{
		Timestamp:             2_000_000,
		PID:                   42,
		TID:                   101,
		CPU:                   0,
		ProfileType:           loadType,
		CacheMeta:             testDRAMHitmMeta(190),
		Value:                 190,
		CacheResourceAttrs:    attrs2,
		CacheResourceAttrsGen: gen2,
	}))

	var profiles pprofile.Profiles
	select {
	case profiles = <-next.ch:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OTLP profiles")
	}

	rAttrs := profiles.ResourceProfiles().At(0).Resource().Attributes()
	thp, ok := rAttrs.Get("memory.thp.anon_hugepages_pct")
	require.True(t, ok, "THP attr must update mid-window after refresh")
	assert.InDelta(t, 25.0, thp.Double(), 0.01)
	be, ok := rAttrs.Get("uarch.tma.backend_bound_pct")
	require.True(t, ok, "topdown attr must update mid-window after tick")
	assert.InDelta(t, 45.0, be.Double(), 0.01)
}

func TestRefreshTHPCacheCapsPerTickAndEvictsAll(t *testing.T) {
	procRoot := t.TempDir()
	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)
	cp.procRoot = procRoot

	const totalNew = 50
	const totalStale = 5
	for pid := 1; pid <= totalNew; pid++ {
		pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
		require.NoError(t, os.MkdirAll(pidDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(pidDir, "smaps_rollup"),
			[]byte("Rss:               10000 kB\nAnonHugePages:      1000 kB\n"), 0o600))
		cp.cachedTHPPercent(pid)
	}
	staleTime := time.Now().Add(-3 * cacheTHPCacheTTL).UnixNano()
	cp.thpMu.Lock()
	for pid := 1000; pid < 1000+totalStale; pid++ {
		e := &thpCacheEntry{}
		e.lastSeenUnix.Store(staleTime)
		cp.thpCache[pid] = e
	}
	cp.thpMu.Unlock()

	now := time.Now()
	cp.RefreshTHPCache(now)

	populated := 0
	cp.thpMu.RLock()
	for pid := 1000; pid < 1000+totalStale; pid++ {
		_, exists := cp.thpCache[pid]
		assert.False(t, exists, "stale PID %d must be evicted even when refresh cap is hit", pid)
	}
	for pid := 1; pid <= totalNew; pid++ {
		if e := cp.thpCache[pid]; e != nil {
			if s := e.snap.Load(); s != nil && s.populated {
				populated++
			}
		}
	}
	cp.thpMu.RUnlock()
	assert.Equal(t, maxTHPRefreshesPerTick, populated, "first tick must cap refreshes to maxTHPRefreshesPerTick")

	// Second tick refreshes the remaining PIDs.
	cp.RefreshTHPCache(now.Add(cacheTHPPollPeriod))
	populated = 0
	cp.thpMu.RLock()
	for pid := 1; pid <= totalNew; pid++ {
		if e := cp.thpCache[pid]; e != nil {
			if s := e.snap.Load(); s != nil && s.populated {
				populated++
			}
		}
	}
	cp.thpMu.RUnlock()
	assert.Equal(t, totalNew, populated, "second tick must refresh remaining PIDs")
}

func TestMatchOrDeferTraceLazySkipsFactoryOnMatch(t *testing.T) {
	hasher, err := NewLineHasher()
	require.NoError(t, err)
	corr := NewPEBSCorrelator(2, hasher, &CacheStats{})

	dramRaw := uint64((perfMemOpLoad << perfMemOpShift) | (perfMemLvlLocRAM << perfMemLvlShift) | (perfMemSnoopHITM << perfMemSnoopShift))
	corr.InsertPEBS(PEBSRecord{
		KtimeNS: 1_000_000, IP: 0x401000, Addr: 0x1000, DataSrc: dramRaw, Weight: 120,
		PID: 42, TID: 42, CPU: 1, Op: CacheOpLoad,
	}, nil)

	factoryCalls := 0
	meta, ok := corr.MatchOrDeferTraceLazy(TraceMatchQuery{
		CPU: 1, PID: 42, TID: 42, KtimeNS: 1_010_000, LeafIP: 0x401000, Op: CacheOpLoad,
	}, func() any {
		factoryCalls++
		return "should-not-be-built"
	})
	require.True(t, ok)
	assert.Equal(t, uint32(120), meta.LatencyCycles)
	assert.Zero(t, factoryCalls, "payload factory must not run when PEBS record already matches")

	// Unmatched query invokes factory once and buffers the trace.
	_, ok = corr.MatchOrDeferTraceLazy(TraceMatchQuery{
		CPU: 1, PID: 42, TID: 42, KtimeNS: 2_000_000, LeafIP: 0x402000, Op: CacheOpLoad,
	}, func() any {
		factoryCalls++
		return "deferred-payload"
	})
	assert.False(t, ok)
	assert.Equal(t, 1, factoryCalls)
}

func TestResourceAttrsWithGenForPIDZeroAllocSteadyState(t *testing.T) {
	procRoot := t.TempDir()
	pidDir := filepath.Join(procRoot, "42")
	require.NoError(t, os.MkdirAll(pidDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pidDir, "smaps_rollup"),
		[]byte("Rss:               20000 kB\nAnonHugePages:      2000 kB\n"), 0o600))

	cp, err := NewCacheProfiler(2)
	require.NoError(t, err)
	cp.procRoot = procRoot
	cp.state.mu.Lock()
	cp.state.caps = PMUCaps{Model: "icelake", MaxPrecise: 3}
	cp.state.topdown = TopdownSnapshot{RetiringPct: 25, BEBoundPct: 40, FEBoundPct: 20, BadSpecPct: 15, Valid: true}
	cp.state.active = true
	cp.publishHostSnapshotLocked()
	cp.state.mu.Unlock()

	// Warm PID entry and THP snapshot.
	_, _ = cp.ResourceAttrsWithGenForPID(42)
	cp.RefreshTHPCache(time.Now())
	attrs, gen := cp.ResourceAttrsWithGenForPID(42)
	require.Len(t, attrs, 8)
	require.NotZero(t, gen)

	allocs := testing.AllocsPerRun(100, func() {
		a, g := cp.ResourceAttrsWithGenForPID(42)
		if len(a) != 8 || g != gen {
			t.Fatal("unexpected snapshot change")
		}
	})
	assert.Zero(t, allocs, "steady-state ResourceAttrsWithGenForPID must perform 0 heap allocations")
}

func testDRAMHitmMeta(latency uint32) *samples.CacheAttrMeta {
	m := samples.NewCacheAttrMeta(
		samples.CacheLevelCodeLocalDRAM,
		samples.CacheCoherenceCodePeerModified,
		samples.CacheOpCodeLoad,
		latency,
		0,
		0,
	)
	return &m
}
