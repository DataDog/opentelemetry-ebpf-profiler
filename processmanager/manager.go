// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package processmanager manages the loading and unloading of information related to processes.
package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	lru "github.com/elastic/go-freelru"
	"github.com/zeebo/xxh3"
	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/ebpf-profiler/internal/log"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/interpreter/apmint"
	"go.opentelemetry.io/ebpf-profiler/interpreter/dotnet"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/kallsyms"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	"go.opentelemetry.io/ebpf-profiler/lpm"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind"
	"go.opentelemetry.io/ebpf-profiler/periodiccaller"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/process/processcontext"
	pmebpf "go.opentelemetry.io/ebpf-profiler/processmanager/ebpfapi"
	eim "go.opentelemetry.io/ebpf-profiler/processmanager/execinfomanager"
	"go.opentelemetry.io/ebpf-profiler/reporter"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/times"
	"go.opentelemetry.io/ebpf-profiler/util"
)

const (
	// ELFInfoCacheSize is the maximum size of the LRU cache holding the executables'
	// ELF information. It is exported so other packages (e.g. usdt) can share it.
	ELFInfoCacheSize = 16384

	// TTL of entries in the LRU cache holding the executables' ELF information.
	elfInfoCacheTTL = 6 * time.Hour

	// DefaultFrameCacheSize is the default maximum size of the LRU cache for frames.
	DefaultFrameCacheSize uint32 = 16384
)

// dummyPrefix is the LPM prefix installed to indicate the process is known
var dummyPrefix = lpm.Prefix{Key: 0, Length: 64}

var (
	errSymbolizationNotSupported = errors.New("symbolization not supported")
	// errPIDGone indicates that a process is no longer managed by the process manager.
	errPIDGone = errors.New("interpreter process gone")
)

// Config contains the dependencies and options used to create a ProcessManager.
type Config struct {
	InterpretersConfig    interpreterconfig.Config
	MonitorInterval       time.Duration
	ExecutableUnloadDelay time.Duration
	EbpfHandler           pmebpf.EbpfHandler
	TraceReporter         reporter.TraceReporter
	ExecutableReporter    reporter.ExecutableReporter
	StackDeltaProvider    nativeunwind.StackDeltaProvider
	KernelSymbolizer      *kallsyms.Symbolizer
	FrameCacheSize        uint32
	FilterErrorFrames     bool
	IncludeEnvVars        libpf.Set[string]
	ProcessMetaEnrichers  []process.MetaEnricher
}

// New creates a new ProcessManager which is responsible for keeping track of loading
// and unloading of symbols for processes.
func New(ctx context.Context, cfg Config) (*ProcessManager, error) {
	if cfg.ExecutableReporter == nil {
		cfg.ExecutableReporter = executableReporterStub{}
	}
	if cfg.FrameCacheSize == 0 {
		cfg.FrameCacheSize = DefaultFrameCacheSize
	}

	elfInfoCache, err := lru.New[util.OnDiskFileIdentifier, elfInfo](ELFInfoCacheSize,
		util.OnDiskFileIdentifier.Hash32)
	if err != nil {
		return nil, fmt.Errorf("unable to create elfInfoCache: %v", err)
	}
	elfInfoCache.SetLifetime(elfInfoCacheTTL)

	frameCache, err := lru.New[frameCacheKey, libpf.Frames](cfg.FrameCacheSize, hashFrameCacheKey)
	if err != nil {
		return nil, fmt.Errorf("unable to create frameCache: %v", err)
	}

	em, err := eim.NewExecutableInfoManager(cfg.StackDeltaProvider, cfg.EbpfHandler, cfg.InterpretersConfig)
	if err != nil {
		return nil, fmt.Errorf("unable to create ExecutableInfoManager: %v", err)
	}

	periodiccaller.Start(ctx, cfg.ExecutableUnloadDelay, func() {
		err := em.CleanupUnused(cfg.ExecutableUnloadDelay)
		if err != nil {
			log.Errorf("Failed to cleanup unused executables: %v", err)
		}
	})

	interpreters := make(map[libpf.PID]map[util.OnDiskFileIdentifier]interpreter.Instance)
	var ks kallsyms.Resolver
	if cfg.KernelSymbolizer != nil {
		ks = cfg.KernelSymbolizer
	}

	metaEnrichers := make([]process.MetaEnricher, 0, len(cfg.ProcessMetaEnrichers)+2)
	// Cloned: the enricher closure outlives New, and the caller owns cfg.
	metaEnrichers = append(metaEnrichers, process.NewEnvVarsEnricher(
		maps.Clone(cfg.IncludeEnvVars), processcontext.EnvVarSet()))

	selfContainerEnricher, err := process.NewSelfContainerIDEnricher()
	if err != nil {
		log.Debugf("Failed to detect self container ID via inode: %v", err)
	} else {
		metaEnrichers = append(metaEnrichers, selfContainerEnricher)
	}
	metaEnrichers = append(metaEnrichers, cfg.ProcessMetaEnrichers...)

	pm := &ProcessManager{
		interpreterTracerEnabled: em.NumInterpreterLoaders() > 0,
		eim:                      em,
		interpreters:             interpreters,
		exitEvents:               make(map[libpf.PID]times.KTime),
		pidToProcessInfo:         make(map[libpf.PID]*processInfo),
		ebpf:                     cfg.EbpfHandler,
		elfInfoCache:             elfInfoCache,
		frameCache:               frameCache,
		traceReporter:            cfg.TraceReporter,
		exeReporter:              cfg.ExecutableReporter,
		kernelSymbols:            ks,
		metricsAddSlice:          metrics.AddSlice,
		filterErrorFrames:        cfg.FilterErrorFrames,
		metaEnrichers:            metaEnrichers,
		attachedProbes:           make(map[libpf.PID]map[ProbeAttacher]libpf.Void),
	}

	collectInterpreterMetrics(ctx, pm, cfg.MonitorInterval)

	return pm, nil
}

// metricSummaryToSlice creates a metrics.Metric slice from a map of metric IDs to values.
func metricSummaryToSlice(summary metrics.Summary) []metrics.Metric {
	result := make([]metrics.Metric, 0, len(summary))
	for mID, mVal := range summary {
		result = append(result, metrics.Metric{ID: mID, Value: mVal})
	}
	return result
}

// updateMetricSummary gets the metrics from the provided interpreter instance and updates the
// provided summary by aggregating the new metrics into the summary.
// The caller is responsible to hold the lock on the interpreter.Instance to avoid race conditions.
func updateMetricSummary(ii interpreter.Instance, summary metrics.Summary) error {
	instanceMetrics, err := ii.GetAndResetMetrics()
	// Update metrics even if there was an error, because it's possible ii is a MultiInstance
	// and some of the instances may have returned metrics.
	for _, metric := range instanceMetrics {
		summary[metric.ID] += metric.Value
	}

	return err
}

// collectInterpreterMetrics starts a goroutine that periodically fetches and reports interpreter
// metrics.
func collectInterpreterMetrics(ctx context.Context, pm *ProcessManager,
	monitorInterval time.Duration,
) {
	if !metrics.Enabled() {
		return
	}
	periodiccaller.Start(ctx, monitorInterval, func() {
		pm.mu.RLock()
		defer pm.mu.RUnlock()

		summary := make(metrics.Summary)

		for pid := range pm.interpreters {
			for addr, ii := range pm.interpreters[pid] {
				if err := updateMetricSummary(ii, summary); err != nil {
					log.Errorf("Failed to get/reset metrics for PID %d at 0x%x: %v",
						pid, addr, err)
				}
			}
		}

		summary[metrics.IDHashmapPidPageToMappingInfo] = metrics.MetricValue(pm.pidPageToMappingInfoSize)

		summary[metrics.IDELFInfoCacheHit] = metrics.MetricValue(pm.elfInfoCacheHit.Swap(0))
		summary[metrics.IDELFInfoCacheMiss] = metrics.MetricValue(pm.elfInfoCacheMiss.Swap(0))

		summary[metrics.IDTraceCacheHit] = metrics.MetricValue(pm.frameCacheHit.Swap(0))
		summary[metrics.IDTraceCacheMiss] = metrics.MetricValue(pm.frameCacheMiss.Swap(0))

		summary[metrics.IDErrProcNotExist] = metrics.MetricValue(pm.mappingStats.errProcNotExist.Swap(0))
		summary[metrics.IDErrProcESRCH] = metrics.MetricValue(pm.mappingStats.errProcESRCH.Swap(0))
		summary[metrics.IDErrProcPerm] = metrics.MetricValue(pm.mappingStats.errProcPerm.Swap(0))
		summary[metrics.IDNumProcAttempts] = metrics.MetricValue(pm.mappingStats.numProcAttempts.Swap(0))
		summary[metrics.IDMaxProcParseUsec] = metrics.MetricValue(pm.mappingStats.maxProcParseUsec.Swap(0))
		summary[metrics.IDTotalProcParseUsec] = metrics.MetricValue(pm.mappingStats.totalProcParseUsec.Swap(0))
		summary[metrics.IDErrProcParse] = metrics.MetricValue(pm.mappingStats.numProcParseErrors.Swap(0))

		summary.Add(dotnet.GetAndResetMetrics())
		summary.Add(pm.ebpf.CollectMetrics())

		pm.eim.UpdateMetricSummary(summary)
		pm.metricsAddSlice(metricSummaryToSlice(summary))
	})
}

func (pm *ProcessManager) Close() {
}

func (pm *ProcessManager) symbolizeFrame(pid libpf.PID, data []uint64, frames *libpf.Frames, mapping libpf.FrameMapping) error {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	if len(pm.interpreters[pid]) == 0 {
		return errPIDGone
	}

	for _, instance := range pm.interpreters[pid] {
		if err := instance.Symbolize(data, frames, mapping); err != nil {
			if errors.Is(err, interpreter.ErrMismatchInterpreterType) {
				// The interpreter type of instance did not match the type of frame.
				// So continue with the next interpreter instance for this PID.
				continue
			}
			return err
		}
		return nil
	}

	return fmt.Errorf("no matching interpreter instance (of len %d): %w",
		len(pm.interpreters[pid]), errSymbolizationNotSupported)
}

func (pm *ProcessManager) appendKernelFrames(addrs []uint64, dst *libpf.Frames) (uint64, uint64) {
	var cacheHit, cacheMiss uint64

	snapshot := pm.kernelSymbols.Snapshot()
	for _, addr := range addrs {
		address := libpf.Address(addr)
		// Kernel/module symbols are the common case. BPF JIT addresses do not
		// overlap module ranges, so cache probe order does not change
		// ResolveAddress precedence.
		if cached, ok := pm.frameCache.Get(kernelFrameCacheKey(address, snapshot.KernelGeneration())); ok {
			cacheHit++
			*dst = append(*dst, cached...)
			continue
		}
		if cached, ok := pm.frameCache.Get(kernelFrameCacheKey(address, snapshot.BPFGeneration())); ok {
			cacheHit++
			*dst = append(*dst, cached...)
			continue
		}

		resolution, resolved := snapshot.ResolveAddress(address)
		frame, cacheable := symbolizeKernelFrame(address, resolution)
		if resolved && cacheable {
			cacheMiss++
			pm.frameCache.Add(kernelFrameCacheKey(address, resolution.Generation), libpf.Frames{frame})
		}

		*dst = append(*dst, frame)
	}

	return cacheHit, cacheMiss
}

// convertFrame converts one host Frame to one or more libpf.Frames. It returns true
// if the converted frame data should be cached.
func (pm *ProcessManager) convertFrame(pid libpf.PID, ef libpf.EbpfFrame, dst *libpf.Frames) bool {
	switch ef.Type().Interpreter() {
	case libpf.UnknownInterp, libpf.Kernel:
		log.Errorf("Unexpected frame type 0x%02X (neither error nor usermode frame)",
			uint8(ef.Type()))
	case libpf.Native:
		fileID := host.FileID(ef.Variable(0))
		address := libpf.Address(ef.Data())

		// Locate mapping info for the frame.
		mapping := pm.findMappingForTrace(pid, fileID, address)

		// Attempt symbolization of native frames. It is best effort and
		// provides non-symbolized frames if no native symbolizer is active.
		if err := pm.symbolizeFrame(pid, ef, dst, mapping); err == nil {
			return true
		}

		// The BPF code classifies whether an address is a return address or not.
		// Return addresses are where execution resumes when returning to the stack
		// frame and point to the **next instruction** after the call instruction
		// that produced the frame.
		//
		// For these return addresses we subtract 1 from the address in order to
		// make it point into the call that precedes it: the instruction at the
		// return address may already be part of whatever code follows after the
		// call, and we want the return addresses to resolve to the call itself
		// during symbolization.
		//
		// Optimally we'd subtract the size of the call instruction here instead
		// of doing `- 1`, but disassembling backwards is quite difficult for
		// variable length instruction sets like X86.
		if ef.Flags().ReturnAddress() {
			address--
		}
		dst.Append(&libpf.Frame{
			Type:            ef.Type(),
			AddressOrLineno: libpf.AddressOrLineno(address),
			Mapping:         mapping,
		})
		return mapping.Valid()
	default:
		err := pm.symbolizeFrame(pid, ef, dst, libpf.FrameMapping{})
		if err == nil {
			return true
		}
		log.Debugf("symbolization failed for PID %d, frame type %d: %v",
			pid, ef.Type(), err)
		dst.Append(&libpf.Frame{Type: ef.Type()})
	}
	return false
}

func (pm *ProcessManager) maybeNotifyAPMAgent(
	rawTrace *libpf.EbpfTrace, trace *libpf.Trace, count uint16,
) string {
	traceHash := libpf.InvalidTraceHash

	pm.mu.RLock()
	// Keeping the lock until end of the function is needed because inner map can be modified
	// concurrently (by synchronizeMappings/newFrameMapping).
	defer pm.mu.RUnlock()

	pidInterp, ok := pm.interpreters[rawTrace.PID]
	if !ok {
		return ""
	}

	var serviceName string
	for _, mapping := range pidInterp {
		if apm, ok := mapping.(*apmint.Instance); ok {
			if traceHash == libpf.InvalidTraceHash {
				traceHash = trace.APMHash()
			}
			apm.NotifyAPMAgent(rawTrace.PID, rawTrace, traceHash, count)
			if serviceName != "" {
				log.Warnf("Overwriting APM service name from '%s' to '%s' for PID %d",
					serviceName,
					apm.APMServiceName(),
					rawTrace.PID)
			}
			// It's pretty unusual to have more than one APM agent in a
			// single process, but in case there is, just pick the last one.
			serviceName = apm.APMServiceName()
		}
	}

	return serviceName
}

func hashFrameCacheKey(fk frameCacheKey) uint32 {
	return uint32(xxh3.Hash(pfunsafe.FromPointer(&fk)))
}

// HandleTrace processes and reports the given eBPF trace. Process metadata
// is looked up here rather than at trace-receive time as EbpfTrace carries
// only data sourced from eBPF. If the process has already exited and been evicted,
// the trace is reported without that enrichment. This function is not re-entrant
// due to frameCache not being synced. If the tracer is later updated to distribute
// trace handling to a goroutine pool, the caching strategy needs to be updated
// accordingly.
func (pm *ProcessManager) HandleTrace(bpfTrace *libpf.EbpfTrace, profileType *samples.TypeMetadata) *libpf.Trace {
	return pm.HandleTraceWithCacheMeta(bpfTrace, profileType, nil, nil, 0)
}

func (pm *ProcessManager) symbolizeUserFrames(
	pid libpf.PID, userFrameData []uint64, trace *libpf.Trace,
) (cacheHit, cacheMiss uint64) {
	for frames := libpf.EbpfFrame(userFrameData); len(frames) > 0; frames = frames[frames.Length():] {
		frame := frames[:frames.Length()]
		if frame.Flags().Error() {
			if !pm.filterErrorFrames {
				trace.Frames.Append(&libpf.Frame{
					Type:            frame.Type().Error(),
					AddressOrLineno: libpf.AddressOrLineno(frame.Data()),
				})
			}
			continue
		}

		oldLen := len(trace.Frames)
		key := frameCacheKey{}
		if frame.Flags().PIDSpecific() {
			key.pid = pid
		}
		copy(key.data[:], frame)
		if cached, ok := pm.frameCache.Get(key); ok {
			cacheHit++
			trace.Frames = append(trace.Frames, cached...)
			continue
		}
		if pm.convertFrame(pid, frame, &trace.Frames) {
			cacheMiss++
			pm.frameCache.Add(key, slices.Clone(trace.Frames[oldLen:len(trace.Frames)]))
		}
	}
	return cacheHit, cacheMiss
}

func (pm *ProcessManager) releaseInterpreterResources(pid libpf.PID) {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	for _, instance := range pm.interpreters[pid] {
		if err := instance.ReleaseResources(); err != nil {
			log.Warnf("Failed to release resources for %d: %v", pid, err)
		}
	}
}

// HandleTraceWithCacheMeta processes and reports the given eBPF trace with optional
// correlated cache sample metadata and extra resource attributes (e.g. PMU/topdown/THP).
func (pm *ProcessManager) HandleTraceWithCacheMeta(
	bpfTrace *libpf.EbpfTrace,
	profileType *samples.TypeMetadata,
	cacheMeta *samples.CacheAttrMeta,
	extraResourceAttrs []attribute.KeyValue,
	extraResourceAttrsGen uint64,
) *libpf.Trace {
	procMeta, resourceAttrs := pm.metaForPID(bpfTrace.PID)
	meta := &samples.TraceEventMeta{
		Timestamp:             libpf.UnixTime64(times.KTime(bpfTrace.KTime).UnixNano()),
		Comm:                  bpfTrace.Comm,
		PID:                   bpfTrace.PID,
		TID:                   bpfTrace.TID,
		APMServiceName:        "", // filled in below
		CPU:                   bpfTrace.CpuID,
		ExecutablePath:        procMeta.Executable,
		ContainerID:           procMeta.ContainerID,
		ProfileType:           profileType,
		CacheMeta:             cacheMeta,
		Value:                 bpfTrace.Value,
		EnvVars:               procMeta.EnvVariables,
		ResourceAttrs:         resourceAttrs,
		CacheResourceAttrs:    extraResourceAttrs,
		CacheResourceAttrsGen: extraResourceAttrsGen,
		TraceID:               bpfTrace.APMTraceID,
		SpanID:                bpfTrace.APMTransactionID,
		ExtraMeta:             procMeta.ExtraMeta,
	}

	trace := &libpf.Trace{
		Frames:       make(libpf.Frames, 0, int(bpfTrace.NumKernelFrames)+int(bpfTrace.NumFrames)),
		CustomLabels: bpfTrace.CustomLabels,
	}

	numKernelFrames := min(int(bpfTrace.NumKernelFrames), len(bpfTrace.FrameData))
	if int(bpfTrace.NumKernelFrames) > len(bpfTrace.FrameData) {
		log.Errorf("Kernel frame count %d exceeds frame data length %d",
			bpfTrace.NumKernelFrames, len(bpfTrace.FrameData))
	}
	var cacheHit, cacheMiss uint64
	if numKernelFrames > 0 {
		cacheHit, cacheMiss = pm.appendKernelFrames(bpfTrace.FrameData[:numKernelFrames], &trace.Frames)
	}

	uHit, uMiss := pm.symbolizeUserFrames(bpfTrace.PID, bpfTrace.FrameData[numKernelFrames:], trace)
	cacheHit += uHit
	cacheMiss += uMiss
	if cacheMiss != 0 {
		pm.frameCacheMiss.Add(cacheMiss)
	}
	if cacheHit != 0 {
		pm.frameCacheHit.Add(cacheHit)
	}
	pm.releaseInterpreterResources(bpfTrace.PID)

	meta.APMServiceName = pm.maybeNotifyAPMAgent(bpfTrace, trace, 1)
	if err := pm.traceReporter.ReportTraceEvent(trace, meta); err != nil {
		log.Errorf("Failed to report trace event: %v", err)
	}

	return trace
}

// findMappingByVaddr locates the executable mapping containing virtual address addr for pid.
func (pm *ProcessManager) findMappingByVaddr(pid libpf.PID, addr libpf.Address) (Mapping, bool) {
	pm.mu.RLock()
	procInfo, ok := pm.pidToProcessInfo[pid]
	var maps []Mapping
	if ok {
		maps = procInfo.mappings
	}
	pm.mu.RUnlock()

	for i := range maps {
		m := &maps[i]
		if m.Length > 0 && addr >= m.Vaddr && uint64(addr-m.Vaddr) < m.Length {
			return *m, true
		}
	}
	return Mapping{}, false
}

func (pm *ProcessManager) symbolizeLeafIP(pid libpf.PID, ip uint64, dst *libpf.Frames) {
	if ip == 0 {
		return
	}
	addr := libpf.Address(ip)
	if pm.kernelSymbols != nil {
		snapshot := pm.kernelSymbols.Snapshot()
		if resolution, resolved := snapshot.ResolveAddress(addr); resolved {
			frame, _ := symbolizeKernelFrame(addr, resolution)
			*dst = append(*dst, frame)
			return
		}
	}
	if m, ok := pm.findMappingByVaddr(pid, addr); ok && m.FrameMapping.Valid() {
		elfAddr := m.FrameMapping.Value().Start + (addr - m.Vaddr)
		dst.Append(&libpf.Frame{
			Type:            libpf.NativeFrame,
			AddressOrLineno: libpf.AddressOrLineno(elfAddr),
			Mapping:         m.FrameMapping,
		})
		return
	}
	dst.Append(&libpf.Frame{
		Type:            libpf.NativeFrame,
		AddressOrLineno: libpf.AddressOrLineno(ip),
	})
}

// HandleLeafIPTrace symbolizes a single leaf IP (for PEBS fallback records, design D-3)
// using process mappings or kernel symbols, enriches with process metadata, and reports it.
func (pm *ProcessManager) HandleLeafIPTrace(
	pid, tid libpf.PID,
	ktimeNS uint64,
	cpu uint32,
	ip uint64,
	profileType *samples.TypeMetadata,
	cacheMeta *samples.CacheAttrMeta,
	value int64,
	extraResourceAttrs []attribute.KeyValue,
	extraResourceAttrsGen uint64,
) *libpf.Trace {
	procMeta, resourceAttrs := pm.metaForPID(pid)
	trace := &libpf.Trace{
		Frames: make(libpf.Frames, 0, 1),
	}
	pm.symbolizeLeafIP(pid, ip, &trace.Frames)

	meta := &samples.TraceEventMeta{
		Timestamp:             libpf.UnixTime64(times.KTime(ktimeNS).UnixNano()),
		PID:                   pid,
		TID:                   tid,
		CPU:                   cpu,
		ExecutablePath:        procMeta.Executable,
		ContainerID:           procMeta.ContainerID,
		ProfileType:           profileType,
		CacheMeta:             cacheMeta,
		Value:                 value,
		EnvVars:               procMeta.EnvVariables,
		ResourceAttrs:         resourceAttrs,
		CacheResourceAttrs:    extraResourceAttrs,
		CacheResourceAttrsGen: extraResourceAttrsGen,
		ExtraMeta:             procMeta.ExtraMeta,
	}
	if err := pm.traceReporter.ReportTraceEvent(trace, meta); err != nil {
		log.Errorf("Failed to report PEBS fallback trace event: %v", err)
	}
	return trace
}
