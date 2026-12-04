// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package reporter // import "go.opentelemetry.io/ebpf-profiler/reporter"

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"go.opentelemetry.io/collector/pdata/pprofile"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/xsync"
	"go.opentelemetry.io/ebpf-profiler/reporter/internal/pdata"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

// baseReporter encapsulates shared behavior between all the available reporters.
type baseReporter struct {
	cfg *Config

	// name is the ScopeProfile's name.
	name string

	// version is the ScopeProfile's version.
	version string

	// bootID namespaces process-family IDs when ProcessFamilyProfiles is enabled.
	bootID string

	// runLoop handles the run loop
	runLoop *runLoop

	// pdata holds the generator for the data being exported.
	pdata *pdata.Pdata

	// traceEvents stores reported trace events (trace metadata with frames and counts)
	traceEvents xsync.RWMutex[samples.TraceEventsTree]

	// collectionStartTime tracks when the current collection window started.
	// Initialized when Start() is called. The duration of the first profile may be
	// slightly overestimated as it includes tracer setup time before samples arrive.
	collectionStartTime time.Time
}

func newBaseReporter(cfg *Config) (*baseReporter, error) {
	data, err := pdata.New(cfg.SamplesPerSecond, cfg.ExtraSampleAttrProd)
	if err != nil {
		return nil, err
	}
	var bootID string
	if cfg.ProcessFamilyProfiles {
		raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if err != nil {
			return nil, fmt.Errorf("read boot ID for process lineage: %w", err)
		}
		bootID = strings.TrimSpace(string(raw))
		if bootID == "" {
			return nil, errors.New("empty boot ID for process lineage")
		}
	}
	return &baseReporter{
		cfg:         cfg,
		name:        cfg.Name,
		version:     cfg.Version,
		bootID:      bootID,
		pdata:       data,
		traceEvents: xsync.NewRWMutex(make(samples.TraceEventsTree)),
		runLoop: &runLoop{
			stopSignal: make(chan libpf.Void),
		},
	}, nil
}

func (b *baseReporter) generateProfiles() (pprofile.Profiles, error) {
	traceEventsPtr := b.traceEvents.WLock()
	reportedEvents := *traceEventsPtr
	*traceEventsPtr = make(samples.TraceEventsTree)
	collectionEndTime := time.Now()
	collectionStartTime := b.collectionStartTime
	b.collectionStartTime = collectionEndTime
	b.traceEvents.WUnlock(&traceEventsPtr)

	if b.bootID != "" {
		samples.GroupCPU(reportedEvents, b.bootID)
	}
	return b.pdata.Generate(reportedEvents, b.name, b.version,
		collectionStartTime, collectionEndTime)
}

var errUnknownProfileType = errors.New("unknown trace profile type")

func (b *baseReporter) Stop() {
	b.runLoop.Stop()
}

func (b *baseReporter) ReportTraceEvent(trace *libpf.Trace, meta *samples.TraceEventMeta) error {
	if meta.ProfileType == nil {
		return fmt.Errorf("skip reporting trace: %w", errUnknownProfileType)
	}

	var extraMeta any
	if b.cfg.ExtraSampleAttrProd != nil {
		extraMeta = b.cfg.ExtraSampleAttrProd.CollectExtraSampleMeta(trace, meta)
	}

	key := samples.ResourceKey{
		APMServiceName: meta.APMServiceName,
		ContainerID:    meta.ContainerID,
		PID:            int64(meta.PID),
		ExecutablePath: meta.ExecutablePath,
	}
	traceHash := trace.Hash()
	var family libpf.ProcessFamily
	var cgroupID uint64
	var familyFlags uint8
	if b.cfg.ProcessFamilyProfiles && meta.ProfileType.IsCPUSampling() {
		family = meta.ProcessFamily
		cgroupID = meta.ProcessCgroupID
		if meta.FamilyIsRoot {
			familyFlags |= samples.FamilyFlagRoot
		}
		if cgroupID != 0 && meta.ContainerCgroupID != 0 {
			if meta.ContainerCgroupID == cgroupID {
				familyFlags |= samples.FamilyFlagCgroupVerified
			} else {
				familyFlags |= samples.FamilyFlagCgroupMismatch
			}
		}
	}

	eventsTree := b.traceEvents.WLock()
	defer b.traceEvents.WUnlock(&eventsTree)

	if _, exists := (*eventsTree)[key]; !exists {
		(*eventsTree)[key] = samples.ResourceToProfiles{
			EnvVars: meta.EnvVars,
			Events:  make(map[*samples.TypeMetadata]samples.SampleToEvents),
		}
	}

	rtp := (*eventsTree)[key]
	// Compared by hash to skip the map write-back when nothing changed.
	if meta.ResourceAttrs.Equivalent() != rtp.ResourceAttrs.Equivalent() {
		rtp.ResourceAttrs = meta.ResourceAttrs
		(*eventsTree)[key] = rtp
	}
	if _, exists := rtp.Events[meta.ProfileType]; !exists {
		rtp.Events[meta.ProfileType] = make(samples.SampleToEvents)
	}

	// PID metadata can outlive a cgroup move or PID reuse. A cached ID
	// must not become evidence for other processes unless the directory
	// it came from matches the exact cgroup the kernel recorded.
	sampleKey := samples.SampleKey{
		Hash:            traceHash,
		Comm:            meta.Comm,
		TID:             int64(meta.TID),
		CPU:             int64(meta.CPU),
		SpanID:          meta.SpanID,
		TraceID:         meta.TraceID,
		ProcessFamily:   family,
		ProcessCgroupID: cgroupID,
		FamilyFlags:     familyFlags,
		ExtraMeta:       extraMeta,
	}
	if events, exists := rtp.Events[meta.ProfileType][sampleKey]; exists {
		events.Timestamps = append(events.Timestamps, uint64(meta.Timestamp))
		events.Values = append(events.Values, meta.Value)
		return nil
	}

	events := &samples.TraceEvents{
		Frames:     trace.Frames,
		Timestamps: []uint64{uint64(meta.Timestamp)},
		Values:     []int64{meta.Value},
		Labels:     trace.CustomLabels,
	}
	rtp.Events[meta.ProfileType][sampleKey] = events
	return nil
}
