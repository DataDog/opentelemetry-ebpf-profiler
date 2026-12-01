// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package reporter // import "go.opentelemetry.io/ebpf-profiler/reporter"

import (
	"errors"
	"fmt"
	"time"

	"go.opentelemetry.io/otel/attribute"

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

	eventsTree := b.traceEvents.WLock()
	defer b.traceEvents.WUnlock(&eventsTree)

	if _, exists := (*eventsTree)[key]; !exists {
		(*eventsTree)[key] = samples.ResourceToProfiles{
			EnvVars: meta.EnvVars,
			Events:  make(map[*samples.TypeMetadata]samples.SampleToEvents),
		}
	}

	rtp := (*eventsTree)[key]
	// Fast path: skip attribute.NewSet when base ResourceAttrs are unchanged and
	// cache.* resource attrs for this PID are already attached at the current generation.
	baseChanged := meta.ResourceAttrs.Equivalent() != rtp.BaseResourceAttrs.Equivalent()
	cacheChanged := len(meta.CacheResourceAttrs) > 0 && (!rtp.HasCacheResourceAttrs ||
		(meta.CacheResourceAttrsGen > rtp.CacheResourceAttrsGen))
	if baseChanged || cacheChanged {
		if baseChanged {
			rtp.BaseResourceAttrs = meta.ResourceAttrs
		}
		if cacheChanged {
			rtp.CacheResourceAttrs = meta.CacheResourceAttrs
			rtp.CacheResourceAttrsGen = meta.CacheResourceAttrsGen
			rtp.HasCacheResourceAttrs = true
		}
		if rtp.HasCacheResourceAttrs {
			rtp.ResourceAttrs = mergeResourceAttrsSlice(rtp.BaseResourceAttrs, rtp.CacheResourceAttrs)
		} else {
			rtp.ResourceAttrs = rtp.BaseResourceAttrs
		}
		(*eventsTree)[key] = rtp
	}
	if _, exists := rtp.Events[meta.ProfileType]; !exists {
		rtp.Events[meta.ProfileType] = make(samples.SampleToEvents)
	}

	sampleKey := samples.SampleKey{
		Hash:      traceHash,
		Comm:      meta.Comm,
		TID:       int64(meta.TID),
		CPU:       int64(meta.CPU),
		SpanID:    meta.SpanID,
		TraceID:   meta.TraceID,
		ExtraMeta: extraMeta,
	}
	if events, exists := rtp.Events[meta.ProfileType][sampleKey]; exists {
		events.Timestamps = append(events.Timestamps, uint64(meta.Timestamp))
		events.Values = append(events.Values, meta.Value)
		return nil
	}

	rtp.Events[meta.ProfileType][sampleKey] = &samples.TraceEvents{
		Frames:     trace.Frames,
		Timestamps: []uint64{uint64(meta.Timestamp)},
		Values:     []int64{meta.Value},
		Labels:     trace.CustomLabels,
	}
	return nil
}

// mergeResourceAttrsSlice merges base resource attributes with cache.* resource
// attributes into a new attribute.Set. It always copies cacheAttrs into a fresh
// slice because attribute.NewSet sorts and deduplicates its input in place, and
// cacheAttrs may be an immutable snapshot shared across traces and windows.
func mergeResourceAttrsSlice(base attribute.Set, cacheAttrs []attribute.KeyValue) attribute.Set {
	merged := make([]attribute.KeyValue, 0, base.Len()+len(cacheAttrs))
	if base.Len() > 0 {
		merged = append(merged, base.ToSlice()...)
	}
	merged = append(merged, cacheAttrs...)
	return attribute.NewSet(merged...)
}
