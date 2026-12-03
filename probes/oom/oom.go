// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package oom implements a probe that
package oom // import "go.opentelemetry.io/ebpf-profiler/probes/oom"

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/zeebo/xxh3"
	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/support"
	"go.opentelemetry.io/ebpf-profiler/tracer"
)

const (
	oomOriginVar = "origin_id_oom"
)

var oomProfileType = &samples.TypeMetadata{
	SampleTypes: []samples.SampleType{
		{Type: "alloc_space", Unit: "bytes"},
		{Type: "inuse_space", Unit: "bytes"},
		{Type: "alloc_objects", Unit: "count"},
		{Type: "inuse_objects", Unit: "count"},
	},
	ReportValues:      true,
	OmitThreadContext: true,
	AppendValues: func(dst []int64, meta *samples.TraceEventMeta) []int64 {
		allocs := int64(meta.ContextValues[0])
		frees := int64(meta.ContextValues[1])
		size := int64(meta.ContextValues[2])
		memProfileRate := int64(meta.ContextValues[3])

		allocCount, allocSize := scaleHeapSample(allocs, size, memProfileRate)
		inuseCount, inuseSize := scaleHeapSample(allocs-frees, size, memProfileRate)
		return append(dst, allocSize, inuseSize, allocCount, inuseCount)
	},
}

// scaleHeapSample adjusts the data from a heap Sample to
// account for its probability of appearing in the collected
// data. heap profiles are a sampling of the memory allocations
// requests in a program. We estimate the unsampled value by dividing
// each collected sample by its probability of appearing in the
// profile. heap profiles rely on a poisson process to determine
// which samples to collect, based on the desired average collection
// rate R. The probability of a sample of size S to appear in that
// profile is 1-exp(-S/R).
// copied from https://github.com/golang/go/blob/9450dc4b5513dbdd6454bb83c902a6612dcd5733/src/runtime/pprof/protomem.go#L72
func scaleHeapSample(count, avgSize, rate int64) (int64, int64) {
	if count == 0 || avgSize == 0 {
		return 0, 0
	}

	if rate <= 1 {
		// if rate==1 all samples were collected so no adjustment is needed.
		// if rate<1 treat as unknown and skip scaling.
		return count, count * avgSize
	}

	scale := 1 / (1 - math.Exp(-float64(avgSize)/float64(rate)))

	return int64(float64(count) * scale), int64(float64(count*avgSize) * scale)
}

// Probe implements tracer.Probe for OOM profiling.
type Probe struct {
	links      []link.Link
	bucketMmap *cebpf.Memory
	taskMap    *cebpf.Map

	// originOOM is the dynamically-assigned origin ID for OOM.
	originOOM uint16

	mtx            sync.Mutex
	queuedProfiles []samples.SnapshotProfile
}

// New creates an oom probe.
func New() *Probe {
	return &Probe{}
}

func (op *Probe) Origin() uint16 {
	return op.originOOM
}

func (op *Probe) PreHandleTrace(trace *libpf.EbpfTrace, procMeta process.Meta, resourceAttrs attribute.Set) bool {
	defer func() {
		// clear out the first bucket header entry, so eBPF side knows we are done with the data
		if _, err := op.bucketMmap.WriteAt(make([]byte, unsafe.Sizeof(support.GoBucketHeader{})), 0); err != nil {
			log.Warnf("error clearing first OOM bucket header mmap: %s", err)
		}
	}()

	if len(trace.ContextValues) < 4 {
		log.Warnf("ignoring invalid sized OOM eBPF trace for PID %d", trace.PID)
		return false
	}
	numBuckets := trace.ContextValues[0]
	isGo126 := trace.ContextValues[1] == 1
	memProfileRate := trace.ContextValues[2]
	bias := trace.ContextValues[3]

	var traceBuf [24]byte
	h := xxh3.New128()
	fileIDBytes := libpf.FileID{}.Bytes()

	// TODO this would be better if we didn't have to copy the data out
	// map entries are always the size of Go126Bucket
	var bucket goBucket
	bucketSize := uint64(unsafe.Sizeof(support.Go126Bucket{}))
	buf := make([]byte, bucketSize)
	if isGo126 {
		bucket = (*support.Go126Bucket)(unsafe.Pointer(&buf[0]))
	} else {
		bucket = (*support.GoBucket)(unsafe.Pointer(&buf[0]))
	}

	entries := make([]samples.SnapshotSample, 0, numBuckets)
	for i := range numBuckets {
		n, err := op.bucketMmap.ReadAt(buf, int64(i*bucketSize))
		if err != nil {
			log.Warnf("error reading OOM bucket mmap: bucket=%d offset=%d: %s", i, i*bucketSize, err)
			return false
		}
		if uint64(n) < bucketSize {
			log.Warnf("insufficient data reading OOM bucket mmap: offset=%d expected=%d received=%d", i*bucketSize, bucketSize, n)
			return false
		}

		entries = append(entries, parseBucket(trace.PID, bucket, h, &traceBuf, fileIDBytes, memProfileRate, bias))
	}
	for i := range entries {
		entries[i].ResourceKey.ContainerID = procMeta.ContainerID
		entries[i].ResourceKey.ExecutablePath = procMeta.Executable
		entries[i].ResourceAttrs = resourceAttrs
		entries[i].EnvVars = procMeta.EnvVariables
	}

	op.mtx.Lock()
	defer op.mtx.Unlock()
	log.Infof("queued OOM profile for PID %d with %d entries", trace.PID, len(entries))
	op.queuedProfiles = append(op.queuedProfiles, samples.SnapshotProfile{
		ProfileType: oomProfileType,
		Samples:     entries,
	})
	return false
}

type goBucket interface {
	AllocObjects() uint64
	FreeObjects() uint64
	StackSize() uint64
	Stack(x uint64) uint64
	ObjectSize() uint64
}

func parseBucket(
	pid libpf.PID,
	bucket goBucket,
	h *xxh3.Hasher128,
	traceBuf *[24]byte,
	fileIDBytes []byte,
	memProfileRate uint64,
	bias uint64,
) samples.SnapshotSample {
	nstk := bucket.StackSize()
	sample := samples.SnapshotSample{
		ResourceKey: samples.ResourceKey{
			PID: int64(pid),
		},
		Frames:        make(libpf.Frames, 0, nstk),
		ContextValues: []uint64{bucket.AllocObjects(), bucket.FreeObjects(), bucket.ObjectSize(), memProfileRate},
	}

	h.Reset()
	for x := range nstk {
		sample.Frames.Append(&libpf.Frame{
			Type:            libpf.NativeFrame,
			AddressOrLineno: libpf.AddressOrLineno(bucket.Stack(x) - bias),
		})
		_, _ = h.Write(fileIDBytes)
		n := putUint64(traceBuf[:], bucket.Stack(x))
		_, _ = h.Write(traceBuf[:n])
	}
	sample.TraceHash, _ = libpf.TraceHashFromBytes(h.Sum(traceBuf[:0]))

	return sample
}

func (op *Probe) PostHandleTrace(_ *libpf.Trace) {
	// do nothing, should never be called
}

// ProduceSnapshots implements tracer.SnapshotSource. Returns queued OOM profiles.
func (op *Probe) ProduceSnapshots() []samples.SnapshotProfile {
	op.mtx.Lock()
	defer op.mtx.Unlock()
	if len(op.queuedProfiles) == 0 {
		return nil
	}
	profiles := op.queuedProfiles
	op.queuedProfiles = nil
	log.Infof("producing %d OOM profiles", len(profiles))
	return profiles
}

// Load implements tracer.Probe. It loads the oom eBPF programs.
func (op *Probe) Load(_ context.Context, reg tracer.ProbeRegistrar, pctx *tracer.ProbeContext) error {
	// Register origin ID. The eBPF program reads this from RODATA.
	var err error
	op.originOOM, err = reg.Register(&tracer.OriginEntry{
		Meta:  oomProfileType,
		Hooks: op,
	})
	if err != nil {
		return fmt.Errorf("registering oom origin: %w", err)
	}

	// Load eBPF programs via ProbeContext.
	coll, err := pctx.CollectionSpecWith(
		[]string{"mbuckets_data", "profile_task"},
		[]string{"mark_victim_handler", "signal_deliver_handler"},
		[]string{oomOriginVar, "with_debug_output"},
	)
	if err != nil {
		return fmt.Errorf("building collection spec: %w", err)
	}

	// Set origin ID in RODATA so the eBPF program emits the correct value.
	if v, ok := coll.Variables[oomOriginVar]; ok {
		if err := v.Set(op.originOOM); err != nil {
			return fmt.Errorf("setting origin_id_oom: %w", err)
		}
	}
	// TODO use cfg.VerboseMode to set this
	//if v, ok := coll.Variables["with_debug_output"]; ok {
	//	if err := v.Set(uint32(1)); err != nil {
	//		return fmt.Errorf("setting with_debug_output: %w", err)
	//	}
	//}

	dataMap, err := cebpf.NewMap(coll.Maps["mbuckets_data"])
	if err != nil {
		return fmt.Errorf("creating mbuckets_data map: %w", err)
	}
	defer dataMap.Close()
	op.bucketMmap, err = dataMap.Memory()
	if err != nil {
		return fmt.Errorf("creating mbuckets_data mmap: %w", err)
	}

	op.taskMap, err = cebpf.NewMap(coll.Maps["profile_task"])
	if err != nil {
		return fmt.Errorf("creating profile_task map: %w", err)
	}

	if err := pctx.RewriteMaps(coll, map[string]*cebpf.Map{
		"mbuckets_data": dataMap,
		"profile_task":  op.taskMap,
	}); err != nil {
		return fmt.Errorf("rewriting maps: %w", err)
	}

	ebpfProgs := make(map[string]*cebpf.Program)
	progs := []tracer.ProgLoaderHelper{
		{
			Name:             "mark_victim_handler",
			Enable:           true,
			NoTailCallTarget: true,
		},
		{
			Name:             "signal_deliver_handler",
			Enable:           true,
			NoTailCallTarget: true,
		},
	}
	if err := pctx.LoadProbeUnwinders(coll, ebpfProgs, progs, 0); err != nil {
		return fmt.Errorf("loading oom eBPF programs: %w", err)
	}

	if p, ok := ebpfProgs["mark_victim_handler"]; ok {
		l, err := link.AttachTracing(link.TracingOptions{
			Program:    p,
			AttachType: cebpf.AttachTraceRawTp,
		})
		if err != nil {
			return fmt.Errorf("attaching mark_victim_handler: %w", err)
		}
		op.links = append(op.links, l)
	} else {
		return fmt.Errorf("missing mark_victim_handler")
	}
	if p, ok := ebpfProgs["signal_deliver_handler"]; ok {
		l, err := link.AttachTracing(link.TracingOptions{
			Program:    p,
			AttachType: cebpf.AttachTraceRawTp,
		})
		if err != nil {
			return fmt.Errorf("attaching signal_deliver_handler: %w", err)
		}
		op.links = append(op.links, l)
	} else {
		return fmt.Errorf("missing signal_deliver_handler")
	}
	return pctx.AddAttacher(op)
}

// Match implements processmanager.ProbeAttacher. The OOM probe matches all
// executable mappings because ...
func (op *Probe) Match(_ process.Process, _ *process.RawMapping) bool {
	return true
}

// Attach implements processmanager.ProbeAttacher.
func (op *Probe) Attach(_ process.Process, _ *process.RawMapping,
	_ libpf.FileID, _ *pfelf.Reference,
) error {
	return nil
}

// Detach implements processmanager.ProbeAttacher.
func (op *Probe) Detach(pid libpf.PID) {
	if taskMap := op.taskMap; taskMap != nil {
		pid32 := uint32(pid)
		_ = taskMap.Delete(unsafe.Pointer(&pid32))
	}
}

// Unload implements tracer.Probe.
func (op *Probe) Unload() error {
	var err error
	if op.taskMap != nil {
		err = errors.Join(err, op.taskMap.Close())
		op.taskMap = nil
	}
	op.bucketMmap = nil
	for _, l := range op.links {
		err = errors.Join(err, l.Close())
	}
	op.links = nil
	return err
}

func putUint64(b []byte, v uint64) int {
	for i := range 8 {
		b[i] = byte(v)
		v >>= 8
		if v == 0 {
			return i + 1
		}
	}
	return 8
}
