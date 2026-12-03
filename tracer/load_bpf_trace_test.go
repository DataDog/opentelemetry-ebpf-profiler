// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer // import "go.opentelemetry.io/ebpf-profiler/tracer"

import (
	"encoding/binary"
	"slices"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/support"
)

type rawPortTraceSpec struct {
	pid, tid      uint32
	ktime         uint64
	comm          string
	traceID       [16]byte
	spanID        [8]byte
	cpuID         uint32
	origin        uint16
	numFrames     uint16
	contextValues []uint64
	kernelAddrs   []uint64
	userWords     []uint64
	goLabels      [][2]string
}

func buildRawPortTrace(spec rawPortTraceSpec) []byte {
	hdrSize := int(support.Sizeof_TraceHeader)
	cBytes := len(spec.contextValues) * 8
	kBytes := len(spec.kernelAddrs) * 8
	uBytes := len(spec.userWords) * 8
	lBytes := len(spec.goLabels) * int(support.Sizeof_GolangLabel)

	var pos uint16
	var cEnd, kEnd, fEnd, lEnd uint16
	if cBytes > 0 {
		pos += uint16(cBytes)
		cEnd = pos
	}
	if kBytes > 0 {
		pos += uint16(kBytes)
		kEnd = pos
	}
	if uBytes > 0 {
		pos += uint16(uBytes)
		fEnd = pos
	}
	if lBytes > 0 {
		pos += uint16(lBytes)
		lEnd = pos
	}
	varEnd := pos

	var hdr support.Trace
	hdr.Pid = spec.pid
	hdr.Tid = spec.tid
	hdr.Ktime = spec.ktime
	copy(hdr.Comm[:], spec.comm)
	hdr.Span_id = spec.spanID
	hdr.Trace_id = spec.traceID
	hdr.Cpu_id = spec.cpuID
	hdr.Context_value_end = cEnd
	hdr.Kernel_frame_end = kEnd
	hdr.Frame_data_end = fEnd
	hdr.Golang_label_end = lEnd
	hdr.Variable_data_end = varEnd
	hdr.Num_frames = spec.numFrames
	hdr.Origin = spec.origin

	buf := make([]byte, hdrSize+int(varEnd))
	copy(buf[:hdrSize], unsafe.Slice((*byte)(unsafe.Pointer(&hdr)), hdrSize))

	off := hdrSize
	for _, v := range spec.contextValues {
		binary.LittleEndian.PutUint64(buf[off:off+8], v)
		off += 8
	}
	for _, v := range spec.kernelAddrs {
		binary.LittleEndian.PutUint64(buf[off:off+8], v)
		off += 8
	}
	for _, v := range spec.userWords {
		binary.LittleEndian.PutUint64(buf[off:off+8], v)
		off += 8
	}
	for _, kv := range spec.goLabels {
		var lbl support.GolangLabel
		copy(lbl.Key[:], kv[0])
		copy(lbl.Val[:], kv[1])
		copy(buf[off:off+int(support.Sizeof_GolangLabel)],
			unsafe.Slice((*byte)(unsafe.Pointer(&lbl)), support.Sizeof_GolangLabel))
		off += int(support.Sizeof_GolangLabel)
	}
	return buf
}

func newPortTestTracer(tb testing.TB) (*Tracer, uint16) {
	tb.Helper()
	tr := &Tracer{
		tracePool: newTracePool(),
		origins:   &originRegistry{},
	}
	origin, err := tr.origins.Register(&OriginEntry{
		Meta: &samples.TypeMetadata{
			SampleTypes:  []samples.SampleType{{Type: "samples", Unit: "count"}},
			AppendValues: samples.AppendFirstContextValue,
		},
	})
	require.NoError(tb, err)
	return tr, origin
}

func TestLoadBpfTraceReuseAndReset(t *testing.T) {
	tr, origin := newPortTestTracer(t)

	// 1. Seed pool with a dirty *libpf.EbpfTrace containing stale labels,
	// context values, kernel frames, frame data, IDs, and non-zero FrameDataBuf tail.
	dirty := &libpf.EbpfTrace{
		CustomLabels: map[libpf.String]libpf.String{libpf.Intern("stale"): libpf.Intern("label")},
		Comm:         libpf.NewComm([16]byte{'s', 't', 'a', 'l', 'e'}),
		KTime:        888888,
		CpuID:        77,
		TID:          66,
		PID:          55,
		NumFrames:    44,
		Origin:       99,
		TraceID:      libpf.TraceID{1, 2, 3, 4},
		SpanID:       libpf.SpanID{5, 6, 7, 8},
	}
	for i := range dirty.FrameDataBuf {
		dirty.FrameDataBuf[i] = 0xdeadbeef00000000 | uint64(i)
	}
	dirty.ContextValues = dirty.FrameDataBuf[:2]
	dirty.KernelFrames = dirty.FrameDataBuf[2:10]
	dirty.FrameData = dirty.FrameDataBuf[10:128]
	tr.tracePool.Put(dirty)

	// 2. Decode a long trace with context values, kernel frames, user frames,
	// TraceID/SpanID, and Go custom labels.
	longCtx := []uint64{123456, 7890}
	longKernel := []uint64{0xffffffff81001000, 0xffffffff81001010, 0xffffffff81001020, 0xffffffff81001030}
	longUser := make([]uint64, 64)
	for i := range longUser {
		longUser[i] = 0x00007f0000001000 + uint64(i)*8
	}
	rawLong := buildRawPortTrace(rawPortTraceSpec{
		pid: 4242, tid: 4243, ktime: 999888777, comm: "long-worker",
		traceID:       [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		spanID:        [8]byte{21, 22, 23, 24, 25, 26, 27, 28},
		cpuID:         12,
		origin:        origin,
		numFrames:     68,
		contextValues: longCtx,
		kernelAddrs:   longKernel,
		userWords:     longUser,
		goLabels:      [][2]string{{"env", "staging"}, {"service", "host-profiler"}, {"op", "decode"}},
	})

	trLong, err := tr.loadBpfTrace(rawLong)
	require.NoError(t, err)
	assert.Equal(t, libpf.PID(4242), trLong.PID)
	assert.Equal(t, libpf.PID(4243), trLong.TID)
	assert.Equal(t, int64(999888777), trLong.KTime)
	assert.Equal(t, uint32(12), trLong.CpuID)
	assert.Equal(t, origin, trLong.Origin)
	assert.Equal(t, uint16(68), trLong.NumFrames)
	assert.Equal(t, libpf.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, trLong.TraceID)
	assert.Equal(t, libpf.SpanID{21, 22, 23, 24, 25, 26, 27, 28}, trLong.SpanID)
	assert.Equal(t, longCtx, trLong.ContextValues)
	assert.Equal(t, longKernel, trLong.KernelFrames)
	assert.Equal(t, longUser, trLong.FrameData)
	require.Len(t, trLong.CustomLabels, 3)
	assert.Equal(t, libpf.Intern("staging"), trLong.CustomLabels[libpf.Intern("env")])

	// 3. Long-to-short pooled reuse: return trLong to pool and decode a short trace
	// with no context values, no kernel frames, 4 user words, no labels, and zero IDs.
	tr.tracePool.Put(trLong)

	shortUser := []uint64{0x1111, 0x2222, 0x3333, 0x4444}
	rawShort := buildRawPortTrace(rawPortTraceSpec{
		pid: 101, tid: 102, ktime: 111222333, comm: "short",
		cpuID:     1,
		origin:    origin,
		numFrames: 4,
		userWords: shortUser,
	})

	trShort, err := tr.loadBpfTrace(rawShort)
	require.NoError(t, err)
	assert.Equal(t, libpf.PID(101), trShort.PID)
	assert.Equal(t, libpf.PID(102), trShort.TID)
	assert.Equal(t, int64(111222333), trShort.KTime)
	assert.Equal(t, libpf.NewComm([16]byte{'s', 'h', 'o', 'r', 't'}), trShort.Comm)
	assert.Equal(t, uint32(1), trShort.CpuID)
	assert.Equal(t, origin, trShort.Origin)
	assert.Equal(t, uint16(4), trShort.NumFrames)
	assert.Equal(t, libpf.TraceID{}, trShort.TraceID)
	assert.Equal(t, libpf.SpanID{}, trShort.SpanID)
	assert.Nil(t, trShort.CustomLabels)
	assert.Nil(t, trShort.ContextValues)
	assert.Nil(t, trShort.KernelFrames)
	assert.True(t, slices.Equal(shortUser, trShort.FrameData))
}

func TestLoadBpfTraceInvalidRecords(t *testing.T) {
	tr, origin := newPortTestTracer(t)

	_, err := tr.loadBpfTrace(make([]byte, 16))
	require.ErrorIs(t, err, errRecordTooSmall)

	raw := buildRawPortTrace(rawPortTraceSpec{
		pid: 1, origin: origin, userWords: []uint64{1, 2, 3, 4},
	})
	_, err = tr.loadBpfTrace(raw[:len(raw)-8])
	require.ErrorIs(t, err, errRecordUnexpectedSize)

	badOrigin := buildRawPortTrace(rawPortTraceSpec{
		pid: 1, origin: 999, userWords: []uint64{1, 2},
	})
	_, err = tr.loadBpfTrace(badOrigin)
	require.ErrorIs(t, err, errOriginUnexpected)
}
