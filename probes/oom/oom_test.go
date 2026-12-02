// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oom

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zeebo/xxh3"
	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/support"
)

func bucketToSample(pid libpf.PID, bucket goBucket) samples.SnapshotSample {
	var traceBuf [24]byte
	return parseBucket(pid, bucket, xxh3.New128(), &traceBuf, libpf.FileID{}.Bytes(), 1, 0)
}

func TestBucketToSample(t *testing.T) {
	const pid = libpf.PID(4242)

	var fullStk [128]uint64
	for i := range fullStk {
		fullStk[i] = uint64(0x401000 + i*16)
	}

	makeBucket := func(nstk uint64) *support.GoBucket {
		b := &support.GoBucket{
			Header: support.GoBucketHeader{
				Size: 4096,
				Nstk: nstk,
			},
			Stk: fullStk,
			Mem: support.GoMemRecord{
				Active: support.GoMemRecordCycle{Allocs: 10, Frees: 3},
				Future: [3]support.GoMemRecordCycle{
					{Allocs: 2, Frees: 1},
					{Allocs: 4, Frees: 2},
					{Allocs: 1, Frees: 0},
				},
			},
		}
		return b
	}

	baseline128 := bucketToSample(pid, makeBucket(128))
	require.Len(t, baseline128.Frames, 128)
	assert.False(t, baseline128.TraceHash.IsZero())

	tests := []struct {
		name          string
		nstk          uint64
		wantFrames    int
		checkFramePCs bool
		checkMatch128 bool
	}{
		{
			name:       "zero frames",
			nstk:       0,
			wantFrames: 0,
		},
		{
			name:          "normal stack under max",
			nstk:          5,
			wantFrames:    5,
			checkFramePCs: true,
		},
		{
			name:          "exact max stack depth",
			nstk:          128,
			wantFrames:    128,
			checkFramePCs: true,
			checkMatch128: true,
		},
		{
			name:          "deep stack 130 clamped to 128",
			nstk:          130,
			wantFrames:    128,
			checkFramePCs: true,
			checkMatch128: true,
		},
		{
			name:          "absurd stack depth 1<<40 clamped to 128",
			nstk:          1 << 40,
			wantFrames:    128,
			checkFramePCs: true,
			checkMatch128: true,
		},
		{
			name:          "max uint64 clamped to 128",
			nstk:          math.MaxUint64,
			wantFrames:    128,
			checkFramePCs: true,
			checkMatch128: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			bucket := makeBucket(tc.nstk)
			sample := bucketToSample(pid, bucket)

			assert.Equal(t, int64(pid), sample.ResourceKey.PID)
			assert.Equal(t, []uint64{17, 6, 4096, 1}, sample.ContextValues)
			require.Len(t, sample.Frames, tc.wantFrames)
			assert.Equal(t, tc.wantFrames, cap(sample.Frames))

			if tc.checkFramePCs {
				for i := range tc.wantFrames {
					f := sample.Frames[i].Value()
					assert.Equal(t, libpf.GoFrame, f.Type)
					assert.Equal(t, libpf.AddressOrLineno(fullStk[i]), f.AddressOrLineno)
				}
			}

			if tc.wantFrames > 0 {
				assert.False(t, sample.TraceHash.IsZero())
			}

			if tc.checkMatch128 {
				assert.Equal(t, baseline128.TraceHash, sample.TraceHash)
				assert.Equal(t, baseline128.Frames, sample.Frames)
			}
		})
	}
}

func TestPreHandleTraceEmptyContextValues(t *testing.T) {
	op := New()
	keep := op.PreHandleTrace(&libpf.EbpfTrace{PID: 123}, process.Meta{}, attribute.Set{})
	assert.False(t, keep)
	assert.Empty(t, op.ProduceSnapshots())
}
