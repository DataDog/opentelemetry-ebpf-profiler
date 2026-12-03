// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package oom

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/support"
)

func TestPopulateBucketTrace(t *testing.T) {
	const (
		bias   = uint64(0x555555153000)
		fileID = uint64(0x1122334455667788)
	)

	var fullStk [128]uint64
	for i := range fullStk {
		fullStk[i] = bias + uint64(0x401000+i*16)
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

	var baselineTrace libpf.EbpfTrace
	var baselineCtx [4]uint64
	populateBucketTrace(&baselineTrace, &baselineCtx, makeBucket(128), 1, bias, fileID)
	require.Equal(t, uint16(128), baselineTrace.NumFrames)
	require.Len(t, baselineTrace.FrameData, 256)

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
			var trace libpf.EbpfTrace
			var ctxVals [4]uint64
			populateBucketTrace(&trace, &ctxVals, makeBucket(tc.nstk), 1, bias, fileID)

			assert.Equal(t, []uint64{17, 6, 4096, 1}, trace.ContextValues)
			assert.Equal(t, uint16(tc.wantFrames), trace.NumFrames)
			require.Len(t, trace.FrameData, tc.wantFrames*2)

			if tc.checkFramePCs {
				idx := 0
				for frames := libpf.EbpfFrame(trace.FrameData); len(frames) > 0; frames = frames[frames.Length():] {
					f := frames[:frames.Length()]
					assert.Equal(t, libpf.NativeFrame, f.Type())
					assert.True(t, f.Flags().ReturnAddress())
					assert.Equal(t, uint8(2), f.Length())
					assert.Equal(t, fullStk[idx]-bias, f.Data())
					assert.Equal(t, fileID, f.Variable(0))
					idx++
				}
				assert.Equal(t, tc.wantFrames, idx)
			}

			if tc.checkMatch128 {
				assert.Equal(t, baselineTrace.FrameData, trace.FrameData)
			}
		})
	}
}

func TestExpandTraceEmptyContextValues(t *testing.T) {
	op := New()
	emitted := 0
	op.ExpandTrace(&libpf.EbpfTrace{PID: 123}, func(*libpf.EbpfTrace) {
		emitted++
	})
	assert.Zero(t, emitted)
}
