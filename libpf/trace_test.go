// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package libpf

import (
	"encoding/binary"
	"runtime"
	"strings"
	"testing"
	"unique"
	"unsafe"

	"github.com/stretchr/testify/assert"
)

func TestNewEbpfFrameHeaderMatchesNewEbpfFrame(t *testing.T) {
	header := NewEbpfFrameHeader(NativeFrame, FrameFlags(0x3), 2, 0x12345)
	frame := NewEbpfFrame(NativeFrame, FrameFlags(0x3), 2, 0x12345)

	assert.Equal(t, header, frame[0])
}

func newHashTestTrace() *Trace {
	trace := &Trace{}
	for i := range uint64(3) {
		trace.Frames.Append(&Frame{
			Type:            NativeFrame,
			AddressOrLineno: AddressOrLineno(i),
			Mapping: NewFrameMapping(FrameMappingData{
				File: NewFrameMappingFile(FrameMappingFileData{
					FileID: NewFileID(i, i),
				}),
			}),
		})
	}
	return trace
}

func TestTraceHashCustomLabels(t *testing.T) {
	labels := map[String]String{
		Intern("first"):  Intern("one"),
		Intern("second"): Intern("two"),
	}
	trace := newHashTestTrace()
	trace.CustomLabels = labels
	hash := trace.Hash()

	reordered := make(map[String]String)
	reordered[Intern("second")] = Intern("two")
	reordered[Intern("first")] = Intern("one")

	tests := map[string]struct {
		labels map[String]String
		equal  bool
	}{
		"same labels in reverse order": {labels: reordered, equal: true},
		"different value": {labels: map[String]String{
			Intern("first"):  Intern("different"),
			Intern("second"): Intern("two"),
		}},
		"different key": {labels: map[String]String{
			Intern("other"):  Intern("one"),
			Intern("second"): Intern("two"),
		}},
		"swapped values": {labels: map[String]String{
			Intern("first"):  Intern("two"),
			Intern("second"): Intern("one"),
		}},
		"missing label": {labels: map[String]String{
			Intern("first"): Intern("one"),
		}},
		"nil labels":   {},
		"empty labels": {labels: map[String]String{}},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			other := newHashTestTrace()
			other.CustomLabels = test.labels
			otherHash := other.Hash()
			if test.equal {
				assert.Equal(t, hash, otherHash)
			} else {
				assert.NotEqual(t, hash, otherHash)
			}
			assert.Equal(t, otherHash, other.Hash())
		})
	}

	empty := newHashTestTrace()
	empty.CustomLabels = map[String]String{}
	assert.Equal(t, newHashTestTrace().Hash(), empty.Hash())

	emptyPair := newHashTestTrace()
	emptyPair.CustomLabels = map[String]String{Intern(""): Intern("")}
	assert.NotEqual(t, empty.Hash(), emptyPair.Hash())

	differentFrames := &Trace{CustomLabels: labels}
	assert.NotEqual(t, hash, differentFrames.Hash())

	trace.CustomLabels[Intern("first")] = Intern("changed")
	trace.Frames = nil
	assert.Equal(t, hash, trace.Hash())
}

func TestTraceHashStringBoundary(t *testing.T) {
	newTrace := func(functionName, sourceFile string) *Trace {
		trace := &Trace{}
		trace.Frames.Append(&Frame{
			FunctionName: Intern(functionName),
			SourceFile:   Intern(sourceFile),
		})
		return trace
	}
	assert.NotEqual(t, newTrace("a\x00b", "c").Hash(), newTrace("a", "b\x00c").Hash())
}

func TestFrameEntryAndPrecomputedHash(t *testing.T) {
	assert.Equal(t, uintptr(64), unsafe.Sizeof(FrameEntry{}))

	f := Frame{
		Type:            PythonFrame,
		FunctionName:    Intern("worker.run"),
		SourceFile:      Intern("/app/worker.py"),
		SourceLine:      42,
		AddressOrLineno: 100,
		Mapping: NewFrameMapping(FrameMappingData{
			File:  NewFrameMappingFile(FrameMappingFileData{FileID: NewFileID(1, 2)}),
			Start: 0x1000,
			End:   0x2000,
		}),
	}
	h := NewFrameEntry(f)
	assert.Equal(t, f, h.Value().Frame)

	// Unprecomputed FrameEntry (via direct unique.Make) falls back to the same hash.
	raw := unique.Make(FrameEntry{Frame: f})
	assert.Equal(t, (&Trace{Frames: Frames{h}}).Hash(), (&Trace{Frames: Frames{raw}}).Hash())

	// Fast path and streaming fallback (>256B strings) must agree and distinguish inputs.
	var fixed [frameHashLen]byte
	fixed[44] = byte(PythonFrame)
	binary.LittleEndian.PutUint32(fixed[45:], uint32(len("ab")))
	binary.LittleEndian.PutUint32(fixed[49:], uint32(len("c")))
	shortFrame := Frame{Type: PythonFrame, FunctionName: Intern("ab"), SourceFile: Intern("c")}
	assert.Equal(t, frameContentHash(shortFrame), frameContentHashLong(fixed[:], "ab", "c"))

	longFn := strings.Repeat("a", 200)
	longSrc := strings.Repeat("b", 200)
	tLong1 := &Trace{Frames: Frames{NewFrameEntry(Frame{Type: PythonFrame, FunctionName: Intern(longFn), SourceFile: Intern(longSrc)})}}
	tLong2 := &Trace{Frames: Frames{NewFrameEntry(Frame{Type: PythonFrame, FunctionName: Intern(longFn + "x"), SourceFile: Intern(longSrc)})}}
	assert.NotEqual(t, tLong1.Hash(), tLong2.Hash())

	// Deep stacks (>64 frames heap fallback) hash deterministically.
	deep1, deep2 := &Trace{}, &Trace{}
	for i := range uint64(80) {
		fr := Frame{Type: NativeFrame, AddressOrLineno: AddressOrLineno(i)}
		deep1.Frames.Append(&fr)
		deep2.Frames.Append(&fr)
	}
	assert.Equal(t, deep1.Hash(), deep2.Hash())

	// Content-based hash survives GC and re-interning.
	makeEphemeral := func() TraceHash {
		tr := &Trace{}
		tr.Frames.Append(&Frame{
			Type:         PythonFrame,
			FunctionName: Intern("ephemeral_gc_fn"),
			SourceFile:   Intern("/tmp/ephemeral.py"),
		})
		return tr.Hash()
	}
	h1 := makeEphemeral()
	runtime.GC()
	runtime.GC()
	assert.Equal(t, h1, makeEphemeral())
}
