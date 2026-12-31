// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package libpf // import "go.opentelemetry.io/ebpf-profiler/libpf"

import (
	"encoding/binary"
	"hash/maphash"
	"unique"

	"github.com/zeebo/xxh3"

	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
	"go.opentelemetry.io/ebpf-profiler/stringutil"
)

const commLen = 16

// Comm is the fixed-size process command name buffer supplied by the kernel.
type Comm struct {
	buffer [commLen]uint8
}

// NewComm returns a Comm that preserves the full fixed-size kernel buffer.
func NewComm(buffer [commLen]uint8) Comm {
	return Comm{buffer: buffer}
}

// NewCommFromString returns a Comm initialized from str.
func NewCommFromString(str string) Comm {
	var buffer [commLen]uint8
	copy(buffer[:], str)
	return NewComm(buffer)
}

// String converts Comm's NUL-terminated fixed-size buffer into a Go string.
func (c Comm) String() string {
	return string(stringutil.CString(c.buffer[:]))
}

// FrameMappingFileData represents a backing file for a memory mapping.
type FrameMappingFileData struct {
	// FileID is the hash of the file.
	FileID FileID
	// FileName is the base filename of the executable.
	FileName String
	// GnuBuildID is the GNU build ID from .note.gnu.build-id, if any.
	GnuBuildID string
	// GoBuildID is the Go build ID from .note.go.buildid, if any.
	GoBuildID string
}

// FrameMappingFile is an interned FrameMappingFileData reference.
type FrameMappingFile struct {
	value unique.Handle[FrameMappingFileData]
}

// NewFrameMappingFile interns given FrameMappingFileData.
func NewFrameMappingFile(data FrameMappingFileData) FrameMappingFile {
	return FrameMappingFile{value: unique.Make(data)}
}

// Value returns the dereferences FrameMappingFileData.
func (fmf FrameMappingFile) Value() FrameMappingFileData {
	return fmf.value.Value()
}

// FrameMappingData contains file backed mapping data.
type FrameMappingData struct {
	// File is a reference to data about the backing file.
	File FrameMappingFile
	// Start contains the mapping start address (file virtual address).
	Start Address
	// End contains the mapping end address (file virtual address).
	End Address
	// FileOffset is the offset within the file for this mapping.
	FileOffset uint64
}

// FrameMapping is an interned FrameMappingData reference.
type FrameMapping struct {
	value unique.Handle[FrameMappingData]
}

// NewFrameMapping interns given FrameMappingData.
func NewFrameMapping(data FrameMappingData) FrameMapping {
	return FrameMapping{value: unique.Make(data)}
}

// Valid determines if the FrameMapping is valid.
func (fmf FrameMapping) Valid() bool {
	return fmf != FrameMapping{}
}

// Value returns the dereferenced FrameMappingData.
// This can be done only if it the FrameMapping is Valid.
func (fmf FrameMapping) Value() FrameMappingData {
	return fmf.value.Value()
}

// Frame represents one frame in a stack trace.
type Frame struct {
	// FunctionName is the name of the function for the frame.
	FunctionName String
	// SourceFile is the source code file name for the frame.
	SourceFile String
	// Mapping is a reference to the mapping data to which this Frame corresponds to.
	// Available only for frames executing on a file backed memory mapping.
	Mapping FrameMapping
	// SourceLine is the source code level line number of this frame.
	SourceLine SourceLineno
	// SourceColumn is the source code level column number of this frame.
	SourceColumn SourceColumn
	// An address in ELF VA space (native frame) or line number (interpreted frame).
	AddressOrLineno AddressOrLineno
	// FunctionOffset is the line offset from function start line for the frame.
	FunctionOffset uint32
	// Type is the frame type.
	Type FrameType
}

// FrameEntry pairs a Frame with its precomputed deterministic content hash.
// Frame is 56 bytes, so adding an 8-byte uint64 keeps FrameEntry at 64 bytes
// with zero extra heap allocation and no additional pointer words for the GC to scan.
type FrameEntry struct {
	Frame
	contentHash uint64
}

// NewFrameEntry interns frame and precomputes its deterministic content hash.
func NewFrameEntry(frame Frame) unique.Handle[FrameEntry] {
	return unique.Make(FrameEntry{
		Frame:       frame,
		contentHash: frameContentHash(frame),
	})
}

// Frames is a list of interned frames.
type Frames []unique.Handle[FrameEntry]

// Append interns and appends a frame to the slice of frames.
func (frames *Frames) Append(frame *Frame) {
	*frames = append(*frames, NewFrameEntry(*frame))
}

// Trace represents a stack trace.
type Trace struct {
	CustomLabels map[String]String
	Frames       Frames

	// cachedHash memoizes the result of Hash().
	// invalidTraceHash means the hash has not been computed yet.
	cachedHash TraceHash
}

var customLabelHashSeed = maphash.MakeSeed()

// frameHashLen is the size of the fixed-width per-frame record hashed by Hash.
const frameHashLen = 53

// frameContentHash returns a deterministic 64-bit hash of the frame's content
// fields so the hash survives the frame being collected and re-interned.
func frameContentHash(frame Frame) uint64 {
	var fileID FileID
	if frame.Mapping.Valid() {
		if file := frame.Mapping.Value().File; file != (FrameMappingFile{}) {
			fileID = file.Value().FileID
		}
	}
	fn := frame.FunctionName.String()
	src := frame.SourceFile.String()

	var buf [256]byte
	binary.LittleEndian.PutUint64(buf[0:], fileID.Hi())
	binary.LittleEndian.PutUint64(buf[8:], fileID.Lo())
	binary.LittleEndian.PutUint64(buf[16:], uint64(frame.AddressOrLineno))
	binary.LittleEndian.PutUint64(buf[24:], uint64(frame.SourceLine))
	binary.LittleEndian.PutUint64(buf[32:], uint64(frame.SourceColumn))
	binary.LittleEndian.PutUint32(buf[40:], frame.FunctionOffset)
	buf[44] = byte(frame.Type)
	// Length prefixes keep string boundaries unambiguous, as both may contain NUL.
	binary.LittleEndian.PutUint32(buf[45:], uint32(len(fn)))
	binary.LittleEndian.PutUint32(buf[49:], uint32(len(src)))

	if frameHashLen+len(fn)+len(src) <= len(buf) {
		n := frameHashLen
		n += copy(buf[n:], fn)
		n += copy(buf[n:], src)
		return xxh3.Hash(buf[:n])
	}
	return frameContentHashLong(buf[:frameHashLen], fn, src)
}

func frameContentHashLong(fixed []byte, fn, src string) uint64 {
	h := xxh3.New()
	_, _ = h.Write(fixed)
	_, _ = h.WriteString(fn)
	_, _ = h.WriteString(src)
	return h.Sum64()
}

// Hash returns a cached hash of the frames and custom labels for internal use.
// Mutations after the first call are not reflected.
func (t *Trace) Hash() TraceHash {
	if t.cachedHash != InvalidTraceHash {
		return t.cachedHash
	}

	frames := t.Frames
	var stackHashes [64]uint64
	var hashes []uint64
	if len(frames) <= len(stackHashes) {
		hashes = stackHashes[:len(frames)]
	} else {
		hashes = make([]uint64, len(frames))
	}
	for i, uniqueFrame := range frames {
		fh := uniqueFrame.Value().contentHash
		if fh == 0 {
			fh = frameContentHash(uniqueFrame.Value().Frame)
		}
		hashes[i] = fh
	}

	u := xxh3.Hash128(pfunsafe.FromSlice(hashes))
	if len(t.CustomLabels) > 0 {
		var labelsHash uint64
		// XOR makes label order irrelevant; map keys are unique.
		for key, value := range t.CustomLabels {
			labelsHash ^= maphash.Comparable(customLabelHashSeed, [2]String{key, value})
		}
		// 25-byte labeled record (25 % 8 == 1) cannot collide with any
		// unlabeled frame-hash sequence length.
		var lb [25]byte
		binary.LittleEndian.PutUint64(lb[0:], u.Hi)
		binary.LittleEndian.PutUint64(lb[8:], u.Lo)
		binary.LittleEndian.PutUint64(lb[16:], labelsHash)
		lb[24] = 1
		u = xxh3.Hash128(lb[:])
	}

	traceHash := NewTraceHash(u.Hi, u.Lo)
	t.cachedHash = traceHash
	return traceHash
}

type EbpfFrame []uint64

// The below code must match ebpf tracemgmt.h frame_header() layout.

// NewEbpfFrameHeader creates the first word of an eBPF frame.
// Typically used for testing and synthetic cache keys only.
func NewEbpfFrameHeader(ty FrameType, ff FrameFlags, l uint8, data uint64) uint64 {
	val := uint64(ty) << 60
	val |= uint64(ff) << 56
	val |= uint64(l) << 52
	return val | data
}

// NewEbpfFrame creates a new EbpfFrame slice with given header information.
// Typically used for testing only.
func NewEbpfFrame(ty FrameType, ff FrameFlags, l uint8, data uint64) []uint64 {
	ef := make([]uint64, l)
	ef[0] = NewEbpfFrameHeader(ty, ff, l, data)
	return ef
}

func (f EbpfFrame) Type() FrameType {
	return FrameType(f[0] >> 60)
}

func (f EbpfFrame) Flags() FrameFlags {
	return FrameFlags((f[0] >> 56) & 0xf)
}

func (f EbpfFrame) Length() uint8 {
	return uint8(f[0]>>52) & 0xf
}

func (f EbpfFrame) Data() uint64 {
	return uint64(f[0]) & 0xfffffffffffff
}

func (f EbpfFrame) Variable(ndx int) uint64 {
	return f[ndx+1]
}

// ThreadLabels contains per-thread custom labels with interned keys and values.
type ThreadLabels map[String]String

// ThreadLabelDecoder decodes a per-thread custom-label payload into labels plus a
// count of entries it could not decode. Implementations must be
// concurrency-safe, and DecodeLabels must not retain or alias data, which
// points into a reused ring buffer. The returned map belongs to the caller,
// which may mutate it.
type ThreadLabelDecoder interface {
	DecodeLabels(data []byte) (labels ThreadLabels, dropped int)
}
