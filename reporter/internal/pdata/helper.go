package pdata // import "go.opentelemetry.io/ebpf-profiler/reporter/internal/pdata"

import (
	"hash/fnv"
	"math/bits"
	"unique"
	"unsafe"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfunsafe"
)

// locationInfo is a helper used to deduplicate Locations.
type locationInfo struct {
	address       uint64
	mappingIndex  int32
	frameType     libpf.FrameType
	hasLine       bool
	lineNumber    int64
	columnNumber  int64
	functionIndex int32
}

// funcInfo is a helper used to deduplicate Functions.
type funcInfo struct {
	nameIdx     int32
	fileNameIdx int32
}

// stackInfo is a helper used to deduplicate Stacks.
type stackInfo struct {
	locationIndicesHash uint64
}

// hashLocationIndices computes a hash for a slice of location indices.
func hashLocationIndices(locationIndices []int32) uint64 {
	h := fnv.New64a()
	h.Write(pfunsafe.FromSlice(locationIndices))
	return h.Sum64()
}

// linkInfo is a helper used to deduplicate Links.
type linkInfo struct {
	spanID  libpf.SpanID
	traceID libpf.TraceID
}

const (
	// maxFrameCacheSets caps the per-Generate 2-way frame->location cache
	// (power of two sets, 2 entries per set = 32 bytes/set, 64 KiB max) so
	// worst-case zero-reuse profiles stay bounded in memory and never rehash.
	maxFrameCacheSets = 2048
	fibonacciHashMult = 0x9e3779b97f4a7c15
)

// Compile-time check that unique.Handle[libpf.Frame] is pointer-sized.
var _ [unsafe.Sizeof(uintptr(0))]byte = [unsafe.Sizeof(unique.Handle[libpf.Frame]{})]byte{}

// frameCacheEntry stores a resolved interned Frame -> LocationTable index.
// indexPlusOne stores idx+1 so 0 distinguishes an empty slot from cached index 0.
type frameCacheEntry struct {
	frame        unique.Handle[libpf.Frame]
	indexPlusOne int32
}

// frameCacheSet holds two ways in 32 bytes (half a 64-byte cache line) so both
// probes stay in one cache line and cold tail frames do not immediately evict
// hot frames on a single conflict.
type frameCacheSet [2]frameCacheEntry

type frameLocCache struct {
	sets  []frameCacheSet
	shift uint8
}

func newFrameLocCache(totalFrames int) frameLocCache {
	if totalFrames <= 1 {
		return frameLocCache{}
	}
	setsNeeded := min((totalFrames+1)/2, maxFrameCacheSets)
	nSets := max(1<<bits.Len(uint(setsNeeded-1)), 2)
	return frameLocCache{
		sets:  make([]frameCacheSet, nSets),
		shift: uint8(64 - bits.TrailingZeros(uint(nSets))),
	}
}

func (c frameLocCache) slot(h *unique.Handle[libpf.Frame]) *frameCacheSet {
	if len(c.sets) == 0 {
		return nil
	}
	// Reading the handle's pointer bits for slot indexing never converts back
	// to a pointer; hits are always verified via safe handle equality.
	idx := (uint64(*(*uintptr)(unsafe.Pointer(h))) * fibonacciHashMult) >> (c.shift & 63)
	return &c.sets[idx]
}

func (s *frameCacheSet) lookup(frame unique.Handle[libpf.Frame]) (int32, bool) {
	if s[0].frame == frame && s[0].indexPlusOne != 0 {
		return s[0].indexPlusOne - 1, true
	}
	if s[1].frame == frame && s[1].indexPlusOne != 0 {
		idx := s[1].indexPlusOne - 1
		s[0], s[1] = s[1], s[0]
		return idx, true
	}
	return 0, false
}

func (s *frameCacheSet) insert(frame unique.Handle[libpf.Frame], idx int32) {
	s[1] = s[0]
	s[0] = frameCacheEntry{
		frame:        frame,
		indexPlusOne: idx + 1,
	}
}
