// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"errors"
	"math/bits"
	"slices"
	"unique"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

const (
	// frameCacheWays is the associativity of each set in frameCache.
	frameCacheWays = 8

	// SRRIP re-reference prediction values (0 = hot, 3 = victim).
	// Newly inserted entries start at rrpvInsert so one-shot scan bursts are
	// evicted before entries that have been re-referenced.
	rrpvHot    uint8 = 0
	rrpvInsert uint8 = 2
	rrpvVictim uint8 = 3
)

type frameCacheEntryKind uint8

const (
	frameEntryEmpty frameCacheEntryKind = iota
	frameEntrySingle
	frameEntryZero
	frameEntryMulti
)

type frameCacheEntry struct {
	key   frameCacheKey
	frame unique.Handle[libpf.Frame] // inline 1-frame value (zero heap allocation)
}

// frameCacheSet is an 8-way set-associative cache set using Static Re-Reference
// Interval Prediction (SRRIP) and 8-bit hash tags.
//
// Storing the 8 tags, SRRIP counters, and entry kinds together at the front of
// the set keeps miss rejections to a single cache line and hot hits to two
// adjacent cache lines with zero writes when already at rrpvHot.
type frameCacheSet struct {
	tags    [frameCacheWays]uint8               // 0 marks an empty slot
	rrpv    [frameCacheWays]uint8               // 0..3 SRRIP counter per way
	kind    [frameCacheWays]frameCacheEntryKind // empty / single / zero / multi
	entries [frameCacheWays]frameCacheEntry
}

// frameCache is a fixed-capacity, single-goroutine, 8-way set-associative cache
// specialized for ProcessManager frame symbolization results.
//
// Single-frame entries (~95% of all entries: native, kernel, Go, Python, etc.)
// are stored inline in frameCacheEntry.frame with zero heap allocations.
// Multi-frame entries (e.g., HotSpot inlined JIT frames) are cloned into a side
// map keyed by slot index and deleted on overwrite or eviction.
//
// Not concurrency-safe: ProcessManager accesses frameCache exclusively from its
// single trace worker goroutine (or HandleTraceSync).
type frameCache struct {
	sets       []frameCacheSet
	multi      map[uint32]libpf.Frames
	mask       uint32 // non-zero when len(sets) is a power of 2
	numSets    uint32
	activeWays int // 8 for capacity >= 8; capacity for capacity < 8
	count      int
}

// newFrameCache creates a frameCache bounded to at most capacity entries.
func newFrameCache(capacity uint32) (*frameCache, error) {
	if capacity == 0 {
		return nil, errors.New("capacity must be positive")
	}

	var numSets uint32
	activeWays := frameCacheWays
	if capacity < frameCacheWays {
		numSets = 1
		activeWays = int(capacity)
	} else {
		numSets = capacity / frameCacheWays
	}

	c := &frameCache{
		sets:       make([]frameCacheSet, numSets),
		numSets:    numSets,
		activeWays: activeWays,
	}
	if bits.OnesCount32(numSets) == 1 {
		c.mask = numSets - 1
	}
	return c, nil
}

// hashFrameCacheKey64 computes an inline 64-bit hash of k with full avalanche
// across both low bits (set index) and high bits (8-bit tag), without reading
// struct padding bytes.
func hashFrameCacheKey64(k *frameCacheKey) uint64 {
	const (
		c0 = 0xa0761d6478bd642f
		c1 = 0xe7037ed1a0b428db
	)
	h0 := (k.data[0]^c0)*c1 ^ k.data[1]
	h1 := (k.data[2]^c1)*c0 ^ uint64(k.pid)
	hi, lo := bits.Mul64(h0^c0, h1^c1)
	hi2, lo2 := bits.Mul64((hi^lo)^c0, c1)
	return hi2 ^ lo2
}

// hashFrameCacheKey returns a 32-bit hash of fk.
func hashFrameCacheKey(fk frameCacheKey) uint32 {
	return uint32(hashFrameCacheKey64(&fk))
}

// frameCacheTag derives a non-zero 8-bit tag from the upper byte of h.
// Tag 0 is reserved to mark empty slots.
func frameCacheTag(h uint64) uint8 {
	t := uint8(h >> 56)
	if t == 0 {
		return 1
	}
	return t
}

func (c *frameCache) setIndex(h uint64) uint32 {
	if c.mask != 0 {
		return uint32(h) & c.mask
	}
	return uint32((uint64(uint32(h)) * uint64(c.numSets)) >> 32)
}

func slotID(setIdx uint32, way int) uint32 {
	return (setIdx << 3) | uint32(way)
}

// AppendTo looks up key and, on a hit, appends the cached frames to *dst and
// returns true. On a miss, *dst is unmodified and false is returned.
func (c *frameCache) AppendTo(key *frameCacheKey, dst *libpf.Frames) bool {
	h := hashFrameCacheKey64(key)
	sIdx := c.setIndex(h)
	s := &c.sets[sIdx]
	tag := frameCacheTag(h)
	for i, t := range s.tags {
		if t == tag && s.entries[i].key == *key {
			// Skip the write if already hot to avoid dirtying the cache line.
			if s.rrpv[i] != rrpvHot {
				s.rrpv[i] = rrpvHot
			}
			switch s.kind[i] {
			case frameEntrySingle:
				*dst = append(*dst, s.entries[i].frame)
			case frameEntryMulti:
				*dst = append(*dst, c.multi[slotID(sIdx, i)]...)
			}
			return true
		}
	}
	return false
}

// Get looks up key and returns a newly appended copy of its cached frames.
// Hot callers should prefer AppendTo to avoid allocating a slice for 1-frame hits.
func (c *frameCache) Get(key frameCacheKey) (libpf.Frames, bool) {
	var out libpf.Frames
	if !c.AppendTo(&key, &out) {
		return nil, false
	}
	return out, true
}

// Add inserts or updates key with frames. Single-frame and empty values are
// stored inline with zero allocations; multi-frame slices are cloned internally.
func (c *frameCache) Add(key *frameCacheKey, frames libpf.Frames) {
	switch len(frames) {
	case 0:
		c.insert(key, unique.Handle[libpf.Frame]{}, nil, true)
	case 1:
		c.insert(key, frames[0], nil, false)
	default:
		c.insert(key, unique.Handle[libpf.Frame]{}, frames, false)
	}
}

// AddSingle inserts or updates key with a single interned frame without
// constructing a slice.
func (c *frameCache) AddSingle(key *frameCacheKey, frame unique.Handle[libpf.Frame]) {
	c.insert(key, frame, nil, false)
}

func (c *frameCache) insert(
	key *frameCacheKey,
	single unique.Handle[libpf.Frame],
	multi libpf.Frames,
	isZero bool,
) {
	h := hashFrameCacheKey64(key)
	sIdx := c.setIndex(h)
	s := &c.sets[sIdx]
	tag := frameCacheTag(h)

	// Update existing entry in place.
	for i := range c.activeWays {
		if s.tags[i] == tag && s.entries[i].key == *key {
			c.writeWay(s, sIdx, i, tag, key, single, multi, isZero, false, true)
			return
		}
	}

	// Prefer the first empty active slot.
	for i := range c.activeWays {
		if s.kind[i] == frameEntryEmpty {
			c.writeWay(s, sIdx, i, tag, key, single, multi, isZero, true, false)
			return
		}
	}

	// Set is full: evict an active way using SRRIP.
	victim := c.selectVictim(s)
	c.writeWay(s, sIdx, victim, tag, key, single, multi, isZero, false, false)
}

func (c *frameCache) selectVictim(s *frameCacheSet) int {
	for {
		for i := range c.activeWays {
			if s.rrpv[i] == rrpvVictim {
				return i
			}
		}
		for i := range c.activeWays {
			s.rrpv[i]++
		}
	}
}

func (c *frameCache) writeWay(
	s *frameCacheSet,
	sIdx uint32,
	way int,
	tag uint8,
	key *frameCacheKey,
	single unique.Handle[libpf.Frame],
	multi libpf.Frames,
	isZero, isNew, isUpdate bool,
) {
	slot := slotID(sIdx, way)
	if s.kind[way] == frameEntryMulti {
		delete(c.multi, slot)
	}
	if isNew {
		c.count++
	}

	s.tags[way] = tag
	s.entries[way].key = *key

	switch {
	case len(multi) > 1:
		s.entries[way].frame = unique.Handle[libpf.Frame]{}
		s.kind[way] = frameEntryMulti
		if c.multi == nil {
			c.multi = make(map[uint32]libpf.Frames)
		}
		c.multi[slot] = slices.Clone(multi)
	case isZero:
		s.entries[way].frame = unique.Handle[libpf.Frame]{}
		s.kind[way] = frameEntryZero
	default:
		s.entries[way].frame = single
		s.kind[way] = frameEntrySingle
	}

	if isUpdate {
		s.rrpv[way] = rrpvHot
	} else {
		s.rrpv[way] = rrpvInsert
	}
}

// Len returns the number of entries currently stored in the cache.
func (c *frameCache) Len() int {
	return c.count
}
