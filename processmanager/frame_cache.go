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

var zeroFrame unique.Handle[libpf.Frame]

type frameCacheEntry struct {
	key   frameCacheKey
	frame unique.Handle[libpf.Frame] // non-zero for inline 1-frame entries
}

// frameCacheSet is an 8-way set-associative cache set using Static Re-Reference
// Interval Prediction (SRRIP) and 8-bit hash tags.
//
// Storing the 8 tags and SRRIP counters together at the front of the set keeps
// miss rejections to a single cache line and hot hits to two adjacent cache
// lines with zero writes when already at rrpvHot.
type frameCacheSet struct {
	tags    [frameCacheWays]uint8 // 0 marks an empty slot
	rrpv    [frameCacheWays]uint8 // 0..3 SRRIP counter per way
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
	activeWays int // 8 for capacity >= 8; capacity for capacity < 8
	count      int
}

// newFrameCache creates a frameCache bounded to at most capacity entries.
func newFrameCache(capacity uint32) (*frameCache, error) {
	if capacity == 0 {
		return nil, errors.New("capacity must be positive")
	}
	numSets := max(capacity/frameCacheWays, 1)
	return &frameCache{
		sets:       make([]frameCacheSet, numSets),
		activeWays: min(int(capacity), frameCacheWays),
	}, nil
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
	return uint32((uint64(uint32(h)) * uint64(len(c.sets))) >> 32)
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
			if f := s.entries[i].frame; f != zeroFrame {
				*dst = append(*dst, f)
			} else if multi := c.multi[slotID(sIdx, i)]; len(multi) > 0 {
				*dst = append(*dst, multi...)
			}
			return true
		}
	}
	return false
}

// Add inserts or updates key with frames. Single-frame and empty values are
// stored inline with zero heap allocations; multi-frame slices are cloned
// internally.
func (c *frameCache) Add(key *frameCacheKey, frames libpf.Frames) {
	h := hashFrameCacheKey64(key)
	sIdx := c.setIndex(h)
	s := &c.sets[sIdx]
	tag := frameCacheTag(h)

	// Update existing entry in place.
	for i := range c.activeWays {
		if s.tags[i] == tag && s.entries[i].key == *key {
			c.writeWay(s, sIdx, i, tag, key, frames, rrpvHot)
			return
		}
	}

	// Prefer the first empty active slot.
	for i := range c.activeWays {
		if s.tags[i] == 0 {
			c.count++
			c.writeWay(s, sIdx, i, tag, key, frames, rrpvInsert)
			return
		}
	}

	// Set is full: evict an active way using SRRIP.
	victim := c.selectVictim(s)
	c.writeWay(s, sIdx, victim, tag, key, frames, rrpvInsert)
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
	frames libpf.Frames,
	rrpv uint8,
) {
	slot := slotID(sIdx, way)
	if s.tags[way] != 0 && s.entries[way].frame == zeroFrame {
		delete(c.multi, slot)
	}

	s.tags[way] = tag
	s.rrpv[way] = rrpv
	s.entries[way].key = *key

	if len(frames) == 1 && frames[0] != zeroFrame {
		s.entries[way].frame = frames[0]
		return
	}

	s.entries[way].frame = zeroFrame
	if len(frames) > 0 {
		if c.multi == nil {
			c.multi = make(map[uint32]libpf.Frames)
		}
		c.multi[slot] = slices.Clone(frames)
	}
}

// Len returns the number of entries currently stored in the cache.
func (c *frameCache) Len() int {
	return c.count
}
