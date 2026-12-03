// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package processmanager // import "go.opentelemetry.io/ebpf-profiler/processmanager"

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"unique"
	"unsafe"

	lru "github.com/elastic/go-freelru"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

const (
	// emptyCompactBucket is the uint16 sentinel marking an empty bucket slot.
	emptyCompactBucket = uint16(math.MaxUint16)

	// maxCompactFrameCacheCap is the largest capacity representable with uint16
	// indices while keeping emptyCompactBucket (0xFFFF) reserved and len <= cap.
	maxCompactFrameCacheCap = uint32(math.MaxUint16 - 1) // 65534
)

// frameCache is the internal single-goroutine cache interface used by ProcessManager
// for HandleTrace and appendKernelFrames symbolization results (no TTL, no OnEvict).
//
// Value ownership contract:
//   - Callers must pass an owned, immutable libpf.Frames slice to Add (for example,
//     slices.Clone(...) or a newly allocated libpf.Frames{frame}) and must not mutate
//     its backing array after insertion.
//   - Get returns a read-only libpf.Frames slice sharing the cached backing array
//     (with cap == len); callers must only read or copy its elements (for example,
//     append(trace.Frames, cached...)) and must never mutate or append to it in place.
//   - Empty slices (len == 0) are normalized to nil on Get.
//   - Slices exceeding math.MaxUint16 elements are not cached (Add returns false).
//   - Implementations are not concurrency-safe; HandleTrace is single-goroutine.
type frameCache interface {
	Get(key frameCacheKey) (libpf.Frames, bool)
	Add(key frameCacheKey, value libpf.Frames) bool
	Len() int
}

// compactFrameElement stores one LRU entry in 56 bytes (vs 88 bytes in go-freelru)
// by omitting unused TTL metadata, narrowing link indices to uint16, and packing
// the read-only libpf.Frames slice as (typed pointer + uint16 length).
//
// Layout on 64-bit platforms (sizeof = 56, alignof = 8):
//   - key:        offset  0..31 (32 B)
//   - valPtr:     offset 32..39 ( 8 B, typed *unique.Handle[libpf.Frame] for GC)
//   - valLen:     offset 40..41 ( 2 B)
//   - nextBucket: offset 42..43 ( 2 B)
//   - prevBucket: offset 44..45 ( 2 B)
//   - bucketPos:  offset 46..47 ( 2 B)
//   - next:       offset 48..49 ( 2 B)
//   - prev:       offset 50..51 ( 2 B)
//   - padding:    offset 52..55 ( 4 B)
type compactFrameElement struct {
	key        frameCacheKey
	valPtr     *unique.Handle[libpf.Frame]
	valLen     uint16
	nextBucket uint16
	prevBucket uint16
	bucketPos  uint16
	next       uint16
	prev       uint16
}

// compactFrameCache is a fixed-capacity, non-thread-safe LRU cache with exact
// elastic/go-freelru v0.16.0 eviction and recency semantics, specialized for
// pm.frameCache when capacity <= maxCompactFrameCacheCap.
//
// At the default capacity of 16384:
//   - buckets:  32 KiB ([]uint16 vs 64 KiB []uint32)
//   - elements: 896 KiB (56 B vs 1408 KiB at 88 B)
//   - total:    928 KiB (-37% vs 1472 KiB)
type compactFrameCache struct {
	buckets  []uint16
	elements []compactFrameElement
	hash     func(frameCacheKey) uint32
	head     uint16
	len      uint16
	cap      uint16
	size     uint32
	mask     uint32
}

// newFrameCache creates a frameCache with exact LRU eviction semantics.
// Capacities in [1, maxCompactFrameCacheCap] use compactFrameCache; larger
// capacities fall back to go-freelru.
func newFrameCache(capacity uint32, hash func(frameCacheKey) uint32) (frameCache, error) {
	if capacity == 0 {
		return nil, errors.New("capacity must be positive")
	}
	if hash == nil {
		return nil, errors.New("hash function must be set")
	}
	if capacity > maxCompactFrameCacheCap {
		return lru.New[frameCacheKey, libpf.Frames](capacity, hash)
	}
	return newCompactFrameCache(capacity, hash)
}

func newCompactFrameCache(capacity uint32, hash func(frameCacheKey) uint32) (*compactFrameCache, error) {
	if capacity == 0 {
		return nil, errors.New("capacity must be positive")
	}
	if capacity > maxCompactFrameCacheCap {
		return nil, fmt.Errorf("capacity %d exceeds compact uint16 limit %d", capacity, maxCompactFrameCacheCap)
	}
	if hash == nil {
		return nil, errors.New("hash function must be set")
	}

	buckets := make([]uint16, capacity)
	for i := range buckets {
		buckets[i] = emptyCompactBucket
	}
	c := &compactFrameCache{
		buckets:  buckets,
		elements: make([]compactFrameElement, capacity),
		hash:     hash,
		cap:      uint16(capacity),
		size:     capacity,
	}
	if bits.OnesCount32(capacity) == 1 {
		c.mask = capacity - 1
	}
	return c, nil
}

func packFrameSlice(f libpf.Frames) (*unique.Handle[libpf.Frame], uint16, bool) {
	n := len(f)
	if n == 0 {
		return nil, 0, true
	}
	if n > math.MaxUint16 {
		return nil, 0, false
	}
	return &f[0], uint16(n), true
}

func unpackFrameSlice(ptr *unique.Handle[libpf.Frame], n uint16) libpf.Frames {
	if n == 0 || ptr == nil {
		return nil
	}
	return unsafe.Slice(ptr, n)
}

func (c *compactFrameCache) hashToBucketPos(h uint32) uint16 {
	if c.mask != 0 {
		return uint16(h & c.mask)
	}
	return uint16((uint64(h) * uint64(c.size)) >> 32)
}

func (c *compactFrameCache) setHead(pos uint16) {
	e := c.elements
	head := c.head
	headNext := e[head].next
	e[pos].prev = head
	e[pos].next = headNext
	e[headNext].prev = pos
	e[head].next = pos
	c.head = pos
}

func (c *compactFrameCache) unlinkElement(pos uint16) {
	e := c.elements
	p := e[pos].prev
	n := e[pos].next
	e[p].next = n
	e[n].prev = p
}

func (c *compactFrameCache) promoteToHead(pos uint16) {
	if pos != c.head {
		c.unlinkElement(pos)
		c.setHead(pos)
	}
}

func (c *compactFrameCache) unlinkBucket(pos uint16) {
	e := c.elements
	prevB := e[pos].prevBucket
	nextB := e[pos].nextBucket
	if prevB == nextB && prevB == pos {
		c.buckets[e[pos].bucketPos] = emptyCompactBucket
		return
	}
	e[prevB].nextBucket = nextB
	e[nextB].prevBucket = prevB
	c.buckets[e[pos].bucketPos] = nextB
}

func (c *compactFrameCache) evict(pos uint16) {
	if pos == c.head {
		c.head = c.elements[pos].prev
	}
	c.unlinkElement(pos)
	c.unlinkBucket(pos)
	c.elements[pos].valPtr = nil
	c.elements[pos].valLen = 0
	c.len--
}

func (c *compactFrameCache) allocSlot() (uint16, bool) {
	if c.len < c.cap {
		return c.len, false
	}
	pos := c.elements[c.head].next
	c.evict(pos)
	return pos, true
}

func (c *compactFrameCache) linkIntoBucket(bPos, pos, startPos uint16) {
	e := c.elements
	c.buckets[bPos] = pos
	e[pos].bucketPos = bPos
	if startPos == emptyCompactBucket {
		e[pos].nextBucket = pos
		e[pos].prevBucket = pos
		return
	}
	e[pos].nextBucket = startPos
	prevB := e[startPos].prevBucket
	e[pos].prevBucket = prevB
	e[prevB].nextBucket = pos
	e[startPos].prevBucket = pos
}

func (c *compactFrameCache) insert(pos uint16, key frameCacheKey, ptr *unique.Handle[libpf.Frame], n uint16) {
	e := &c.elements[pos]
	e.key = key
	e.valPtr = ptr
	e.valLen = n

	if c.len == 0 {
		e.prev = pos
		e.next = pos
		c.head = pos
	} else if pos != c.head {
		c.setHead(pos)
	}
	c.len++
}

func (c *compactFrameCache) findInBucket(startPos uint16, key frameCacheKey) (uint16, bool) {
	e := c.elements
	pos := startPos
	for {
		if key == e[pos].key {
			return pos, true
		}
		pos = e[pos].nextBucket
		if pos == startPos {
			return emptyCompactBucket, false
		}
	}
}

// Get returns the cached read-only libpf.Frames slice for key and promotes the
// entry to the most-recently-used position. See frameCache for the value contract.
func (c *compactFrameCache) Get(key frameCacheKey) (libpf.Frames, bool) {
	startPos := c.buckets[c.hashToBucketPos(c.hash(key))]
	if startPos == emptyCompactBucket {
		return nil, false
	}

	pos, ok := c.findInBucket(startPos, key)
	if !ok {
		return nil, false
	}
	c.promoteToHead(pos)
	e := &c.elements[pos]
	return unpackFrameSlice(e.valPtr, e.valLen), true
}

// Add inserts or updates key with an owned, immutable value slice.
// Returns true if an older entry was evicted. See frameCache for the value contract.
func (c *compactFrameCache) Add(key frameCacheKey, value libpf.Frames) bool {
	ptr, n, ok := packFrameSlice(value)
	if !ok {
		return false
	}

	bPos := c.hashToBucketPos(c.hash(key))
	startPos := c.buckets[bPos]

	if startPos != emptyCompactBucket {
		if pos, found := c.findInBucket(startPos, key); found {
			c.elements[pos].valPtr = ptr
			c.elements[pos].valLen = n
			c.promoteToHead(pos)
			return false
		}
	}

	pos, evicted := c.allocSlot()
	if evicted {
		// Re-read startPos in case the evicted entry was in bPos.
		startPos = c.buckets[bPos]
	}
	c.linkIntoBucket(bPos, pos, startPos)
	c.insert(pos, key, ptr, n)
	return evicted
}

// Len returns the number of entries currently stored in the cache.
func (c *compactFrameCache) Len() int {
	return int(c.len)
}

// keys returns keys from oldest to newest (used in tests to verify exact LRU order).
func (c *compactFrameCache) keys() []frameCacheKey {
	out := make([]frameCacheKey, 0, c.len)
	if c.len == 0 {
		return out
	}
	pos := c.elements[c.head].next
	for range c.len {
		out = append(out, c.elements[pos].key)
		pos = c.elements[pos].next
	}
	return out
}
