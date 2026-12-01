// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer // import "go.opentelemetry.io/ebpf-profiler/tracer"

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/elastic/go-perf"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
)

const (
	perfRecordHeaderSize      = 8
	perfRecordTypeLost        = uint32(perf.RecordTypeLost)
	perfRecordTypeLostSamples = uint32(perf.RecordTypeLostSamples)
	perfRecordTypeThrottle    = uint32(perf.RecordTypeThrottle)
	perfRecordTypeUnthrottle  = uint32(perf.RecordTypeUnthrottle)
	perfRecordTypeSample      = uint32(perf.RecordTypeSample)

	// buildPEBSAttr sample payload layout (minimum when callchain nr == 0):
	// IP(8) + Pid(4) + Tid(4) + Time(8) + Addr(8) + CPU(4) + Res(4) +
	// Callchain.nr(8) + [nr*8] + Weight(8) + DataSource(8) = 64 bytes.
	pebsMinSamplePayload      = 64
	pebsMinLostPayload        = 16
	pebsMinLostSamplesPayload = 8
	pebsMinThrottlePayload    = 24

	pebsEpollTimeoutMS     = 100
	pebsEpollMaxEvents     = 64
	pebsWakeupSentinelFD   = -1
	pebsDefaultScratchSize    = 4096
	pebsDefaultBatchCap       = 128
	defaultPEBSReportQueueCap = 4096
)

type pebsReportKind uint8

const (
	pebsReportMatched pebsReportKind = iota + 1
	pebsReportFallback
)

// pebsReportItem is a value-copied handoff item sent over a bounded buffered channel
// so blocking reporting callbacks (e.g. pmTraceMu contention) never stall epoll ring draining.
type pebsReportItem struct {
	kind     pebsReportKind
	matched  MatchedTrace
	fallback PEBSFallback
}

type pebsReportDispatcher struct {
	ch         chan pebsReportItem
	onMatched  func(MatchedTrace)
	onFallback func(PEBSFallback)
	stats      *CacheStats
}

func newPEBSReportDispatcher(
	capacity int,
	onMatched func(MatchedTrace),
	onFallback func(PEBSFallback),
	stats *CacheStats,
) *pebsReportDispatcher {
	if capacity < 1 {
		capacity = defaultPEBSReportQueueCap
	}
	return &pebsReportDispatcher{
		ch:         make(chan pebsReportItem, capacity),
		onMatched:  onMatched,
		onFallback: onFallback,
		stats:      stats,
	}
}

func (d *pebsReportDispatcher) enqueueMatched(mt MatchedTrace) {
	if d == nil || d.onMatched == nil {
		return
	}
	select {
	case d.ch <- pebsReportItem{kind: pebsReportMatched, matched: mt}:
	default:
		if d.stats != nil {
			d.stats.ReportQueueOverflows.Add(1)
		}
	}
}

func (d *pebsReportDispatcher) enqueueFallback(fb PEBSFallback) {
	if d == nil || d.onFallback == nil {
		return
	}
	select {
	case d.ch <- pebsReportItem{kind: pebsReportFallback, fallback: fb}:
	default:
		if d.stats != nil {
			d.stats.ReportQueueOverflows.Add(1)
		}
	}
}

func (d *pebsReportDispatcher) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case item, ok := <-d.ch:
			if !ok {
				return
			}
			switch item.kind {
			case pebsReportMatched:
				if d.onMatched != nil {
					d.onMatched(item.matched)
				}
			case pebsReportFallback:
				if d.onFallback != nil {
					d.onFallback(item.fallback)
				}
			}
		}
	}
}

// decodedPEBSRecord holds a value-copied perf record decoded out of an mmap ring
// so Data_tail can be published before invoking callbacks that may contend on pmTraceMu.
type decodedPEBSRecord struct {
	recType uint32
	ringIdx int
	sample  PEBSRecord
	lost    uint64
	ts      uint64
}

type pebsMmapRing struct {
	fd      int
	mmapBuf []byte
	meta    *unix.PerfEventMmapPage
	data    []byte
	mask    uint64
	spec    pebsReaderSpec
}

// pebsRingPoller multiplexes all per-CPU PEBS perf mmap rings on a single
// epoll goroutine (1 OS thread, 1 epoll FD, 1 eventfd) with zero-allocation
// record decoding. This avoids go-perf's per-event MapRingNumPages goroutine
// that pins 1 OS thread per perf FD in raw unix.Ppoll.
type pebsRingPoller struct {
	epollFD        int
	epollTimeoutMS int
	rings          []pebsMmapRing
	scratch        []byte
	batch          []decodedPEBSRecord

	wakeMu   sync.Mutex
	wakeupFD int
	closed   bool
}

func newPEBSRingPoller(specs []pebsReaderSpec, dataPages int) (*pebsRingPoller, error) {
	if dataPages <= 0 || dataPages&(dataPages-1) != 0 {
		return nil, fmt.Errorf("invalid PEBS mmap data pages %d (must be power of 2)", dataPages)
	}

	epollFD, err := unix.EpollCreate1(unix.EPOLL_CLOEXEC)
	if err != nil {
		return nil, os.NewSyscallError("epoll_create1", err)
	}
	wakeupFD, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		_ = unix.Close(epollFD)
		return nil, os.NewSyscallError("eventfd", err)
	}

	p := &pebsRingPoller{
		epollFD:        epollFD,
		epollTimeoutMS: pebsEpollTimeoutMS,
		wakeupFD:       wakeupFD,
		rings:          make([]pebsMmapRing, 0, len(specs)),
		scratch:        make([]byte, pebsDefaultScratchSize),
		batch:          make([]decodedPEBSRecord, 0, pebsDefaultBatchCap),
	}

	if err := unix.EpollCtl(epollFD, unix.EPOLL_CTL_ADD, wakeupFD, &unix.EpollEvent{
		Events: unix.EPOLLIN,
		Fd:     pebsWakeupSentinelFD,
	}); err != nil {
		p.close()
		return nil, os.NewSyscallError("epoll_ctl(wakeup)", err)
	}

	pgSize := unix.Getpagesize()
	totalSize := (1 + dataPages) * pgSize

	for _, spec := range specs {
		if spec.ev == nil {
			continue
		}
		fd, err := spec.ev.FD()
		if err != nil {
			p.close()
			return nil, fmt.Errorf("get perf fd (cpu=%d, op=%s): %w", spec.cpu, spec.op, err)
		}
		ring, err := mapPEBSRing(fd, pgSize, dataPages, totalSize, spec)
		if err != nil {
			p.close()
			return nil, err
		}
		idx := len(p.rings)
		p.rings = append(p.rings, ring)
		if err := unix.EpollCtl(epollFD, unix.EPOLL_CTL_ADD, fd, &unix.EpollEvent{
			Events: unix.EPOLLIN,
			Fd:     int32(idx),
		}); err != nil {
			p.close()
			return nil, os.NewSyscallError("epoll_ctl(perf)", err)
		}
	}
	return p, nil
}

func mapPEBSRing(fd, pgSize, dataPages, totalSize int, spec pebsReaderSpec) (pebsMmapRing, error) {
	buf, err := unix.Mmap(fd, 0, totalSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return pebsMmapRing{}, os.NewSyscallError("mmap", err)
	}
	meta := (*unix.PerfEventMmapPage)(unsafe.Pointer(&buf[0]))
	dataOffset := atomic.LoadUint64(&meta.Data_offset)
	dataSize := atomic.LoadUint64(&meta.Data_size)
	if dataOffset == 0 && dataSize == 0 {
		dataOffset = uint64(pgSize)
		dataSize = uint64(dataPages * pgSize)
		atomic.StoreUint64(&meta.Data_offset, dataOffset)
		atomic.StoreUint64(&meta.Data_size, dataSize)
	}
	if dataSize == 0 || dataSize&(dataSize-1) != 0 || dataOffset+dataSize > uint64(len(buf)) {
		_ = unix.Munmap(buf)
		return pebsMmapRing{}, fmt.Errorf("invalid perf mmap geometry: offset=%d size=%d total=%d",
			dataOffset, dataSize, len(buf))
	}
	return pebsMmapRing{
		fd:      fd,
		mmapBuf: buf,
		meta:    meta,
		data:    buf[dataOffset : dataOffset+dataSize],
		mask:    dataSize - 1,
		spec:    spec,
	}, nil
}

func (p *pebsRingPoller) wake() {
	p.wakeMu.Lock()
	defer p.wakeMu.Unlock()
	if p.closed || p.wakeupFD < 0 {
		return
	}
	var one [8]byte
	binary.LittleEndian.PutUint64(one[:], 1)
	_, _ = unix.Write(p.wakeupFD, one[:])
}

func (p *pebsRingPoller) drainWakeup() {
	p.wakeMu.Lock()
	fd := p.wakeupFD
	closed := p.closed
	p.wakeMu.Unlock()
	if closed || fd < 0 {
		return
	}
	var buf [8]byte
	_, _ = unix.Read(fd, buf[:])
}

func (p *pebsRingPoller) close() {
	p.wakeMu.Lock()
	if p.closed {
		p.wakeMu.Unlock()
		return
	}
	p.closed = true
	wakeupFD := p.wakeupFD
	p.wakeupFD = -1
	p.wakeMu.Unlock()

	if wakeupFD >= 0 {
		_ = unix.Close(wakeupFD)
	}
	if p.epollFD >= 0 {
		_ = unix.Close(p.epollFD)
		p.epollFD = -1
	}
	for i := range p.rings {
		if p.rings[i].mmapBuf != nil {
			_ = unix.Munmap(p.rings[i].mmapBuf)
			p.rings[i].mmapBuf = nil
			p.rings[i].data = nil
			p.rings[i].meta = nil
		}
	}
	p.rings = nil
}

func (p *pebsRingPoller) run(ctx context.Context, cp *CacheProfiler) {
	defer p.close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			p.wake()
		case <-done:
		}
	}()

	timeoutMS := p.epollTimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = pebsEpollTimeoutMS
	}
	events := make([]unix.EpollEvent, pebsEpollMaxEvents)
	lastSweep := time.Now()
	sweepInterval := time.Duration(timeoutMS) * time.Millisecond

	for {
		if ctx.Err() != nil {
			return
		}
		n, err := unix.EpollWait(p.epollFD, events, timeoutMS)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if ctx.Err() != nil {
				return
			}
			log.Warnf("cache profiling: PEBS epoll_wait error: %v", err)
			return
		}

		p.batch = p.batch[:0]
		for i := range n {
			idx := int(events[i].Fd)
			if idx == pebsWakeupSentinelFD {
				p.drainWakeup()
				continue
			}
			if idx >= 0 && idx < len(p.rings) {
				drainPEBSMmapRingToBatch(&p.rings[idx], idx, &p.scratch, &p.batch, cp.stats)
			}
		}

		if n == 0 || time.Since(lastSweep) >= sweepInterval {
			p.drainAllNonEmptyRings(cp.stats)
			lastSweep = time.Now()
		}

		p.dispatchBatch(cp)
	}
}

func (p *pebsRingPoller) drainAllNonEmptyRings(stats *CacheStats) {
	for i := range p.rings {
		r := &p.rings[i]
		if atomic.LoadUint64(&r.meta.Data_head) != atomic.LoadUint64(&r.meta.Data_tail) {
			drainPEBSMmapRingToBatch(r, i, &p.scratch, &p.batch, stats)
		}
	}
}

func (p *pebsRingPoller) dispatchBatch(cp *CacheProfiler) {
	for _, rec := range p.batch {
		cp.dispatchDecodedPEBSRecord(rec, p.rings[rec.ringIdx].spec)
	}
}

// sweepAndDispatch drains all non-empty rings and publishes every ring's Data_tail
// before dispatching callbacks to cp. Used by multi-ring delivery tests.
func (p *pebsRingPoller) sweepAndDispatch(cp *CacheProfiler) {
	p.batch = p.batch[:0]
	p.drainAllNonEmptyRings(cp.stats)
	p.dispatchBatch(cp)
}

// drainPEBSMmapRing drains all complete perf records from ring r into batch, publishes
// Data_tail immediately so the kernel can reuse ring space even if callbacks block on
// pmTraceMu, and then invokes onRecord for each decoded record.
func drainPEBSMmapRing(
	r *pebsMmapRing,
	scratch *[]byte,
	batch *[]decodedPEBSRecord,
	stats *CacheStats,
	onRecord func(rec decodedPEBSRecord, spec pebsReaderSpec),
) {
	*batch = (*batch)[:0]
	drainPEBSMmapRingToBatch(r, 0, scratch, batch, stats)
	for _, rec := range *batch {
		onRecord(rec, r.spec)
	}
}

// drainPEBSMmapRingToBatch decodes all complete perf records from ring r into batch
// with zero steady-state heap allocations and publishes Data_tail before returning.
func drainPEBSMmapRingToBatch(
	r *pebsMmapRing,
	ringIdx int,
	scratch *[]byte,
	batch *[]decodedPEBSRecord,
	stats *CacheStats,
) {
	head := atomic.LoadUint64(&r.meta.Data_head)
	tail := atomic.LoadUint64(&r.meta.Data_tail)
	if head == tail {
		return
	}
	dataSize := uint64(len(r.data))
	mask := r.mask

	for head-tail >= perfRecordHeaderSize {
		avail := head - tail
		start := tail & mask
		var hdr [perfRecordHeaderSize]byte
		if start+perfRecordHeaderSize <= dataSize {
			copy(hdr[:], r.data[start:start+perfRecordHeaderSize])
		} else {
			first := copy(hdr[:], r.data[start:])
			copy(hdr[first:], r.data[:perfRecordHeaderSize-first])
		}
		recType := binary.LittleEndian.Uint32(hdr[0:4])
		msgLen := uint64(binary.LittleEndian.Uint16(hdr[6:8]))
		if msgLen < perfRecordHeaderSize || msgLen > avail || msgLen > dataSize {
			// Corrupted ring record: count discard and advance tail to resynchronize.
			if stats != nil {
				stats.DecoderDiscards.Add(1)
			}
			tail = head
			break
		}

		var payload []byte
		if start+msgLen <= dataSize {
			payload = r.data[start+perfRecordHeaderSize : start+msgLen]
		} else {
			if uint64(len(*scratch)) < msgLen {
				*scratch = make([]byte, msgLen)
			}
			buf := (*scratch)[:msgLen]
			first := copy(buf, r.data[start:])
			copy(buf[first:], r.data[:int(msgLen)-first])
			payload = buf[perfRecordHeaderSize:msgLen]
		}

		decodePEBSRecordIntoBatch(recType, payload, ringIdx, r.spec.op, batch, stats)
		tail += msgLen
	}

	atomic.StoreUint64(&r.meta.Data_tail, tail)
}

func decodePEBSRecordIntoBatch(
	recType uint32, payload []byte, ringIdx int, op CacheOp,
	batch *[]decodedPEBSRecord, stats *CacheStats,
) {
	switch recType {
	case perfRecordTypeSample:
		rec, ok := decodePEBSSamplePayload(payload, op)
		if !ok {
			if stats != nil {
				stats.DecoderDiscards.Add(1)
			}
			return
		}
		*batch = append(*batch, decodedPEBSRecord{recType: recType, ringIdx: ringIdx, sample: rec})
	case perfRecordTypeLost:
		lost, ok := decodePEBSLostPayload(payload)
		if !ok {
			if stats != nil {
				stats.DecoderDiscards.Add(1)
			}
			return
		}
		*batch = append(*batch, decodedPEBSRecord{recType: recType, ringIdx: ringIdx, lost: lost})
	case perfRecordTypeLostSamples:
		lost, ok := decodePEBSLostSamplesPayload(payload)
		if !ok {
			if stats != nil {
				stats.DecoderDiscards.Add(1)
			}
			return
		}
		*batch = append(*batch, decodedPEBSRecord{recType: recType, ringIdx: ringIdx, lost: lost})
	case perfRecordTypeThrottle:
		ts, ok := decodePEBSThrottlePayload(payload)
		if !ok {
			if stats != nil {
				stats.DecoderDiscards.Add(1)
			}
			return
		}
		*batch = append(*batch, decodedPEBSRecord{recType: recType, ringIdx: ringIdx, ts: ts})
	case perfRecordTypeUnthrottle:
		// Intentionally ignored without allocating.
	}
}

// decodePEBSSamplePayload decodes a PERF_RECORD_SAMPLE payload matching
// buildPEBSAttr's SampleFormat without allocating (skipping callchain entries in place).
func decodePEBSSamplePayload(payload []byte, op CacheOp) (PEBSRecord, bool) {
	if len(payload) < pebsMinSamplePayload {
		return PEBSRecord{}, false
	}
	ip := binary.LittleEndian.Uint64(payload[0:8])
	pid := binary.LittleEndian.Uint32(payload[8:12])
	tid := binary.LittleEndian.Uint32(payload[12:16])
	ts := binary.LittleEndian.Uint64(payload[16:24])
	addr := binary.LittleEndian.Uint64(payload[24:32])
	cpu := binary.LittleEndian.Uint32(payload[32:36])
	// payload[36:40] is reserved uint32.
	nr := binary.LittleEndian.Uint64(payload[40:48])
	maxNR := uint64(len(payload)-pebsMinSamplePayload) / 8
	if nr > maxNR {
		return PEBSRecord{}, false
	}
	tailOff := 48 + int(nr)*8
	weight := binary.LittleEndian.Uint64(payload[tailOff : tailOff+8])
	dataSrc := binary.LittleEndian.Uint64(payload[tailOff+8 : tailOff+16])
	return PEBSRecord{
		KtimeNS: ts,
		IP:      ip,
		Addr:    addr,
		DataSrc: dataSrc,
		Weight:  weight,
		PID:     pid,
		TID:     tid,
		CPU:     cpu,
		Op:      op,
	}, true
}

func decodePEBSLostPayload(payload []byte) (uint64, bool) {
	if len(payload) < pebsMinLostPayload {
		return 0, false
	}
	return binary.LittleEndian.Uint64(payload[8:16]), true
}

// decodePEBSLostSamplesPayload decodes PERF_RECORD_LOST_SAMPLES (hardware PEBS loss),
// whose payload starts directly with u64 lost (unlike PERF_RECORD_LOST's u64 id + u64 lost).
func decodePEBSLostSamplesPayload(payload []byte) (uint64, bool) {
	if len(payload) < pebsMinLostSamplesPayload {
		return 0, false
	}
	return binary.LittleEndian.Uint64(payload[0:8]), true
}

func decodePEBSThrottlePayload(payload []byte) (uint64, bool) {
	if len(payload) < pebsMinThrottlePayload {
		return 0, false
	}
	return binary.LittleEndian.Uint64(payload[0:8]), true
}
