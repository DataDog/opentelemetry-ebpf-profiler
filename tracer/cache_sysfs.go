// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer // import "go.opentelemetry.io/ebpf-profiler/tracer"

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	iceLakeMemLoadsCfg        = 0x01cd
	iceLakeMemLoadsLDLat      = 30
	iceLakeMemStoresCfg       = 0x82d0
	iceLakeL1IMissCfg         = 0x01c6
	iceLakeL1IMissCfg1        = 0x11
	iceLakeDTLBMissCfg        = 0x11d0
	iceLakeTopdownSlotsCfg    = 0x0400
	iceLakeTopdownRetiringCfg = 0x8000
	iceLakeTopdownBadSpecCfg  = 0x8100
	iceLakeTopdownFEBoundCfg  = 0x8200
	iceLakeTopdownBEBoundCfg  = 0x8300
	iceLakeTopdownFetchLatCfg = 0x8600
	iceLakeTopdownMemBoundCfg = 0x8700

	topdownCounterCount   = 5
	topdownL2CounterCount = 7
	topdownIdxSlots       = 0
	topdownIdxRetiring    = 1
	topdownIdxBEBound     = 2
	topdownIdxFEBound     = 3
	topdownIdxBadSpec     = 4
	topdownIdxMemBound    = 5
	topdownIdxFetchLat    = 6
	pctScale              = 100.0
	decimalBase           = 10
	uint64BitSize         = 64

	uarchBackendIntelPEBS = "intel_pebs"
)

// MicroarchBackend abstracts architecture-specific PMU capability discovery
// and event resolution behind the Contract 1 v2 wire schema (Intel PEBS now;
// AMD IBS and ARM64 SPE plug into the same contract).
type MicroarchBackend interface {
	Name() string
	Supported() bool
	ProbeCaps(sysfsRoot string) (PMUCaps, error)
	ResolveEvents(sysfsRoot string) IceLakeEventSet
}

// IntelPEBSBackend implements MicroarchBackend for Intel Ice Lake+ PEBS + TMA L1/L2.
type IntelPEBSBackend struct{}

// Name returns the Contract 1 v2 uarch.backend identifier.
func (IntelPEBSBackend) Name() string { return uarchBackendIntelPEBS }

// Supported reports whether this host architecture supports Intel PEBS.
func (IntelPEBSBackend) Supported() bool { return runtime.GOARCH == "amd64" }

// ProbeCaps reads PMU capabilities from sysfs.
func (IntelPEBSBackend) ProbeCaps(sysfsRoot string) (PMUCaps, error) {
	return ReadPMUCaps(sysfsRoot)
}

// ResolveEvents resolves Intel PEBS and TMA L1/L2 event encodings from sysfs.
func (IntelPEBSBackend) ResolveEvents(sysfsRoot string) IceLakeEventSet {
	return ResolveIceLakeEvents(sysfsRoot)
}

// PMUCaps describes the host CPU PMU capabilities read from sysfs.
type PMUCaps struct {
	Model      string
	MaxPrecise int
}

// RawPMUEvent holds Intel raw perf_event_attr config encodings.
type RawPMUEvent struct {
	Name    string
	Config  uint64
	Config1 uint64
}

// IceLakeEventSet holds the resolved PMU event encodings for microarchitecture profiling.
type IceLakeEventSet struct {
	MemLoads        RawPMUEvent
	MemStores       RawPMUEvent
	L1IMiss         RawPMUEvent
	DTLBMiss        RawPMUEvent
	TopdownSlots    RawPMUEvent
	TopdownRetiring RawPMUEvent
	TopdownBEBound  RawPMUEvent
	TopdownFEBound  RawPMUEvent
	TopdownBadSpec  RawPMUEvent
	TopdownMemBound RawPMUEvent
	TopdownFetchLat RawPMUEvent
	HasTopdown      bool
	HasTopdownL2    bool
}

// TopdownSnapshot holds Level-1 and optional Level-2 Top-Down Microarchitecture
// Analysis percentages (0..100).
type TopdownSnapshot struct {
	RetiringPct       float64
	BEBoundPct        float64
	FEBoundPct        float64
	BadSpecPct        float64
	MemBoundPct       float64
	CoreBoundPct      float64
	FetchLatencyPct   float64
	FetchBandwidthPct float64
	MaxLevel          int
	Valid             bool
	HasL2             bool
}

// ReadPMUCaps reads /sys/bus/event_source/devices/cpu/caps/{pmu_name,max_precise}.
func ReadPMUCaps(sysfsRoot string) (PMUCaps, error) {
	if sysfsRoot == "" {
		sysfsRoot = "/sys"
	}
	capsDir := filepath.Join(sysfsRoot, "bus", "event_source", "devices", "cpu", "caps")
	modelBytes, err := os.ReadFile(filepath.Join(capsDir, "pmu_name"))
	if err != nil {
		return PMUCaps{}, fmt.Errorf("read pmu_name: %w", err)
	}
	maxPrecBytes, err := os.ReadFile(filepath.Join(capsDir, "max_precise"))
	if err != nil {
		return PMUCaps{}, fmt.Errorf("read max_precise: %w", err)
	}
	maxPrec, err := strconv.Atoi(strings.TrimSpace(string(maxPrecBytes)))
	if err != nil {
		return PMUCaps{}, fmt.Errorf("parse max_precise: %w", err)
	}
	return PMUCaps{
		Model:      strings.TrimSpace(string(modelBytes)),
		MaxPrecise: maxPrec,
	}, nil
}

type rawEventFields struct {
	event, umask, cmask, inv, edge, ldlat uint64
}

func (rf *rawEventFields) apply(key string, val uint64) {
	switch key {
	case "event":
		rf.event = val & 0xff
	case "umask":
		rf.umask = val & 0xff
	case "cmask":
		rf.cmask = val & 0xff
	case "inv":
		rf.inv = val & 0x1
	case "edge":
		rf.edge = val & 0x1
	case "ldlat":
		rf.ldlat = val
	}
}

func (rf *rawEventFields) encode() (uint64, uint64) {
	cfg := rf.event | (rf.umask << 8) | (rf.edge << 18) | (rf.inv << 23) | (rf.cmask << 24)
	return cfg, rf.ldlat
}

// ParseSysfsEventConfig parses a Linux CPU PMU event descriptor such as
// "event=0xcd,umask=0x1,ldlat=3" into Intel raw (config, config1) values.
func ParseSysfsEventConfig(spec string) (uint64, uint64, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, 0, fmt.Errorf("empty sysfs event spec")
	}
	var fields rawEventFields
	for _, part := range strings.Split(spec, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		key := strings.TrimSpace(kv[0])
		val, err := strconv.ParseUint(strings.TrimSpace(kv[1]), 0, uint64BitSize)
		if err != nil {
			return 0, 0, fmt.Errorf("parse %s=%s: %w", key, kv[1], err)
		}
		fields.apply(key, val)
	}
	cfg, cfg1 := fields.encode()
	return cfg, cfg1, nil
}

// DefaultIceLakeEvents returns the Design Contract 1 Ice Lake PMU encodings.
func DefaultIceLakeEvents() IceLakeEventSet {
	return IceLakeEventSet{
		MemLoads:        RawPMUEvent{Name: "mem-loads (ldlat=30)", Config: iceLakeMemLoadsCfg, Config1: iceLakeMemLoadsLDLat},
		MemStores:       RawPMUEvent{Name: "mem-stores", Config: iceLakeMemStoresCfg},
		L1IMiss:         RawPMUEvent{Name: "FRONTEND_RETIRED.L1I_MISS", Config: iceLakeL1IMissCfg, Config1: iceLakeL1IMissCfg1},
		DTLBMiss:        RawPMUEvent{Name: "MEM_INST_RETIRED.STLB_MISS_LOADS", Config: iceLakeDTLBMissCfg},
		TopdownSlots:    RawPMUEvent{Name: "slots", Config: iceLakeTopdownSlotsCfg},
		TopdownRetiring: RawPMUEvent{Name: "topdown-retiring", Config: iceLakeTopdownRetiringCfg},
		TopdownBEBound:  RawPMUEvent{Name: "topdown-be-bound", Config: iceLakeTopdownBEBoundCfg},
		TopdownFEBound:  RawPMUEvent{Name: "topdown-fe-bound", Config: iceLakeTopdownFEBoundCfg},
		TopdownBadSpec:  RawPMUEvent{Name: "topdown-bad-spec", Config: iceLakeTopdownBadSpecCfg},
		TopdownMemBound: RawPMUEvent{Name: "topdown-mem-bound", Config: iceLakeTopdownMemBoundCfg},
		TopdownFetchLat: RawPMUEvent{Name: "topdown-fetch-lat", Config: iceLakeTopdownFetchLatCfg},
	}
}

func readSysfsEvent(evDir, name string) (uint64, bool) {
	raw, err := os.ReadFile(filepath.Join(evDir, name))
	if err != nil {
		return 0, false
	}
	cfg, _, err := ParseSysfsEventConfig(string(raw))
	if err != nil {
		return 0, false
	}
	return cfg, true
}

// ResolveIceLakeEvents overlays sysfs event encodings onto Ice Lake defaults.
func ResolveIceLakeEvents(sysfsRoot string) IceLakeEventSet {
	if sysfsRoot == "" {
		sysfsRoot = "/sys"
	}
	evDir := filepath.Join(sysfsRoot, "bus", "event_source", "devices", "cpu", "events")
	set := DefaultIceLakeEvents()

	if cfg, ok := readSysfsEvent(evDir, "mem-loads"); ok {
		set.MemLoads.Config = cfg
		set.MemLoads.Config1 = iceLakeMemLoadsLDLat
	}
	if cfg, ok := readSysfsEvent(evDir, "mem-stores"); ok {
		set.MemStores.Config = cfg
	}
	resolveTopdownEvents(evDir, &set)
	return set
}

func resolveTopdownEvents(evDir string, set *IceLakeEventSet) {
	targets := []struct {
		file string
		dst  *uint64
	}{
		{"slots", &set.TopdownSlots.Config},
		{"topdown-retiring", &set.TopdownRetiring.Config},
		{"topdown-be-bound", &set.TopdownBEBound.Config},
		{"topdown-fe-bound", &set.TopdownFEBound.Config},
		{"topdown-bad-spec", &set.TopdownBadSpec.Config},
	}
	var resolved [topdownCounterCount]uint64
	for i, tgt := range targets {
		cfg, ok := readSysfsEvent(evDir, tgt.file)
		if !ok {
			return
		}
		resolved[i] = cfg
	}
	for i, tgt := range targets {
		*tgt.dst = resolved[i]
	}
	set.HasTopdown = true

	memCfg, okMem := readSysfsEvent(evDir, "topdown-mem-bound")
	fetchCfg, okFetch := readSysfsEvent(evDir, "topdown-fetch-lat")
	if okMem && okFetch {
		set.TopdownMemBound.Config = memCfg
		set.TopdownFetchLat.Config = fetchCfg
		set.HasTopdownL2 = true
	}
}

// ComputeTopdownDeltas computes normalized 0..100 Top-Down Level 1 percentages
// from two consecutive [slots, retiring, be-bound, fe-bound, bad-spec] readings.
func ComputeTopdownDeltas(prev, curr [topdownCounterCount]uint64) TopdownSnapshot {
	var p, c [topdownL2CounterCount]uint64
	copy(p[:], prev[:])
	copy(c[:], curr[:])
	return ComputeTopdownDeltasL2(p, c, false)
}

// ComputeTopdownDeltasL2 computes normalized 0..100 Top-Down Level 1 and (when hasL2)
// Level 2 percentages from consecutive [slots, retiring, be-bound, fe-bound, bad-spec,
// mem-bound, fetch-lat] readings. Core Bound and Fetch Bandwidth are derived strictly as
// max(0, Backend Bound - Memory Bound) and max(0, Frontend Bound - Fetch Latency).
func ComputeTopdownDeltasL2(prev, curr [topdownL2CounterCount]uint64, hasL2 bool) TopdownSnapshot {
	if curr[topdownIdxSlots] <= prev[topdownIdxSlots] {
		return TopdownSnapshot{}
	}
	calc := topdownCalc{prev: prev, curr: curr, dSlots: float64(curr[topdownIdxSlots] - prev[topdownIdxSlots])}
	snap := TopdownSnapshot{
		RetiringPct: calc.pct(topdownIdxRetiring),
		BEBoundPct:  calc.pct(topdownIdxBEBound),
		FEBoundPct:  calc.pct(topdownIdxFEBound),
		BadSpecPct:  calc.pct(topdownIdxBadSpec),
		MaxLevel:    1,
		Valid:       true,
	}
	if hasL2 {
		memBound := calc.pct(topdownIdxMemBound)
		fetchLat := calc.pct(topdownIdxFetchLat)
		snap.MemBoundPct = memBound
		snap.CoreBoundPct = max(0.0, snap.BEBoundPct-memBound)
		snap.FetchLatencyPct = fetchLat
		snap.FetchBandwidthPct = max(0.0, snap.FEBoundPct-fetchLat)
		snap.MaxLevel = 2
		snap.HasL2 = true
	}
	return snap
}

type topdownCalc struct {
	prev   [topdownL2CounterCount]uint64
	curr   [topdownL2CounterCount]uint64
	dSlots float64
}

func (tc topdownCalc) pct(idx int) float64 {
	if tc.curr[idx] <= tc.prev[idx] {
		return 0
	}
	return min((float64(tc.curr[idx]-tc.prev[idx])/tc.dSlots)*pctScale, pctScale)
}

// ReadTHPPercent parses /proc/<pid>/smaps_rollup and returns AnonHugePages / Rss * 100.
func ReadTHPPercent(procRoot string, pid int) (float64, bool) {
	if procRoot == "" {
		procRoot = "/proc"
	}
	file, err := os.Open(filepath.Join(procRoot, strconv.Itoa(pid), "smaps_rollup"))
	if err != nil {
		return 0, false
	}
	defer file.Close()

	rssKB, anonHugeKB, gotRSS := scanSmapsRollup(file)
	if !gotRSS || rssKB == 0 {
		return 0, false
	}
	return (float64(anonHugeKB) / float64(rssKB)) * pctScale, true
}

func scanSmapsRollup(file *os.File) (rssKB, anonHugeKB uint64, gotRSS bool) {
	var gotAnonHuge bool
	sc := bufio.NewScanner(file)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "Rss:"):
			rssKB = parseProcKB(line)
			gotRSS = true
		case strings.HasPrefix(line, "AnonHugePages:"):
			anonHugeKB = parseProcKB(line)
			gotAnonHuge = true
		}
		if gotRSS && gotAnonHuge {
			return rssKB, anonHugeKB, gotRSS
		}
	}
	return rssKB, anonHugeKB, gotRSS
}

func parseProcKB(line string) uint64 {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0
	}
	val, err := strconv.ParseUint(fields[1], decimalBase, uint64BitSize)
	if err != nil {
		return 0
	}
	return val
}
