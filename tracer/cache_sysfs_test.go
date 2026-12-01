// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadPMUCapsAndResolveEvents(t *testing.T) {
	root := t.TempDir()
	capsDir := filepath.Join(root, "bus", "event_source", "devices", "cpu", "caps")
	evDir := filepath.Join(root, "bus", "event_source", "devices", "cpu", "events")
	require.NoError(t, os.MkdirAll(capsDir, 0o755))
	require.NoError(t, os.MkdirAll(evDir, 0o755))

	require.NoError(t, os.WriteFile(filepath.Join(capsDir, "pmu_name"), []byte("icelake\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(capsDir, "max_precise"), []byte("3\n"), 0o600))

	caps, err := ReadPMUCaps(root)
	require.NoError(t, err)
	assert.Equal(t, "icelake", caps.Model)
	assert.Equal(t, 3, caps.MaxPrecise)

	files := map[string]string{
		"mem-loads":        "event=0xcd,umask=0x1,ldlat=3\n",
		"mem-stores":       "event=0xd0,umask=0x82\n",
		"slots":            "event=0x00,umask=0x04\n",
		"topdown-retiring": "event=0x00,umask=0x80\n",
		"topdown-be-bound": "event=0x00,umask=0x83\n",
		"topdown-fe-bound": "event=0x00,umask=0x82\n",
		"topdown-bad-spec": "event=0x00,umask=0x81\n",
	}
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(evDir, name), []byte(content), 0o600))
	}

	evSet := ResolveIceLakeEvents(root)
	assert.True(t, evSet.HasTopdown)
	assert.False(t, evSet.HasTopdownL2, "L2 must be false when topdown-mem-bound/fetch-lat are absent")
	assert.Equal(t, uint64(0x01cd), evSet.MemLoads.Config)
	assert.Equal(t, uint64(30), evSet.MemLoads.Config1)
	assert.Equal(t, uint64(0x82d0), evSet.MemStores.Config)
	assert.Equal(t, uint64(0x0400), evSet.TopdownSlots.Config)
	assert.Equal(t, uint64(0x8300), evSet.TopdownBEBound.Config)

	// Adding TMA L2 sysfs files enables HasTopdownL2.
	require.NoError(t, os.WriteFile(filepath.Join(evDir, "topdown-mem-bound"), []byte("event=0x00,umask=0x87\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(evDir, "topdown-fetch-lat"), []byte("event=0x00,umask=0x86\n"), 0o600))
	evSetL2 := ResolveIceLakeEvents(root)
	assert.True(t, evSetL2.HasTopdown)
	assert.True(t, evSetL2.HasTopdownL2)
	assert.Equal(t, uint64(0x8700), evSetL2.TopdownMemBound.Config)
	assert.Equal(t, uint64(0x8600), evSetL2.TopdownFetchLat.Config)

	var backend MicroarchBackend = IntelPEBSBackend{}
	assert.Equal(t, "intel_pebs", backend.Name())
}

func TestComputeTopdownDeltas(t *testing.T) {
	prev := [5]uint64{1000, 100, 200, 50, 50}
	curr := [5]uint64{2000, 380, 660, 230, 130}
	snap := ComputeTopdownDeltas(prev, curr)
	require.True(t, snap.Valid)
	assert.Equal(t, 1, snap.MaxLevel)
	assert.False(t, snap.HasL2)
	assert.InDelta(t, 28.0, snap.RetiringPct, 0.01)
	assert.InDelta(t, 46.0, snap.BEBoundPct, 0.01)
	assert.InDelta(t, 18.0, snap.FEBoundPct, 0.01)
	assert.InDelta(t, 8.0, snap.BadSpecPct, 0.01)

	// Zero or wrapped slots delta returns invalid snapshot.
	assert.False(t, ComputeTopdownDeltas(curr, curr).Valid)
}

func TestComputeTopdownDeltasL2(t *testing.T) {
	prev := [topdownL2CounterCount]uint64{1000, 100, 200, 50, 50, 100, 20}
	curr := [topdownL2CounterCount]uint64{2000, 380, 660, 230, 130, 475, 150}
	snap := ComputeTopdownDeltasL2(prev, curr, true)
	require.True(t, snap.Valid)
	assert.True(t, snap.HasL2)
	assert.Equal(t, 2, snap.MaxLevel)
	assert.InDelta(t, 28.0, snap.RetiringPct, 0.01)
	assert.InDelta(t, 46.0, snap.BEBoundPct, 0.01)
	assert.InDelta(t, 18.0, snap.FEBoundPct, 0.01)
	assert.InDelta(t, 8.0, snap.BadSpecPct, 0.01)
	assert.InDelta(t, 37.5, snap.MemBoundPct, 0.01)
	assert.InDelta(t, 8.5, snap.CoreBoundPct, 0.01)
	assert.InDelta(t, 13.0, snap.FetchLatencyPct, 0.01)
	assert.InDelta(t, 5.0, snap.FetchBandwidthPct, 0.01)

	// Clamping: mem_bound > be_bound clamps core_bound to 0.
	overCurr := [topdownL2CounterCount]uint64{2000, 380, 400, 100, 50, 500, 200}
	clamped := ComputeTopdownDeltasL2(prev, overCurr, true)
	require.True(t, clamped.Valid)
	assert.Equal(t, 0.0, clamped.CoreBoundPct)
	assert.Equal(t, 0.0, clamped.FetchBandwidthPct)
}

func TestReadTHPPercent(t *testing.T) {
	procRoot := t.TempDir()
	pidDir := filepath.Join(procRoot, "1234")
	require.NoError(t, os.MkdirAll(pidDir, 0o755))
	content := "00400000-7fff0000 ---p 00000000 00:00 0 [rollup]\nRss:                10000 kB\nAnonHugePages:       2500 kB\n"
	require.NoError(t, os.WriteFile(filepath.Join(pidDir, "smaps_rollup"), []byte(content), 0o600))

	pct, ok := ReadTHPPercent(procRoot, 1234)
	require.True(t, ok)
	assert.InDelta(t, 25.0, pct, 0.01)

	_, ok = ReadTHPPercent(procRoot, 9999)
	assert.False(t, ok)
}

func TestCacheProfilerGracefulFallback(t *testing.T) {
	cp, err := NewCacheProfiler(4)
	require.NoError(t, err)
	cp.sysfsRoot = t.TempDir() // missing sysfs caps

	err = cp.Attach(context.Background(), nil, []int{0}, nil)
	assert.NoError(t, err)
	if runtime.GOARCH != "amd64" {
		assert.False(t, cp.Active())
	} else {
		assert.False(t, cp.Active())
	}
	cp.Close()
}
