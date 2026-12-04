//go:build host_integration && linux

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
)

const (
	familyKindRoot      = 1
	familyKindMember    = 2
	familyKindTini      = 3
	familyKindTiniChild = 4
)

type processBirthKey struct {
	StartTimeNS uint64
	TGID        libpf.PID
	Pad         uint32
}

// familyState mirrors the kernel's 32-byte FamilyState.
type familyState struct {
	CgroupID     uint64
	Epoch        uint64
	RefStartTime uint64
	RefTGID      libpf.PID
	Kind         uint8
	FromTini     uint8
	Pad          uint16
}

type familyTestIntervals struct{}

func (familyTestIntervals) MonitorInterval() time.Duration       { return time.Second }
func (familyTestIntervals) TracePollInterval() time.Duration     { return 50 * time.Millisecond }
func (familyTestIntervals) PIDCleanupInterval() time.Duration    { return time.Second }
func (familyTestIntervals) ExecutableUnloadDelay() time.Duration { return time.Second }

// Run from a Linux source checkout with cc and BPF privileges:
// go test -exec sudo -tags host_integration -run '^TestProcessFamilyLive$' ./tracer
func TestProcessFamilyLive(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	fixture := filepath.Join(t.TempDir(), "fixture")
	out, err := exec.CommandContext(ctx, "cc", "-Wall", "-Wextra", "-Werror",
		"-o", fixture, "testdata/process_family.c").CombinedOutput()
	require.NoErrorf(t, err, "compile fixture: %s", out)
	tini := filepath.Join(filepath.Dir(fixture), "tini")
	require.NoError(t, os.Link(fixture, tini))

	selfCgroup, err := os.ReadFile("/proc/self/cgroup")
	require.NoError(t, err)
	cgPath, ok := strings.CutPrefix(strings.TrimSpace(string(selfCgroup)), "0::")
	require.True(t, ok, "cgroup v2 required")
	var cgStat unix.Stat_t
	require.NoError(t, unix.Stat(filepath.Join("/sys/fs/cgroup", cgPath), &cgStat))

	tr, err := NewTracer(ctx, &Config{
		Intervals:                   familyTestIntervals{},
		InterpretersConfig:          interpreterconfig.NoInterpreters(),
		SamplesPerSecond:            49,
		ProcessFamilyProfiles:       true,
		PIDNamespaceTranslationMode: PIDNamespaceTranslationModeExact,
	})
	require.NoError(t, err)
	defer tr.Close()
	require.Equal(t, ebpfPIDNSTranslationModeExact, tr.sysConfigVars.pid_ns_translation_mode)

	lineage := tr.ebpfMaps[liveLineageMap]
	for _, mode := range []string{"nested-no-exec", "nested-live", "nested-tini", "nested-full"} {
		t.Run(mode, func(t *testing.T) {
			before := snapshotLineage(t, lineage, cgStat.Ino)
			cmd := exec.CommandContext(ctx, fixture, mode, tini)
			output, err := cmd.StdoutPipe()
			require.NoError(t, err)
			control, err := cmd.StdinPipe()
			require.NoError(t, err)
			cmd.Stderr = os.Stderr
			require.NoError(t, cmd.Start())
			t.Cleanup(func() {
				_ = control.Close()
				require.NoError(t, cmd.Wait())
			})

			_, err = control.Write([]byte("s"))
			require.NoError(t, err)
			var pid int
			_, err = fmt.Fscan(output, &pid)
			require.NoError(t, err)

			if mode == "nested-no-exec" {
				require.Equal(t, 1, pid)
				require.Empty(t, newLineageEntries(t, lineage, cgStat.Ino, before))
				return
			}

			if mode == "nested-tini" {
				require.Equal(t, 2, pid)
				entries := newLineageEntries(t, lineage, cgStat.Ino, before)
				require.Len(t, entries, 2, "expected Tini anchor and direct-child candidate")
				_, err = control.Write([]byte("e"))
				require.NoError(t, err)
				_, err = fmt.Fscan(output, &pid)
				require.NoError(t, err)
				require.Equal(t, 2, pid)
			} else {
				require.Equal(t, 1, pid)
			}

			var birth processBirthKey
			var state familyState
			for k, v := range newLineageEntries(t, lineage, cgStat.Ino, before) {
				if v.Kind == familyKindRoot {
					birth, state = k, v
				}
			}
			require.NotZero(t, birth.TGID, "root entry not found")
			require.NotZero(t, state.Epoch)

			if mode == "nested-full" {
				fillFamilyMap(t, lineage)
			}

			_, err = control.Write([]byte("w"))
			require.NoError(t, err)
			var workerPID, helperPID int
			_, err = fmt.Fscan(output, &workerPID, &helperPID)
			require.NoError(t, err)
			require.NotEqual(t, workerPID, helperPID)

			members := map[processBirthKey]struct{}{}
			for k, m := range newLineageEntries(t, lineage, cgStat.Ino, before) {
				if m.Kind == familyKindMember && m.RefTGID == birth.TGID && m.RefStartTime == birth.StartTimeNS {
					require.Equal(t, state.Epoch, m.Epoch)
					members[k] = struct{}{}
				}
			}
			if mode == "nested-full" {
				require.Empty(t, members, "new workers fail closed when the map is full")
				var root familyState
				require.NoError(t, lineage.Lookup(birth, &root))
				require.Equal(t, state, root, "map pressure must not evict a live root")
				_, err = control.Write([]byte("q"))
				require.NoError(t, err)
				return
			}
			require.Len(t, members, 2)

			_, err = control.Write([]byte("r"))
			require.NoError(t, err)
			_, err = fmt.Fscan(output, &pid)
			require.NoError(t, err)
			var reexec familyState
			require.NoError(t, lineage.Lookup(birth, &reexec))
			require.Equal(t, uint8(familyKindRoot), reexec.Kind)
			require.Greater(t, reexec.Epoch, state.Epoch)

			_, err = control.Write([]byte("q"))
			require.NoError(t, err)
			members[birth] = struct{}{}
			require.Eventually(t, func() bool {
				var v familyState
				for k := range members {
					if err := lineage.Lookup(k, &v); !errors.Is(err, ebpf.ErrKeyNotExist) {
						return false
					}
				}
				return true
			}, 5*time.Second, 10*time.Millisecond, "reaped entries must be removed")
		})
	}
}

func snapshotLineage(t *testing.T, m *ebpf.Map, cgroupID uint64) map[processBirthKey]familyState {
	t.Helper()
	out := make(map[processBirthKey]familyState)
	it := m.Iterate()
	var k processBirthKey
	var v familyState
	for it.Next(&k, &v) {
		if v.CgroupID == cgroupID {
			out[k] = v
		}
	}
	require.NoError(t, it.Err())
	return out
}

func newLineageEntries(t *testing.T, m *ebpf.Map, cgroupID uint64, before map[processBirthKey]familyState) map[processBirthKey]familyState {
	t.Helper()
	out := snapshotLineage(t, m, cgroupID)
	for k := range before {
		delete(out, k)
	}
	return out
}

func fillFamilyMap(t *testing.T, lineage *ebpf.Map) {
	t.Helper()
	keys := make([]processBirthKey, 0, lineage.MaxEntries())
	t.Cleanup(func() {
		for _, key := range keys {
			_ = lineage.Delete(key)
		}
	})
	for i := uint32(0); i <= lineage.MaxEntries(); i++ {
		key := processBirthKey{TGID: ^libpf.PID(i), StartTimeNS: 1}
		err := lineage.Update(key, familyState{}, ebpf.UpdateNoExist)
		if errors.Is(err, unix.E2BIG) {
			return
		}
		require.NoError(t, err)
		keys = append(keys, key)
	}
	t.Fatal("lineage map did not enforce its capacity")
}
