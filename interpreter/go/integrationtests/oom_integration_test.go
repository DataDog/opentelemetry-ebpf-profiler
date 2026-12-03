//go:build integration && linux

// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package integrationtests

import (
	"bytes"
	"context"
	_ "embed"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
	"go.opentelemetry.io/otel/metric/noop"
	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/collector"
	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/interpreter/interpreterconfig"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/metrics"
	"go.opentelemetry.io/ebpf-profiler/probes/oom"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
	"go.opentelemetry.io/ebpf-profiler/tracer"
)

type oomTraceRecord struct {
	trace *libpf.Trace
	meta  samples.TraceEventMeta
}

type oomTestReporter struct {
	records []oomTraceRecord
}

func (r *oomTestReporter) ReportTraceEvent(trace *libpf.Trace, meta *samples.TraceEventMeta) error {
	metaCopy := *meta
	metaCopy.ContextValues = append([]uint64(nil), meta.ContextValues...)
	r.records = append(r.records, oomTraceRecord{trace: trace, meta: metaCopy})
	return nil
}

var (
	//go:embed go_oom
	go_oom []byte
)

func Test_GoOOM(t *testing.T) {
	t.Cleanup(func() {
		out, err := exec.Command("swapon", "-a").CombinedOutput()
		if err != nil {
			t.Logf("swapon -a: %s: %s", err, out)
		}
	})
	require.NoError(t, exec.Command("swapoff", "-a").Run())

	exe, err := os.CreateTemp(t.TempDir(), "go_oom")
	require.NoError(t, err)
	defer os.Remove(exe.Name())

	_, err = exe.Write(go_oom)
	require.NoError(t, err)
	require.NoError(t, exe.Close())
	require.NoError(t, os.Chmod(exe.Name(), 0o755))

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	debug.SetTraceback("all")
	metrics.Start(noop.Meter{})

	log.SetLevel(slog.LevelDebug)
	cfg := interpreterconfig.NoInterpreters()
	cfg.Go.Disabled = false
	cfg.Go.Labels.Disabled = true
	rep := &oomTestReporter{}
	trc, err := tracer.NewTracer(ctx, &tracer.Config{
		Intervals:              &mockIntervals{},
		InterpretersConfig:     cfg,
		TraceReporter:          rep,
		SamplesPerSecond:       20,
		ProbabilisticInterval:  100,
		ProbabilisticThreshold: 100,
		VerboseMode:            true,
	})
	require.NoError(t, err)
	defer trc.Close()

	trc.StartPIDEventProcessor(ctx)
	require.NoError(t, trc.AttachTracer(allCPUs))

	t.Log("Attached tracer program")
	require.NoError(t, trc.AttachSchedMonitor())

	f := oom.NewFactory()
	oomExt, err := f.Create(ctx, extension.Settings{
		ID: component.MustNewID("oom"),
	}, nil)
	require.NoError(t, err)
	probe := oomExt.(collector.ProbeExtension).Probe()
	oomProbe := probe.(*oom.Probe)

	err = trc.Enable(ctx, probe)
	require.NoError(t, err)
	t.Logf("looking for origin %d", oomProbe.Origin())

	t.Cleanup(func() {
		err := probe.Unload()
		if err != nil {
			t.Logf("oom unload failed: %s", err)
		}
	})

	traceCh := make(chan *libpf.EbpfTrace)
	require.NoError(t, trc.StartMapMonitors(ctx, traceCh))

	var pid int
	var b bytes.Buffer
	g, groupCtx := errgroup.WithContext(ctx)
	g.Go(func() error {
		cmd := exec.CommandContext(groupCtx, "systemd-run", "--scope", "-p", "MemoryLimit=5M", exe.Name())
		cmd.Stdout = &b
		cmd.Stderr = &b
		runErr := cmd.Start()
		if runErr != nil {
			return runErr
		}
		pid = cmd.Process.Pid
		t.Logf("started go_oom pid=%d", pid)
		// we must wait for systemd-run to exec into the target
		time.Sleep(1 * time.Millisecond)
		trc.SyncProcess(uint32(pid), uint32(pid))
		waitErr := cmd.Wait()
		t.Logf("exited go_oom pid=%d", pid)
		return waitErr
	})

	ok := false
TraceLoop:
	for {
		select {
		case <-ctx.Done():
			assert.Fail(t, "timed out waiting for OOM trace")
			break TraceLoop
		case trace := <-traceCh:
			if trace == nil || trace.Origin != oomProbe.Origin() {
				continue
			}
			assert.Equal(t, libpf.NewCommFromString(filepath.Base(exe.Name())), trace.Comm)
			if assert.NotEmpty(t, trace.ContextValues) {
				assert.NotZero(t, trace.ContextValues[0])
			}
			trc.HandleTrace(trace)
			if assert.NotEmpty(t, rep.records) {
				for sidx, rec := range rep.records {
					assert.Equal(t, libpf.PID(pid), rec.meta.PID, "sample %d", sidx)
					assert.NotEqual(t, libpf.NullString, rec.meta.ExecutablePath, "sample %d", sidx)
					assert.False(t, rec.trace.Hash().IsZero(), "sample %d", sidx)
					assert.NotEmpty(t, rec.trace.Frames, "sample %d", sidx)
					for fidx, uf := range rec.trace.Frames {
						assert.True(t, uf.Value().Mapping.Valid(), "sample %d frame %d", sidx, fidx)
					}
					if assert.Len(t, rec.meta.ContextValues, 4, "sample %d", sidx) {
						assert.Positive(t, rec.meta.ContextValues[3], "sample %d", sidx)
					}
				}
			}
			ok = !t.Failed()
			break TraceLoop
		}
	}
	require.True(t, ok, "valid OOM not received")

	err = g.Wait()
	output := b.Bytes()
	require.Error(t, err)
	require.NotErrorIs(t, err, context.DeadlineExceeded)

	var exiterr *exec.ExitError
	require.ErrorAs(t, err, &exiterr, output)

	status, sok := exiterr.Sys().(syscall.WaitStatus)
	require.True(t, sok, output)

	if status.Signaled() {
		require.Equal(t, unix.SIGKILL, status.Signal(), output)
	} else {
		require.Equal(t, 128+unix.SIGKILL, status.ExitStatus(), output)
	}
}
