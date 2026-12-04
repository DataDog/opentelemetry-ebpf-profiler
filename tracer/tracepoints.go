// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer // import "go.opentelemetry.io/ebpf-profiler/tracer"

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/rlimit"
)

func checkProcessFamilyCgroupV2() error {
	var cgroupFS unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &cgroupFS); err != nil {
		return fmt.Errorf("check cgroup filesystem for process families: %w", err)
	}
	if cgroupFS.Type != unix.CGROUP2_SUPER_MAGIC {
		return fmt.Errorf("process family profiles require cgroup v2")
	}
	return nil
}

func (t *Tracer) attachProcessFamilies() error {
	for _, probe := range processFamilyHooks {
		prog := t.ebpfProgs[probe.program]
		delete(t.ebpfProgs, probe.program)
		if prog != nil {
			defer prog.Close()
		}
		hook, err := link.AttachRawTracepoint(link.RawTracepointOptions{
			Name: probe.event, Program: prog,
		})
		if err != nil {
			return fmt.Errorf("attach %s: %w", probe.program, err)
		}
		h := t.hooks.WLock()
		// Keep the raw family_free hook distinct from the scheduler exit monitor.
		h.m[hookPoint{group: "sched", name: probe.program}] = hook
		t.hooks.WUnlock(&h)
	}
	if iterProg := t.ebpfProgs[familyIterProgram]; iterProg != nil {
		delete(t.ebpfProgs, familyIterProgram)
		defer iterProg.Close()
		t.seedExistingProcessFamilies(iterProg)
	}
	return nil
}

// attachToTracepoint attaches an eBPF program of type tracepoint to a tracepoint in the kernel
// defined by group and name.
// Otherwise it returns an error.
func (t *Tracer) attachToTracepoint(group, name string, prog *ebpf.Program) error {
	hp := hookPoint{
		group: group,
		name:  name,
	}
	hook, err := link.Tracepoint(hp.group, hp.name, prog, nil)
	if err != nil {
		return fmt.Errorf("failed to configure tracepoint on %#v: %v", hp, err)
	}
	h := t.hooks.WLock()
	h.m[hp] = hook
	t.hooks.WUnlock(&h)
	return nil
}

// AttachSchedMonitor attaches a kprobe to the process scheduler. This hook detects the
// exit of a process and enables us to clean up data we associated with this process.
func (t *Tracer) AttachSchedMonitor() error {
	restoreRlimit, err := rlimit.MaximizeMemlock()
	if err != nil {
		return fmt.Errorf("failed to adjust rlimit: %v", err)
	}

	defer restoreRlimit()
	name := schedProcessFreeHookName(libpf.MapKeysToSet(t.ebpfProgs))
	return t.attachToTracepoint("sched", "sched_process_free", t.ebpfProgs[name])
}

// AttachPrctlMonitor attaches a tracepoint on prctl() to detect when a process
// announces its process context header via prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME,
// addr, len, "OTEL_CTX"). It records the header address, from which the context is
// refreshed periodically, without resynchronizing the process.
func (t *Tracer) AttachPrctlMonitor() error {
	prog, ok := t.ebpfProgs["tracepoint__sys_exit_prctl"]
	if !ok {
		return fmt.Errorf("eBPF program tracepoint__sys_exit_prctl not found")
	}
	return t.attachToTracepoint("syscalls", "sys_exit_prctl", prog)
}
