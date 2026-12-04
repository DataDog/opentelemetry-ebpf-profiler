package libpf // import "go.opentelemetry.io/ebpf-profiler/libpf"

import (
	"fmt"
)

// PID represent Unix Process ID (pid_t)
type PID uint32

// ProcessBirth identifies a process generation in the host PID namespace.
type ProcessBirth struct {
	TGID        PID
	StartTimeNS uint64 // task_struct.start_time of the group leader (CLOCK_MONOTONIC)
}

// ProcessFamily identifies an app exec incarnation, stamped on CPU samples.
type ProcessFamily struct {
	Root  ProcessBirth
	Epoch uint64 // Root exec time, CLOCK_MONOTONIC.
}

func (p PID) Hash32() uint32 {
	return uint32(p)
}

// PIDTID encodes a process id and a thread id
type PIDTID uint64

func (pt PIDTID) PID() PID {
	return PID(pt >> 32)
}

func (pt PIDTID) TID() PID {
	return PID(pt & 0xFFFFFFFF)
}

func (pt PIDTID) String() string {
	return fmt.Sprintf("PID: %v TID: %v", pt.PID(), pt.TID())
}
