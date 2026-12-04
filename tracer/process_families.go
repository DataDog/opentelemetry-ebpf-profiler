// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package tracer // import "go.opentelemetry.io/ebpf-profiler/tracer"

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/libpf"
)

const (
	familyIterProgram = "family_iter_task"

	familyKindLauncher = 1
	familyKindRoot     = 2
	familyKindMember   = 3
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
	Pad          [3]uint8
}

// familyTaskSnapshot mirrors the kernel's 64-byte FamilyTaskSnapshot.
type familyTaskSnapshot struct {
	StartTime       uint64
	ParentStartTime uint64
	CgroupID        uint64
	TGID            libpf.PID
	ParentTGID      libpf.PID
	NSTGID          uint32
	NSLevel         uint32
	ParentNSLevel   uint32
	Comm            [16]byte
	Pad             [4]byte
}

func isAppComm(comm string) bool {
	switch comm {
	case "", "sh", "bash", "dash", "ash", "zsh", "busybox", "pause", "runc", "runc:[2:INIT]",
		"tini", "tini-static", "docker-init", "dumb-init", "systemd", "init",
		"supervisord", "s6-svscan", "s6-supervise", "runsvdir", "runsv":
		return false
	default:
		return true
	}
}

func readFamilyTasks(prog *ebpf.Program) ([]familyTaskSnapshot, error) {
	iter, err := link.AttachIter(link.IterOptions{Program: prog})
	if err != nil {
		return nil, err
	}
	defer iter.Close()

	reader, err := iter.Open()
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	raw, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	const recSize = 64
	n := len(raw) / recSize
	snaps := make([]familyTaskSnapshot, n)
	if n > 0 {
		if err := binary.Read(bytes.NewReader(raw[:n*recSize]), binary.LittleEndian, snaps); err != nil {
			return nil, err
		}
	}
	return snaps, nil
}

// seedExistingProcessFamilies walks pre-existing containerized process trees from PID 1
// downward after live hooks are attached, seeding process_lineage with BPF_NOEXIST.
func (t *Tracer) seedExistingProcessFamilies(iterProg *ebpf.Program) {
	snaps, err := readFamilyTasks(iterProg)
	if err != nil {
		log.Infof("Startup process-family scan failed: %v", err)
		return
	}
	lineage := t.ebpfMaps[liveLineageMap]
	if lineage == nil || len(snaps) == 0 {
		return
	}

	byBirth := make(map[processBirthKey]familyTaskSnapshot, len(snaps))
	for _, s := range snaps {
		byBirth[processBirthKey{TGID: s.TGID, StartTimeNS: s.StartTime}] = s
	}
	children := make(map[processBirthKey][]processBirthKey)
	var pid1s []processBirthKey
	for key, s := range byBirth {
		if s.NSTGID == 1 {
			pid1s = append(pid1s, key)
			continue
		}
		if s.ParentTGID == 0 || s.ParentStartTime == 0 || s.ParentNSLevel != s.NSLevel {
			continue
		}
		parentKey := processBirthKey{TGID: s.ParentTGID, StartTimeNS: s.ParentStartTime}
		if parent, ok := byBirth[parentKey]; ok && parent.CgroupID == s.CgroupID && s.StartTime >= parent.StartTime {
			children[parentKey] = append(children[parentKey], key)
		}
	}

	type walkItem struct {
		key       processBirthKey
		root      processBirthKey
		rootEpoch uint64
	}
	seeded := make([]processBirthKey, 0, len(byBirth))
	stack := make([]walkItem, 0, len(pid1s))
	for _, p := range pid1s {
		stack = append(stack, walkItem{key: p})
	}
	for len(stack) > 0 {
		item := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		s := byBirth[item.key]

		var state familyState
		nextRoot, nextEpoch := item.root, item.rootEpoch
		if item.root.TGID == 0 {
			comm := string(bytes.TrimRight(s.Comm[:], "\x00"))
			if isAppComm(comm) {
				state = familyState{CgroupID: s.CgroupID, Epoch: s.StartTime, Kind: familyKindRoot}
				nextRoot, nextEpoch = item.key, s.StartTime
			} else {
				state = familyState{CgroupID: s.CgroupID, Epoch: s.StartTime, Kind: familyKindLauncher}
			}
		} else {
			state = familyState{
				CgroupID: s.CgroupID, Epoch: item.rootEpoch,
				RefStartTime: item.root.StartTimeNS, RefTGID: item.root.TGID,
				Kind: familyKindMember,
			}
		}

		err := lineage.Update(item.key, state, ebpf.UpdateNoExist)
		if err == nil {
			seeded = append(seeded, item.key)
		} else if errors.Is(err, unix.E2BIG) {
			break
		}
		for _, child := range children[item.key] {
			stack = append(stack, walkItem{key: child, root: nextRoot, rootEpoch: nextEpoch})
		}
	}

	if len(seeded) == 0 {
		return
	}
	// Prune any entry that exited between Pass 1 and map insertion.
	snaps2, err := readFamilyTasks(iterProg)
	if err != nil {
		return
	}
	live := make(map[processBirthKey]struct{}, len(snaps2))
	for _, s := range snaps2 {
		live[processBirthKey{TGID: s.TGID, StartTimeNS: s.StartTime}] = struct{}{}
	}
	for _, key := range seeded {
		if _, ok := live[key]; !ok {
			_ = lineage.Delete(key)
		}
	}
}
