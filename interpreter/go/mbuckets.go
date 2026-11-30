// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package golang // import "go.opentelemetry.io/ebpf-profiler/interpreter/go"

import (
	"debug/elf"
	"errors"
	"strings"

	"golang.org/x/arch/arm64/arm64asm"
	"golang.org/x/arch/x86/x86asm"

	"go.opentelemetry.io/ebpf-profiler/asm/amd"
	"go.opentelemetry.io/ebpf-profiler/asm/arm"
	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
)

type mbucketsMatch struct {
	pc     uint64
	target uint64
}

// extractMbucketsAddress locates the virtual address of runtime.mbuckets
// (the head of Go's memory-profile bucket list, read by the eBPF OOM handler).
//
// Unstripped binaries expose runtime.mbuckets directly in .symtab. Stripped
// production binaries (e.g. strip --strip-unneeded or -ldflags=-s) remove
// .symtab and DWARF, leaving only .gopclntab, which indexes functions but not
// global data variables. When .symtab is absent or lacks runtime.mbuckets, we
// fall back to .gopclntab via extractMbucketsFromPclntab and fail closed (0) if
// extraction is ambiguous, since a wrong address would cause eBPF to walk
// arbitrary memory.
func extractMbucketsAddress(file *pfelf.File, pclntab *elfunwindinfo.Gopclntab) uint64 {
	var mbucketsSym libpf.Symbol
	err := file.VisitSymbols(func(sym libpf.Symbol) bool {
		if sym.Name == "runtime.mbuckets" {
			mbucketsSym = sym
			return false
		}
		return true
	})
	if err != nil && !errors.Is(err, pfelf.ErrSectionNotPresent) {
		log.Debugf("failed to visit symbols for mbuckets extraction: %v", err)
	}
	if err == nil && mbucketsSym.Address != 0 {
		return uint64(mbucketsSym.Address)
	}

	if pclntab == nil {
		return 0
	}

	return extractMbucketsFromPclntab(file, pclntab)
}

// extractMbucketsFromPclntab recovers runtime.mbuckets from stripped binaries
// by locating runtime functions known to perform a 64-bit atomic pointer load
// of mbuckets (`head := (*bucket)(mbuckets.Load())` in src/runtime/mprof.go),
// decoding their machine code to resolve the PC-relative target address, and
// verifying the target lies in writable BSS (SHT_NOBITS | SHF_WRITE, or
// writable PT_LOAD outside PT_GNU_RELRO on sectionless ELFs).
//
// On arm64 this looks for ADRP + optional ADD + 64-bit LDAR Xt; on amd64 it
// looks for 64-bit MOV R64, [RIP+disp]. Across Go 1.22-1.27 each candidate
// function performs only one such load; if multiple distinct addresses match,
// pclntab line info is used to narrow to atomic/types.go or mprof.go, and any
// remaining ambiguity fails closed by returning 0.
func extractMbucketsFromPclntab(file *pfelf.File, pclntab *elfunwindinfo.Gopclntab) uint64 {
	// Candidate runtime functions that perform a 64-bit load of runtime.mbuckets:
	// - runtime.memProfileInternal: Go >= 1.23 (when MemProfile/pprof is linked)
	// - runtime.mProf_FlushLocked: Go >= 1.13 (always linked, even in minimal binaries)
	// - runtime.MemProfile: Go <= 1.22 (when MemProfile/pprof is linked)
	candidates := []string{
		"runtime.memProfileInternal",
		"runtime.mProf_FlushLocked",
		"runtime.MemProfile",
	}

	for _, name := range candidates {
		sym, err := pclntab.LookupSymbol(libpf.SymbolName(name))
		if err != nil || sym.Size == 0 {
			continue
		}

		sz := int(min(sym.Size, 4096))
		code, err := file.VirtualMemory(int64(sym.Address), sz, sz)
		if err != nil {
			log.Debugf("failed to read %s for mbuckets extraction: %v", name, err)
			continue
		}

		var matches []mbucketsMatch
		switch file.Machine {
		case elf.EM_AARCH64:
			matches = findMbucketsMatchesARM64(code, uint64(sym.Address))
		case elf.EM_X86_64:
			matches = findMbucketsMatchesAMD64(code, uint64(sym.Address))
		default:
			return 0
		}

		if addr := resolveMbucketsMatches(file, pclntab, name, matches); addr != 0 {
			return addr
		}
	}

	log.Debugf("could not extract runtime.mbuckets address from gopclntab")
	return 0
}

func resolveMbucketsMatches(file *pfelf.File, pclntab *elfunwindinfo.Gopclntab, funcName string, matches []mbucketsMatch) uint64 {
	if len(matches) == 0 {
		return 0
	}

	if addr, ok := uniqueValidTarget(file, matches); ok {
		return addr
	}

	// Multiple distinct candidate targets: use pclntab line info to prefer
	// instructions attributed to atomic.UnsafePointer.Load (atomic/types.go)
	// or runtime/mprof.go.
	var filtered []mbucketsMatch
	for _, m := range matches {
		sf, _, _ := pclntab.Symbolize(uintptr(m.pc))
		if strings.HasSuffix(sf, "/atomic/types.go") || strings.HasSuffix(sf, "/mprof.go") {
			filtered = append(filtered, m)
		}
	}
	if addr, ok := uniqueValidTarget(file, filtered); ok {
		return addr
	}

	log.Debugf("ambiguous runtime.mbuckets matches in %s (%d candidates)", funcName, len(matches))
	return 0
}

func uniqueValidTarget(file *pfelf.File, matches []mbucketsMatch) (uint64, bool) {
	var target uint64
	for _, m := range matches {
		if !isWritableDataAddr(file, m.target) {
			continue
		}
		if target == 0 {
			target = m.target
		} else if target != m.target {
			return 0, false
		}
	}
	return target, target != 0
}

func isWritableDataAddr(file *pfelf.File, addr uint64) bool {
	if addr == 0 {
		return false
	}
	if err := file.LoadSections(); err == nil && len(file.Sections) > 0 {
		for _, s := range file.Sections {
			if s.Type == elf.SHT_NOBITS && s.Flags&elf.SHF_WRITE != 0 {
				if addr >= s.Addr && addr < s.Addr+s.Size {
					return true
				}
			}
		}
		return false
	}

	for _, p := range file.Progs {
		if p.Type == elf.PT_GNU_RELRO {
			if addr >= p.Vaddr && addr < p.Vaddr+p.Memsz {
				return false
			}
		}
	}
	for _, p := range file.Progs {
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_W != 0 {
			if addr >= p.Vaddr && addr < p.Vaddr+p.Memsz {
				return true
			}
		}
	}
	return false
}

// findMbucketsMatchesARM64 scans arm64 instructions for ADRP -> optional ADD -> LDAR Xt, [Xn]
// (64-bit acquire load from a PC-relative address). 32-bit LDAR Wt is ignored.
func findMbucketsMatchesARM64(code []byte, basePC uint64) []mbucketsMatch {
	type regState struct {
		valid bool
		addr  uint64
	}

	// Collect in-function branch targets so register state is cleared at control-flow merge points.
	branchTargets := make(map[uint64]struct{})
	endPC := basePC + uint64(len(code))
	for off := 0; off+4 <= len(code); off += 4 {
		pc := basePC + uint64(off)
		inst, err := arm64asm.Decode(code[off : off+4])
		if err != nil {
			continue
		}
		switch inst.Op {
		case arm64asm.B, arm64asm.CBZ, arm64asm.CBNZ, arm64asm.TBZ, arm64asm.TBNZ:
			for _, arg := range inst.Args {
				if pcrel, ok := arg.(arm64asm.PCRel); ok {
					target := uint64(int64(pc) + int64(pcrel))
					if target >= basePC && target < endPC {
						branchTargets[target] = struct{}{}
					}
				}
			}
		}
	}

	var regs [31]regState
	var matches []mbucketsMatch

	for off := 0; off+4 <= len(code); off += 4 {
		pc := basePC + uint64(off)
		if _, isTarget := branchTargets[pc]; isTarget {
			regs = [31]regState{}
		}

		inst, err := arm64asm.Decode(code[off : off+4])
		if err != nil {
			regs = [31]regState{}
			continue
		}

		switch inst.Op {
		case arm64asm.ADRP:
			d, okD := arm64Reg64(inst.Args[0])
			pcrel, okImm := arm.DecodeImmediate(inst.Args[1])
			if okD && okImm {
				page := uint64((int64(pc) & ^0xFFF) + pcrel)
				regs[d] = regState{valid: true, addr: page}
			} else if okD {
				regs[d].valid = false
			}
		case arm64asm.ADD:
			d, okD := arm64Reg64(inst.Args[0])
			n, okN := arm64Reg64(inst.Args[1])
			imm, okImm := arm64AddImm(inst.Args[2])
			if okD && okN && okImm && regs[n].valid {
				regs[d] = regState{valid: true, addr: regs[n].addr + imm}
			} else if r, ok := arm.Xreg2num(inst.Args[0]); ok {
				regs[r].valid = false
			}
		case arm64asm.LDAR:
			_, okT := arm64Reg64(inst.Args[0])
			base, okMem := arm64MemZeroOffset(inst.Args[1])
			if okT && okMem && regs[base].valid {
				matches = append(matches, mbucketsMatch{pc: pc, target: regs[base].addr})
			}
			if r, ok := arm.Xreg2num(inst.Args[0]); ok {
				regs[r].valid = false
			}
		case arm64asm.LDP, arm64asm.LDNP, arm64asm.LDXP, arm64asm.LDAXP:
			if r, ok := arm.Xreg2num(inst.Args[0]); ok {
				regs[r].valid = false
			}
			if r, ok := arm.Xreg2num(inst.Args[1]); ok {
				regs[r].valid = false
			}
		case arm64asm.BL, arm64asm.BLR, arm64asm.B, arm64asm.BR, arm64asm.RET,
			arm64asm.CBZ, arm64asm.CBNZ, arm64asm.TBZ, arm64asm.TBNZ:
			regs = [31]regState{}
		default:
			if r, ok := arm.Xreg2num(inst.Args[0]); ok {
				regs[r].valid = false
			}
		}

		// Pre/post-indexed memory operands update the base register.
		for _, arg := range inst.Args {
			if mem, ok := arg.(arm64asm.MemImmediate); ok && mem.Mode != arm64asm.AddrOffset {
				if r, ok := arm.Xreg2num(mem.Base); ok {
					regs[r].valid = false
				}
			}
		}
	}
	return matches
}

func arm64Reg64(arg arm64asm.Arg) (int, bool) {
	var ndx arm64asm.Reg
	switch r := arg.(type) {
	case arm64asm.Reg:
		ndx = r
	case arm64asm.RegSP:
		ndx = arm64asm.Reg(r)
	default:
		return 0, false
	}
	if ndx >= arm64asm.X0 && ndx <= arm64asm.X30 {
		return int(ndx - arm64asm.X0), true
	}
	return 0, false
}

func arm64AddImm(arg arm64asm.Arg) (uint64, bool) {
	if arg == nil {
		return 0, false
	}
	if _, isShift := arg.(arm64asm.ImmShift); isShift && strings.Contains(arg.String(), "LSL") {
		return 0, false
	}
	imm, ok := arm.DecodeImmediate(arg)
	if !ok || imm < 0 {
		return 0, false
	}
	return uint64(imm), true
}

func arm64MemZeroOffset(arg arm64asm.Arg) (int, bool) {
	mem, ok := arg.(arm64asm.MemImmediate)
	if !ok || mem.Mode != arm64asm.AddrOffset {
		return 0, false
	}
	off, ok := arm.DecodeImmediate(mem)
	if !ok || off != 0 {
		return 0, false
	}
	return arm64Reg64(mem.Base)
}

// findMbucketsMatchesAMD64 scans x86_64 instructions for 64-bit RIP-relative loads:
// MOV R64, [RIP+disp]. 32-bit MOV (e.g. ECX) and LEA are ignored.
func findMbucketsMatchesAMD64(code []byte, basePC uint64) []mbucketsMatch {
	var matches []mbucketsMatch

	for off := 0; off < len(code); {
		if ok, skip := amd.DecodeSkippable(code[off:]); ok && skip > 0 {
			off += skip
			continue
		}

		pc := basePC + uint64(off)
		inst, err := x86asm.Decode(code[off:], 64)
		if err != nil || inst.Len <= 0 {
			break
		}

		if inst.Op == x86asm.MOV {
			reg, okReg := inst.Args[0].(x86asm.Reg)
			mem, okMem := inst.Args[1].(x86asm.Mem)
			if okReg && reg >= x86asm.RAX && reg <= x86asm.R15 &&
				okMem && mem.Segment == 0 && mem.Base == x86asm.RIP && mem.Index == 0 && mem.Scale == 0 {
				// x86asm returns 32-bit displacements zero-extended in [0, math.MaxUint32];
				// sign-extend via int32 before adding to PC.
				target := uint64(int64(pc) + int64(inst.Len) + int64(int32(mem.Disp)))
				matches = append(matches, mbucketsMatch{pc: pc, target: target})
			}
		}

		off += inst.Len
	}
	return matches
}
