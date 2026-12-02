// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package golang // import "go.opentelemetry.io/ebpf-profiler/interpreter/go"

import (
	"debug/elf"
	"errors"

	"golang.org/x/arch/arm64/arm64asm"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
)

// extractMemProfileRateAddress locates the virtual address of runtime.MemProfileRate
// (an int global initialized to 512*1024 in src/runtime/mprof.go).
//
// Unstripped binaries expose runtime.MemProfileRate directly in .symtab. When
// .symtab is absent or lacks runtime.MemProfileRate, we fall back to
// .gopclntab via extractMemProfileRateFromPclntab and fail closed (0) if
// extraction is ambiguous.
func extractMemProfileRateAddress(file *pfelf.File, pclntab *elfunwindinfo.Gopclntab) uint64 {
	if file == nil {
		return 0
	}

	var memProfileRateSym libpf.Symbol
	err := file.VisitSymbols(func(sym libpf.Symbol) bool {
		if sym.Name == "runtime.MemProfileRate" {
			memProfileRateSym = sym
			return false
		}
		return true
	})
	if err != nil && !errors.Is(err, pfelf.ErrSectionNotPresent) {
		log.Debugf("failed to visit symbols for MemProfileRate extraction: %v", err)
	}
	if err == nil && memProfileRateSym.Address != 0 {
		return uint64(memProfileRateSym.Address)
	}

	if pclntab == nil {
		return 0
	}

	return extractMemProfileRateFromPclntab(file, pclntab)
}

// extractMemProfileRateFromPclntab recovers runtime.MemProfileRate from stripped
// binaries by locating runtime functions known to perform a 64-bit load of
// MemProfileRate, decoding their machine code to resolve the PC-relative target
// address, and verifying the target lies in writable initialized data (.noptrdata /
// .data, outside PT_GNU_RELRO and excluding .got/.got.plt and .bss/.noptrbss).
func extractMemProfileRateFromPclntab(file *pfelf.File, pclntab *elfunwindinfo.Gopclntab) uint64 {
	if file == nil || pclntab == nil {
		return 0
	}

	candidates := []string{
		"runtime.nextSample",
		"runtime.profilealloc",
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
			log.Debugf("failed to read %s for MemProfileRate extraction: %v", name, err)
			continue
		}

		var matches []pcTargetMatch
		switch file.Machine {
		case elf.EM_AARCH64:
			matches = findMemProfileRateMatchesARM64(code, uint64(sym.Address))
		case elf.EM_X86_64:
			matches = findAMD64RIPRelativeLoads(code, uint64(sym.Address))
		default:
			return 0
		}

		if addr := resolveMemProfileRateMatches(file, pclntab, name, matches); addr != 0 {
			return addr
		}
	}

	log.Debugf("could not extract runtime.MemProfileRate address from gopclntab")
	return 0
}

func resolveMemProfileRateMatches(file *pfelf.File, pclntab *elfunwindinfo.Gopclntab, funcName string, matches []pcTargetMatch) uint64 {
	return resolveMatches(
		file,
		pclntab,
		"runtime.MemProfileRate",
		funcName,
		matches,
		isWritableInitDataAddr,
		[]string{"/malloc.go"},
	)
}

func isWritableInitDataAddr(file *pfelf.File, addr uint64) bool {
	if file == nil || addr == 0 || isInRelro(file, addr) {
		return false
	}
	if err := file.LoadSections(); err == nil && len(file.Sections) > 0 {
		for _, s := range file.Sections {
			if s.Type == elf.SHT_PROGBITS &&
				s.Flags&(elf.SHF_WRITE|elf.SHF_ALLOC) == elf.SHF_WRITE|elf.SHF_ALLOC &&
				s.Flags&elf.SHF_TLS == 0 &&
				s.Name != ".got" && s.Name != ".got.plt" {
				if addr >= s.Addr && addr < s.Addr+s.Size {
					return true
				}
			}
		}
		return false
	}

	return isInWritableLoad(file, addr)
}

// findMemProfileRateMatchesARM64 scans arm64 instructions for ADRP -> optional ADD -> LDR Xt, [Xn, #off]
// (64-bit load from a PC-relative address). 32-bit LDR Wt is ignored.
func findMemProfileRateMatchesARM64(code []byte, basePC uint64) []pcTargetMatch {
	return findARM64PCRelLoads(code, basePC, arm64asm.LDR, true)
}
