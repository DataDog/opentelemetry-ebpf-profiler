// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package golang

import (
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/arch/arm64/arm64asm"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	"go.opentelemetry.io/ebpf-profiler/process"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
	"go.opentelemetry.io/ebpf-profiler/support"
)

func TestExtractMemProfileRateAddress(t *testing.T) {
	require.Zero(t, extractMemProfileRateFromPclntab(nil, nil))

	tmpDir := initTestGoModule(t, map[string]string{
		"mprof.go":   mprofTestSrc,
		"minimal.go": minimalTestSrc,
	})

	arches := []string{"amd64", "arm64"}
	programs := []struct {
		name string
		src  string
	}{
		{name: "mprof", src: "mprof.go"},
		{name: "minimal", src: "minimal.go"},
	}

	for _, arch := range arches {
		for _, prog := range programs {
			for _, pie := range []bool{false, true} {
				caseName := arch + "_" + prog.name
				if pie {
					caseName += "_pie"
				}
				t.Run(caseName, func(t *testing.T) {
					var baseArgs []string
					if pie {
						baseArgs = append(baseArgs, "-buildmode=pie")
					}
					unstripped := buildTestGoBinary(t, tmpDir, prog.src, caseName+"_unstripped", arch, baseArgs...)
					stripped := buildTestGoBinary(t, tmpDir, prog.src, caseName+"_stripped", arch, append([]string{"-ldflags=-s -w"}, baseArgs...)...)

					// Ground truth from unstripped .symtab.
					uf, err := pfelf.Open(unstripped)
					require.NoError(t, err)
					defer uf.Close()

					wantAddr := extractMemProfileRateAddress(uf, nil)
					require.NotZero(t, wantAddr, "unstripped binary should have runtime.MemProfileRate in .symtab")

					// Verify pclntab fallback on unstripped binary matches .symtab.
					uPcln, err := elfunwindinfo.NewGopclntab(uf)
					require.NoError(t, err)
					defer uPcln.Close()
					require.Equal(t, wantAddr, extractMemProfileRateFromPclntab(uf, uPcln), "pclntab fallback on unstripped binary should match .symtab")

					// Stripped binary has no .symtab; must still find MemProfileRate via gopclntab.
					sf, err := pfelf.Open(stripped)
					require.NoError(t, err)
					defer sf.Close()

					require.Zero(t, extractMemProfileRateAddress(sf, nil), "stripped binary should not have .symtab")

					sPcln, err := elfunwindinfo.NewGopclntab(sf)
					require.NoError(t, err)
					defer sPcln.Close()

					gotStripped := extractMemProfileRateAddress(sf, sPcln)
					require.NotZero(t, gotStripped)
					require.Equal(t, gotStripped, extractMemProfileRateFromPclntab(sf, sPcln))
					require.True(t, isWritableInitDataAddr(sf, gotStripped))
				})
			}
		}
	}
}

func TestExtractMemProfileRateStripUnneededHost(t *testing.T) {
	if _, err := exec.LookPath("strip"); err != nil {
		t.Skip("strip not available")
	}
	tmpDir := initTestGoModule(t, map[string]string{"main.go": mprofTestSrc})
	unstripped := buildTestGoBinary(t, tmpDir, "main.go", "bin_unstripped", "")
	stripped := filepath.Join(tmpDir, "bin_stripped")

	cmd := exec.Command("strip", "--strip-unneeded", "-o", stripped, unstripped)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "strip failed: %s", string(out))

	uf, err := pfelf.Open(unstripped)
	require.NoError(t, err)
	defer uf.Close()
	wantAddr := extractMemProfileRateAddress(uf, nil)
	require.NotZero(t, wantAddr)

	sf, err := pfelf.Open(stripped)
	require.NoError(t, err)
	defer sf.Close()
	sPcln, err := elfunwindinfo.NewGopclntab(sf)
	require.NoError(t, err)
	defer sPcln.Close()

	require.Equal(t, wantAddr, extractMemProfileRateAddress(sf, sPcln))
	require.Equal(t, wantAddr, extractMemProfileRateFromPclntab(sf, sPcln))
}

func TestLoaderMemProfileRateWithAndWithoutSymbolization(t *testing.T) {
	tmpDir := initTestGoModule(t, map[string]string{"main.go": mprofTestSrc})
	stripped := buildTestGoBinary(t, tmpDir, "main.go", "stripped_bin", "", "-ldflags=-s -w")

	libpfPID := libpf.PID(os.Getpid())
	pid := process.New(libpfPID, libpfPID)
	elfRef := pfelf.NewReference(stripped, pid)
	hostFileID, err := host.FileIDFromBytes([]byte{0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55})
	require.NoError(t, err)

	for _, symDisabled := range []bool{false, true} {
		cfg := Config{
			Symbolization: interpreter.BaseConfig{Disabled: symDisabled},
		}
		d, err := loader(cfg, interpreter.NewLoaderInfo(hostFileID, elfRef, nil))
		require.NoError(t, err)
		require.NotNil(t, d)

		gd := d.(*goData)
		require.NotZero(t, gd.offsets.Mbuckets_addr)
		require.NotZero(t, gd.offsets.Mem_profile_rate_addr, "stripped binary must populate Mem_profile_rate_addr when symbolization disabled=%v", symDisabled)
		gd.Unload(nil)
	}

	oomDisabledCfg := Config{
		OOM: interpreter.BaseConfig{Disabled: true},
	}
	d, err := loader(oomDisabledCfg, interpreter.NewLoaderInfo(hostFileID, elfRef, nil))
	require.NoError(t, err)
	require.NotNil(t, d)
	gd := d.(*goData)
	require.Zero(t, gd.offsets.Mbuckets_addr)
	require.Zero(t, gd.offsets.Mem_profile_rate_addr)
	gd.Unload(nil)
}

type captureEbpfHandler struct {
	interpreter.EbpfHandler
	got support.GoRuntimeOffsets
}

func (c *captureEbpfHandler) UpdateProcData(_ libpf.InterpreterType, _ libpf.PID, ptr unsafe.Pointer) error {
	c.got = *(*support.GoRuntimeOffsets)(ptr)
	return nil
}

func TestAttachBiasPreservesZeroMemProfileRateAddr(t *testing.T) {
	const bias = libpf.Address(0x500000)

	h := &captureEbpfHandler{}
	dZero := &goData{
		offsets: support.GoRuntimeOffsets{
			Mbuckets_addr:         0x1000,
			Mem_profile_rate_addr: 0,
		},
	}
	inst, err := dZero.Attach(h, 123, bias, remotememory.RemoteMemory{})
	require.NoError(t, err)
	require.NotNil(t, inst)
	require.Equal(t, uint64(0x501000), h.got.Mbuckets_addr)
	require.Zero(t, h.got.Mem_profile_rate_addr)
	require.Equal(t, uint64(bias), h.got.Bias)

	dNonZero := &goData{
		offsets: support.GoRuntimeOffsets{
			Mbuckets_addr:         0x1000,
			Mem_profile_rate_addr: 0x2000,
		},
	}
	inst, err = dNonZero.Attach(h, 123, bias, remotememory.RemoteMemory{})
	require.NoError(t, err)
	require.NotNil(t, inst)
	require.Equal(t, uint64(0x501000), h.got.Mbuckets_addr)
	require.Equal(t, uint64(0x502000), h.got.Mem_profile_rate_addr)
	require.Equal(t, uint64(bias), h.got.Bias)
}

func TestIsWritableInitDataAddr(t *testing.T) {
	t.Run("sectioned_ELF", func(t *testing.T) {
		f := &pfelf.File{
			Sections: []pfelf.Section{
				{SectionHeader: elf.SectionHeader{Name: ".text", Type: elf.SHT_PROGBITS, Flags: elf.SHF_ALLOC | elf.SHF_EXECINSTR, Addr: 0x400000, Size: 0x1000}},
				{SectionHeader: elf.SectionHeader{Name: ".rodata", Type: elf.SHT_PROGBITS, Flags: elf.SHF_ALLOC, Addr: 0x401000, Size: 0x1000}},
				{SectionHeader: elf.SectionHeader{Name: ".data.rel.ro", Type: elf.SHT_PROGBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addr: 0x402000, Size: 0x1000}},
				{SectionHeader: elf.SectionHeader{Name: ".got", Type: elf.SHT_PROGBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addr: 0x403000, Size: 0x1000}},
				{SectionHeader: elf.SectionHeader{Name: ".got.plt", Type: elf.SHT_PROGBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addr: 0x404000, Size: 0x1000}},
				{SectionHeader: elf.SectionHeader{Name: ".data", Type: elf.SHT_PROGBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addr: 0x405000, Size: 0x1000}},
				{SectionHeader: elf.SectionHeader{Name: ".noptrdata", Type: elf.SHT_PROGBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addr: 0x406000, Size: 0x1000}},
				{SectionHeader: elf.SectionHeader{Name: ".bss", Type: elf.SHT_NOBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addr: 0x407000, Size: 0x1000}},
				{SectionHeader: elf.SectionHeader{Name: ".noptrbss", Type: elf.SHT_NOBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addr: 0x408000, Size: 0x1000}},
				{SectionHeader: elf.SectionHeader{Name: ".tdata", Type: elf.SHT_PROGBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC | elf.SHF_TLS, Addr: 0x409000, Size: 0x1000}},
			},
			Progs: []pfelf.Prog{
				{ProgHeader: elf.ProgHeader{Type: elf.PT_GNU_RELRO, Flags: elf.PF_R, Vaddr: 0x402000, Memsz: 0x1000}},
				{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Flags: elf.PF_R | elf.PF_W, Vaddr: 0x402000, Memsz: 0x10000}},
			},
		}
		require.False(t, isWritableInitDataAddr(f, 0), "zero address should be rejected")
		require.False(t, isWritableInitDataAddr(f, 0x400100), ".text should be rejected")
		require.False(t, isWritableInitDataAddr(f, 0x401100), ".rodata should be rejected")
		require.False(t, isWritableInitDataAddr(f, 0x402100), ".data.rel.ro in PT_GNU_RELRO should be rejected")
		require.False(t, isWritableInitDataAddr(f, 0x403100), ".got should be rejected")
		require.False(t, isWritableInitDataAddr(f, 0x404100), ".got.plt should be rejected")
		require.True(t, isWritableInitDataAddr(f, 0x405100), ".data should be accepted")
		require.True(t, isWritableInitDataAddr(f, 0x406100), ".noptrdata should be accepted")
		require.False(t, isWritableInitDataAddr(f, 0x407100), ".bss should be rejected")
		require.False(t, isWritableInitDataAddr(f, 0x408100), ".noptrbss should be rejected")
		require.False(t, isWritableInitDataAddr(f, 0x409100), ".tdata should be rejected")
	})

	t.Run("sectionless_ELF_rejects_PT_GNU_RELRO", func(t *testing.T) {
		f := &pfelf.File{
			Sections: []pfelf.Section{},
			Progs: []pfelf.Prog{
				{ProgHeader: elf.ProgHeader{Type: elf.PT_GNU_RELRO, Flags: elf.PF_R, Vaddr: 0x400000, Memsz: 0x2000}},
				{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Flags: elf.PF_R | elf.PF_W, Vaddr: 0x400000, Memsz: 0x10000}},
			},
		}
		require.False(t, isWritableInitDataAddr(f, 0x401000), "RELRO address should be rejected")
		require.True(t, isWritableInitDataAddr(f, 0x403000), "writable non-RELRO address should be accepted")
	})
}

func TestFindMemProfileRateMatchesARM64(t *testing.T) {
	const basePC = uint64(0x40040)

	const (
		adrpX27PagePlus1000 = 0xb000001b // ADRP X27, .+0x1000
		adrpX1PagePlus1000  = 0xb0000001 // ADRP X1, .+0x1000
		addX1X1_0x318       = 0x910c6021 // ADD X1, X1, #0x318
		ldrX4_X27_0x318     = 0xf9418f64 // LDR X4, [X27, #0x318]
		ldrX27_X27_0x318    = 0xf9418f7b // LDR X27, [X27, #0x318]
		ldrW4_X27_0x318     = 0xb9431b64 // LDR W4, [X27, #0x318]
		ldrX0_X1            = 0xf9400020 // LDR X0, [X1]
		ldrX4_X27_post8     = 0xf8408764 // LDR X4, [X27], #8
		ldpX0X27_SP_16      = 0xa9416fe0 // LDP X0, X27, [SP, #16]
		beqPlus12           = 0x54000060 // B.EQ .+12 (skips ADRP + ADD, lands on LDR)
		beqPlus8            = 0x54000040 // B.EQ .+8 (skips ADRP, lands on LDR)
	)

	// Sanity-check test encodings against arm64asm.
	for _, tc := range []struct {
		insn uint32
		want arm64asm.Op
	}{
		{adrpX27PagePlus1000, arm64asm.ADRP},
		{adrpX1PagePlus1000, arm64asm.ADRP},
		{addX1X1_0x318, arm64asm.ADD},
		{ldrX4_X27_0x318, arm64asm.LDR},
		{ldrX27_X27_0x318, arm64asm.LDR},
		{ldrW4_X27_0x318, arm64asm.LDR},
		{ldrX0_X1, arm64asm.LDR},
		{ldrX4_X27_post8, arm64asm.LDR},
		{ldpX0X27_SP_16, arm64asm.LDP},
		{beqPlus12, arm64asm.B},
		{beqPlus8, arm64asm.B},
	} {
		inst, err := arm64asm.Decode(encodeARM64(tc.insn))
		require.NoError(t, err)
		require.Equal(t, tc.want, inst.Op)
	}

	t.Run("ADRP_LDR_X4_X27_off", func(t *testing.T) {
		code := encodeARM64(adrpX27PagePlus1000, ldrX4_X27_0x318)
		matches := findMemProfileRateMatchesARM64(code, basePC)
		require.Equal(t, []pcTargetMatch{{pc: basePC + 4, target: 0x41318}}, matches)
	})

	t.Run("ADRP_ADD_LDR_X0_X1", func(t *testing.T) {
		code := encodeARM64(adrpX1PagePlus1000, addX1X1_0x318, ldrX0_X1)
		matches := findMemProfileRateMatchesARM64(code, basePC)
		require.Equal(t, []pcTargetMatch{{pc: basePC + 8, target: 0x41318}}, matches)
	})

	t.Run("ignore_32bit_LDR_W4", func(t *testing.T) {
		code := encodeARM64(adrpX27PagePlus1000, ldrW4_X27_0x318)
		require.Empty(t, findMemProfileRateMatchesARM64(code, basePC))
	})

	t.Run("LDR_dst_invalidated_afterward", func(t *testing.T) {
		// LDR X27, [X27, #0x318] matches once, then invalidates X27 so the second LDR does not match.
		code := encodeARM64(adrpX27PagePlus1000, ldrX27_X27_0x318, ldrX4_X27_0x318)
		matches := findMemProfileRateMatchesARM64(code, basePC)
		require.Equal(t, []pcTargetMatch{{pc: basePC + 4, target: 0x41318}}, matches)
	})

	t.Run("LDP_clobbers_second_dest_reg", func(t *testing.T) {
		code := encodeARM64(adrpX27PagePlus1000, ldpX0X27_SP_16, ldrX4_X27_0x318)
		require.Empty(t, findMemProfileRateMatchesARM64(code, basePC))
	})

	t.Run("post_index_writeback_clobbers_base_reg", func(t *testing.T) {
		code := encodeARM64(adrpX27PagePlus1000, ldrX4_X27_post8, ldrX4_X27_0x318)
		require.Empty(t, findMemProfileRateMatchesARM64(code, basePC))
	})

	t.Run("forward_branch_target_clears_state", func(t *testing.T) {
		code := encodeARM64(beqPlus8, adrpX27PagePlus1000, ldrX4_X27_0x318)
		require.Empty(t, findMemProfileRateMatchesARM64(code, basePC))

		code2 := encodeARM64(beqPlus12, adrpX1PagePlus1000, addX1X1_0x318, ldrX0_X1)
		require.Empty(t, findMemProfileRateMatchesARM64(code2, basePC))
	})
}

func TestResolveMemProfileRateMatchesDisambiguation(t *testing.T) {
	execPath, err := os.Executable()
	require.NoError(t, err)
	f, err := pfelf.Open(execPath)
	require.NoError(t, err)
	defer f.Close()
	pcln, err := elfunwindinfo.NewGopclntab(f)
	require.NoError(t, err)
	defer pcln.Close()

	// Find two distinct writable initialized data addresses in our own binary.
	require.NoError(t, f.LoadSections())
	var dataAddr1, dataAddr2 uint64
	for _, s := range f.Sections {
		if s.Type == elf.SHT_PROGBITS &&
			s.Flags&(elf.SHF_WRITE|elf.SHF_ALLOC) == elf.SHF_WRITE|elf.SHF_ALLOC &&
			s.Flags&elf.SHF_TLS == 0 &&
			s.Name != ".got" && s.Name != ".got.plt" &&
			!isInRelro(f, uint64(s.Addr)) &&
			s.Size >= 16 {
			dataAddr1 = uint64(s.Addr)
			dataAddr2 = uint64(s.Addr) + 8
			break
		}
	}
	require.NotZero(t, dataAddr1)

	findPCWithSuffix := func(symName, suffix string) uint64 {
		sym, err := pcln.LookupSymbol(libpf.SymbolName(symName))
		if err != nil || sym.Size == 0 {
			return 0
		}
		for off := uint64(0); off < uint64(sym.Size); off += 4 {
			pc := uint64(sym.Address) + off
			sf, _, _ := pcln.Symbolize(uintptr(pc))
			if len(sf) >= len(suffix) && sf[len(sf)-len(suffix):] == suffix {
				return pc
			}
		}
		return 0
	}

	mallocPC := findPCWithSuffix("runtime.nextSample", "/malloc.go")
	if mallocPC == 0 {
		mallocPC = findPCWithSuffix("runtime.mallocgc", "/malloc.go")
	}
	require.NotZero(t, mallocPC, "expected a PC attributed to /malloc.go")

	mcachePC := findPCWithSuffix("runtime.(*mcache).refill", "/mcache.go")
	if mcachePC == 0 {
		mcachePC = findPCWithSuffix("runtime.allocmcache", "/mcache.go")
	}
	require.NotZero(t, mcachePC, "expected a PC attributed to /mcache.go")

	// Two distinct valid targets: one in /malloc.go, one in /mcache.go -> disambiguates to dataAddr1.
	got := resolveMemProfileRateMatches(f, pcln, "runtime.nextSample", []pcTargetMatch{
		{pc: mallocPC, target: dataAddr1},
		{pc: mcachePC, target: dataAddr2},
	})
	require.Equal(t, dataAddr1, got)

	// Two distinct targets both in /malloc.go -> still ambiguous -> fail closed (0).
	got = resolveMemProfileRateMatches(f, pcln, "runtime.nextSample", []pcTargetMatch{
		{pc: mallocPC, target: dataAddr1},
		{pc: mallocPC, target: dataAddr2},
	})
	require.Zero(t, got)

	// Zero valid targets -> fail closed (0).
	got = resolveMemProfileRateMatches(f, pcln, "runtime.nextSample", []pcTargetMatch{
		{pc: mallocPC, target: 0},
	})
	require.Zero(t, got)
}
