// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package golang

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/arch/arm64/arm64asm"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	"go.opentelemetry.io/ebpf-profiler/process"
)

func encodeARM64(insns ...uint32) []byte {
	b := make([]byte, len(insns)*4)
	for i, insn := range insns {
		binary.LittleEndian.PutUint32(b[i*4:], insn)
	}
	return b
}

func TestExtractMbucketsAddress(t *testing.T) {
	tmpDir := t.TempDir()

	// Write a standalone go.mod so cross-compilation works cleanly.
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "go.mod"), []byte("module mbucketstest\ngo 1.21\n"), 0o600))

	mprofSrc := `package main
import "runtime"
func main() { runtime.MemProfile(nil, true) }
`
	minimalSrc := `package main
import "fmt"
func main() { fmt.Println("ok") }
`
	mprofFile := filepath.Join(tmpDir, "mprof.go")
	minimalFile := filepath.Join(tmpDir, "minimal.go")
	require.NoError(t, os.WriteFile(mprofFile, []byte(mprofSrc), 0o600))
	require.NoError(t, os.WriteFile(minimalFile, []byte(minimalSrc), 0o600))

	arches := []string{"amd64", "arm64"}
	programs := []struct {
		name string
		src  string
	}{
		{name: "mprof", src: mprofFile},
		{name: "minimal", src: minimalFile},
	}

	for _, arch := range arches {
		for _, prog := range programs {
			for _, pie := range []bool{false, true} {
				caseName := arch + "_" + prog.name
				if pie {
					caseName += "_pie"
				}
				t.Run(caseName, func(t *testing.T) {
					unstripped := filepath.Join(tmpDir, caseName+"_unstripped")
					stripped := filepath.Join(tmpDir, caseName+"_stripped")

					buildArgs := []string{"build", "-o", unstripped}
					if pie {
						buildArgs = append(buildArgs, "-buildmode=pie")
					}
					buildArgs = append(buildArgs, prog.src)
					cmd := exec.Command("go", buildArgs...)
					cmd.Dir = tmpDir
					cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
					out, err := cmd.CombinedOutput()
					require.NoError(t, err, "go build unstripped failed: %s", string(out))

					stripArgs := []string{"build", "-ldflags=-s -w", "-o", stripped}
					if pie {
						stripArgs = append(stripArgs, "-buildmode=pie")
					}
					stripArgs = append(stripArgs, prog.src)
					cmd = exec.Command("go", stripArgs...)
					cmd.Dir = tmpDir
					cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
					out, err = cmd.CombinedOutput()
					require.NoError(t, err, "go build stripped failed: %s", string(out))

					// Ground truth from unstripped .symtab
					uf, err := pfelf.Open(unstripped)
					require.NoError(t, err)
					defer uf.Close()

					wantAddr, err := extractMbucketsAddress(uf, nil)
					require.NoError(t, err)
					require.NotZero(t, wantAddr, "unstripped binary should have runtime.mbuckets in .symtab")

					// Also verify pclntab fallback on the unstripped binary matches .symtab
					uPcln, err := elfunwindinfo.NewGopclntab(uf)
					require.NoError(t, err)
					defer uPcln.Close()
					gotUnstrippedFallback := extractMbucketsFromPclntab(uf, uPcln)
					require.Equal(t, wantAddr, gotUnstrippedFallback, "pclntab fallback on unstripped binary should match .symtab")

					// Stripped binary has no .symtab; must still find mbuckets via gopclntab
					sf, err := pfelf.Open(stripped)
					require.NoError(t, err)
					defer sf.Close()

					symtabOnly, err := extractMbucketsAddress(sf, nil)
					require.NoError(t, err)
					require.Zero(t, symtabOnly, "stripped binary should not have .symtab")

					sPcln, err := elfunwindinfo.NewGopclntab(sf)
					require.NoError(t, err)
					defer sPcln.Close()

					gotStripped, err := extractMbucketsAddress(sf, sPcln)
					require.NoError(t, err)
					require.NotZero(t, gotStripped)
					require.True(t, isWritableDataAddr(sf, gotStripped))
				})
			}
		}
	}
}

func TestExtractMbucketsStripUnneededHost(t *testing.T) {
	if _, err := exec.LookPath("strip"); err != nil {
		t.Skip("strip not available")
	}
	tmpDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "go.mod"), []byte("module mbucketstest\ngo 1.21\n"), 0o600))
	src := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(src, []byte("package main\nimport \"runtime\"\nfunc main() { runtime.MemProfile(nil, true) }\n"), 0o600))

	unstripped := filepath.Join(tmpDir, "bin_unstripped")
	stripped := filepath.Join(tmpDir, "bin_stripped")

	cmd := exec.Command("go", "build", "-o", unstripped, src)
	cmd.Dir = tmpDir
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "go build failed: %s", string(out))

	cmd = exec.Command("strip", "--strip-unneeded", "-o", stripped, unstripped)
	out, err = cmd.CombinedOutput()
	require.NoError(t, err, "strip failed: %s", string(out))

	uf, err := pfelf.Open(unstripped)
	require.NoError(t, err)
	defer uf.Close()
	wantAddr, err := extractMbucketsAddress(uf, nil)
	require.NoError(t, err)
	require.NotZero(t, wantAddr)

	sf, err := pfelf.Open(stripped)
	require.NoError(t, err)
	defer sf.Close()
	sPcln, err := elfunwindinfo.NewGopclntab(sf)
	require.NoError(t, err)
	defer sPcln.Close()

	gotAddr, err := extractMbucketsAddress(sf, sPcln)
	require.NoError(t, err)
	require.Equal(t, wantAddr, gotAddr)
}

func TestLoaderMbucketsWithAndWithoutSymbolization(t *testing.T) {
	tmpDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(tmpDir, "go.mod"), []byte("module mbucketstest\ngo 1.21\n"), 0o600))
	src := filepath.Join(tmpDir, "main.go")
	require.NoError(t, os.WriteFile(src, []byte("package main\nimport \"runtime\"\nfunc main() { runtime.MemProfile(nil, true) }\n"), 0o600))

	stripped := filepath.Join(tmpDir, "stripped_bin")
	cmd := exec.Command("go", "build", "-ldflags=-s -w", "-o", stripped, src)
	cmd.Dir = tmpDir
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "go build stripped failed: %s", string(out))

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
		require.NotZero(t, gd.offsets.Mbuckets_addr, "stripped binary must populate Mbuckets_addr when symbolization disabled=%v", symDisabled)
		if symDisabled {
			require.Nil(t, gd.pclntab)
		} else {
			require.NotNil(t, gd.pclntab)
		}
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
	gd.Unload(nil)
}

func TestFindMbucketsMatchesARM64(t *testing.T) {
	const basePC = uint64(0x40040)

	const (
		adrpX1PagePlus1000 = 0xb0000001 // ADRP X1, .+0x1000
		addX1X1_0x318      = 0x910c6021 // ADD X1, X1, #0x318
		addX1X1_1_LSL12    = 0x91400421 // ADD X1, X1, #0x1, LSL #12
		ldarX0_X1          = 0xc8dffc20 // LDAR X0, [X1]
		ldarW1_X1          = 0x88dffc21 // LDAR W1, [X1]
		ldpX0X1_SP_16      = 0xa94107e0 // LDP X0, X1, [SP, #16]
		ldrX0_X1_post8     = 0xf8408420 // LDR X0, [X1], #8
		beqPlus12          = 0x54000060 // B.EQ .+12 (skips ADRP + ADD, lands on LDAR)
	)

	// Sanity-check test encodings against arm64asm.
	for _, tc := range []struct {
		insn uint32
		want arm64asm.Op
	}{
		{adrpX1PagePlus1000, arm64asm.ADRP},
		{addX1X1_0x318, arm64asm.ADD},
		{addX1X1_1_LSL12, arm64asm.ADD},
		{ldarX0_X1, arm64asm.LDAR},
		{ldarW1_X1, arm64asm.LDAR},
		{ldpX0X1_SP_16, arm64asm.LDP},
		{ldrX0_X1_post8, arm64asm.LDR},
		{beqPlus12, arm64asm.B},
	} {
		var buf [4]byte
		binary.LittleEndian.PutUint32(buf[:], tc.insn)
		inst, err := arm64asm.Decode(buf[:])
		require.NoError(t, err)
		require.Equal(t, tc.want, inst.Op)
	}

	t.Run("ADRP_ADD_LDAR_X0", func(t *testing.T) {
		code := encodeARM64(adrpX1PagePlus1000, addX1X1_0x318, ldarX0_X1)
		matches := findMbucketsMatchesARM64(code, basePC)
		require.Equal(t, []mbucketsMatch{{pc: basePC + 8, target: 0x41318}}, matches)
	})

	t.Run("ADRP_LDAR_page_aligned", func(t *testing.T) {
		code := encodeARM64(adrpX1PagePlus1000, ldarX0_X1)
		matches := findMbucketsMatchesARM64(code, basePC)
		require.Equal(t, []mbucketsMatch{{pc: basePC + 4, target: 0x41000}}, matches)
	})

	t.Run("ignore_32bit_LDAR_W1", func(t *testing.T) {
		code := encodeARM64(adrpX1PagePlus1000, addX1X1_0x318, ldarW1_X1)
		require.Empty(t, findMbucketsMatchesARM64(code, basePC))
	})

	t.Run("ignore_LSL12_ADD", func(t *testing.T) {
		code := encodeARM64(adrpX1PagePlus1000, addX1X1_1_LSL12, ldarX0_X1)
		require.Empty(t, findMbucketsMatchesARM64(code, basePC))
	})

	t.Run("LDP_clobbers_second_dest_reg", func(t *testing.T) {
		code := encodeARM64(adrpX1PagePlus1000, addX1X1_0x318, ldpX0X1_SP_16, ldarX0_X1)
		require.Empty(t, findMbucketsMatchesARM64(code, basePC))
	})

	t.Run("post_index_writeback_clobbers_base_reg", func(t *testing.T) {
		code := encodeARM64(adrpX1PagePlus1000, addX1X1_0x318, ldrX0_X1_post8, ldarX0_X1)
		require.Empty(t, findMbucketsMatchesARM64(code, basePC))
	})

	t.Run("forward_branch_target_clears_state", func(t *testing.T) {
		// B.EQ .+12 targets LDAR X0, [X1] (basePC+12), skipping ADRP+ADD.
		code := encodeARM64(beqPlus12, adrpX1PagePlus1000, addX1X1_0x318, ldarX0_X1)
		require.Empty(t, findMbucketsMatchesARM64(code, basePC))
	})
}

func TestFindMbucketsMatchesAMD64(t *testing.T) {
	const basePC = uint64(0x400000)

	t.Run("positive_RIP_disp", func(t *testing.T) {
		// MOV RCX, [RIP+0x1234] (len=7)
		code := []byte{0x48, 0x8b, 0x0d, 0x34, 0x12, 0x00, 0x00}
		matches := findMbucketsMatchesAMD64(code, basePC)
		require.Equal(t, []mbucketsMatch{{pc: basePC, target: basePC + 7 + 0x1234}}, matches)
	})

	t.Run("negative_RIP_disp_sign_extended", func(t *testing.T) {
		// MOV RAX, [RIP-0x100] (disp32 = 0xffffff00, len=7)
		code := []byte{0x48, 0x8b, 0x05, 0x00, 0xff, 0xff, 0xff}
		matches := findMbucketsMatchesAMD64(code, basePC)
		require.Equal(t, []mbucketsMatch{{pc: basePC, target: basePC + 7 - 0x100}}, matches)
	})

	t.Run("endbr64_skipped", func(t *testing.T) {
		// endbr64 + MOV RCX, [RIP+0x1234]
		code := []byte{0xf3, 0x0f, 0x1e, 0xfa, 0x48, 0x8b, 0x0d, 0x34, 0x12, 0x00, 0x00}
		matches := findMbucketsMatchesAMD64(code, basePC)
		require.Equal(t, []mbucketsMatch{{pc: basePC + 4, target: basePC + 11 + 0x1234}}, matches)
	})

	t.Run("ignore_32bit_MOV_and_LEA", func(t *testing.T) {
		// MOV ECX, [RIP+0x1234] + LEA RDX, [RIP+0x1234]
		code := []byte{
			0x8b, 0x0d, 0x34, 0x12, 0x00, 0x00,
			0x48, 0x8d, 0x15, 0x34, 0x12, 0x00, 0x00,
		}
		require.Empty(t, findMbucketsMatchesAMD64(code, basePC))
	})

	t.Run("decode_error_stops_without_resync", func(t *testing.T) {
		// 0x0f 0x04 (invalid opcode) followed by MOV RCX, [RIP+0x1234]
		code := []byte{0x0f, 0x04, 0x48, 0x8b, 0x0d, 0x34, 0x12, 0x00, 0x00}
		require.Empty(t, findMbucketsMatchesAMD64(code, basePC))
	})
}

func TestIsWritableDataAddr(t *testing.T) {
	t.Run("sectioned_ELF_requires_SHT_NOBITS_SHF_WRITE", func(t *testing.T) {
		f := &pfelf.File{
			Sections: []pfelf.Section{
				{SectionHeader: elf.SectionHeader{Name: ".data", Type: elf.SHT_PROGBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addr: 0x400000, Size: 0x1000}},
				{SectionHeader: elf.SectionHeader{Name: ".got", Type: elf.SHT_PROGBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addr: 0x401000, Size: 0x1000}},
				{SectionHeader: elf.SectionHeader{Name: ".bss", Type: elf.SHT_NOBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addr: 0x402000, Size: 0x1000}},
				{SectionHeader: elf.SectionHeader{Name: ".noptrbss", Type: elf.SHT_NOBITS, Flags: elf.SHF_WRITE | elf.SHF_ALLOC, Addr: 0x403000, Size: 0x1000}},
			},
			Progs: []pfelf.Prog{
				{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Flags: elf.PF_R | elf.PF_W, Vaddr: 0x400000, Memsz: 0x10000}},
			},
		}
		require.False(t, isWritableDataAddr(f, 0x400100), ".data should be rejected")
		require.False(t, isWritableDataAddr(f, 0x401100), ".got should be rejected")
		require.True(t, isWritableDataAddr(f, 0x402100), ".bss should be accepted")
		require.True(t, isWritableDataAddr(f, 0x403100), ".noptrbss should be accepted")
	})

	t.Run("sectionless_ELF_rejects_PT_GNU_RELRO", func(t *testing.T) {
		f := &pfelf.File{
			Sections: []pfelf.Section{},
			Progs: []pfelf.Prog{
				{ProgHeader: elf.ProgHeader{Type: elf.PT_GNU_RELRO, Flags: elf.PF_R, Vaddr: 0x400000, Memsz: 0x2000}},
				{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Flags: elf.PF_R | elf.PF_W, Vaddr: 0x400000, Memsz: 0x10000}},
			},
		}
		require.False(t, isWritableDataAddr(f, 0x401000), "RELRO address should be rejected")
		require.True(t, isWritableDataAddr(f, 0x403000), "writable non-RELRO address should be accepted")
	})
}

func TestResolveMbucketsMatchesDisambiguation(t *testing.T) {
	// Open our own test executable to obtain a real pclntab for Symbolize disambiguation.
	execPath, err := os.Executable()
	require.NoError(t, err)
	f, err := pfelf.Open(execPath)
	require.NoError(t, err)
	defer f.Close()
	pcln, err := elfunwindinfo.NewGopclntab(f)
	require.NoError(t, err)
	defer pcln.Close()

	// Find two distinct writable BSS addresses in our own binary.
	require.NoError(t, f.LoadSections())
	var bssAddr1, bssAddr2 uint64
	for _, s := range f.Sections {
		if s.Type == elf.SHT_NOBITS && s.Flags&elf.SHF_WRITE != 0 && s.Size >= 16 {
			bssAddr1 = uint64(s.Addr)
			bssAddr2 = uint64(s.Addr) + 8
			break
		}
	}
	require.NotZero(t, bssAddr1)

	// Find one PC attributed to runtime/mprof.go (or atomic/types.go) inside runtime.mProf_FlushLocked,
	// and one PC outside runtime (e.g., main/test package).
	flushSym, err := pcln.LookupSymbol(libpf.SymbolName("runtime.mProf_FlushLocked"))
	require.NoError(t, err)
	var mprofPC uint64
	for off := uint64(0); off < uint64(flushSym.Size); off += 4 {
		pc := uint64(flushSym.Address) + off
		sf, _, _ := pcln.Symbolize(uintptr(pc))
		if sf != "" && (filepath.Base(sf) == "types.go" || filepath.Base(sf) == "mprof.go") {
			mprofPC = pc
			break
		}
	}
	require.NotZero(t, mprofPC)

	otherSym, err := pcln.LookupSymbol(libpf.SymbolName("go.opentelemetry.io/ebpf-profiler/interpreter/go.TestResolveMbucketsMatchesDisambiguation"))
	require.NoError(t, err)
	otherPC := uint64(otherSym.Address)

	// Two distinct targets: one in mprof/atomic, one outside -> Symbolize disambiguates to bssAddr1.
	got := resolveMbucketsMatches(f, pcln, "runtime.mProf_FlushLocked", []mbucketsMatch{
		{pc: mprofPC, target: bssAddr1},
		{pc: otherPC, target: bssAddr2},
	})
	require.Equal(t, bssAddr1, got)

	// Two distinct targets both in mprof/atomic -> still ambiguous -> fail closed (0).
	got = resolveMbucketsMatches(f, pcln, "runtime.mProf_FlushLocked", []mbucketsMatch{
		{pc: mprofPC, target: bssAddr1},
		{pc: mprofPC, target: bssAddr2},
	})
	require.Zero(t, got)
}

func TestResolveMbucketsMatchesFailClosed(t *testing.T) {
	f := &pfelf.File{
		Sections: []pfelf.Section{},
		Progs: []pfelf.Prog{
			{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Flags: elf.PF_R | elf.PF_W, Vaddr: 0x400000, Memsz: 0x10000}},
		},
	}

	// Single valid match -> returns target
	addr, ok := uniqueValidTarget(f, []mbucketsMatch{{pc: 0x1000, target: 0x401000}})
	require.True(t, ok)
	require.Equal(t, uint64(0x401000), addr)

	// Duplicate matches to same target -> unambiguous
	addr, ok = uniqueValidTarget(f, []mbucketsMatch{
		{pc: 0x1000, target: 0x401000},
		{pc: 0x1020, target: 0x401000},
	})
	require.True(t, ok)
	require.Equal(t, uint64(0x401000), addr)

	// Multiple distinct valid targets -> fail closed
	addr, ok = uniqueValidTarget(f, []mbucketsMatch{
		{pc: 0x1000, target: 0x401000},
		{pc: 0x1020, target: 0x402000},
	})
	require.False(t, ok)
	require.Zero(t, addr)

	// Out-of-range (non-writable) target -> rejected
	addr, ok = uniqueValidTarget(f, []mbucketsMatch{{pc: 0x1000, target: 0x200000}})
	require.False(t, ok)
	require.Zero(t, addr)
}
