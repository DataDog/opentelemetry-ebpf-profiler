// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package golang

import (
	"debug/elf"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	"go.opentelemetry.io/ebpf-profiler/process"
)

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
					// Note: -ldflags=-s -w changes section layout slightly vs unstripped,
					// so verify exact match when using `strip --strip-unneeded` on host arch,
					// and verify writable BSS/data address here.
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
	execPath, err := os.Executable()
	require.NoError(t, err)

	libpfPID := libpf.PID(os.Getpid())
	pid := process.New(libpfPID, libpfPID)
	elfRef := pfelf.NewReference(execPath, pid)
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
		if symDisabled {
			require.Nil(t, gd.pclntab)
		} else {
			require.NotNil(t, gd.pclntab)
		}
		gd.Unload(nil)
	}
}

func TestResolveMbucketsMatchesFailClosed(t *testing.T) {
	f := &pfelf.File{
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
