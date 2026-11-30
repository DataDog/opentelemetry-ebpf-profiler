// sigbusrepro symbolizes Go PCs through the production loader and instance, pauses
// so the backing file can be broken, then symbolizes again.
package main

import (
	"debug/elf"
	"debug/gosym"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"time"
	"unsafe"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	golang "go.opentelemetry.io/ebpf-profiler/interpreter/go"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
)

type nopEbpf struct{ interpreter.EbpfHandler }

func (nopEbpf) UpdateProcData(libpf.InterpreterType, libpf.PID, unsafe.Pointer) error {
	return nil
}

func (nopEbpf) DeleteProcData(libpf.InterpreterType, libpf.PID) error { return nil }

func goPCs(path string, n int, seed int64) []uint64 {
	ef, err := elf.Open(path)
	if err != nil {
		panic(err)
	}
	defer ef.Close()
	data, err := ef.Section(".gopclntab").Data()
	if err != nil {
		panic(err)
	}
	tab, err := gosym.NewTable(nil, gosym.NewLineTable(data, ef.Section(".text").Addr))
	if err != nil {
		panic(err)
	}
	rnd := rand.New(rand.NewSource(seed))
	pcs := make([]uint64, n)
	for i := range pcs {
		f := tab.Funcs[rnd.Intn(len(tab.Funcs))]
		pcs[i] = f.Entry + uint64(rnd.Int63n(int64(max(f.End-f.Entry, 1))))
	}
	return pcs
}

func main() {
	path := flag.String("file", "", "Go ELF file")
	n := flag.Int("n", 2000, "PCs per phase")
	every := flag.Int("release-every", 1, "ReleaseResources every N symbolizations (0: never)")
	readyPath := flag.String("ready", "", "file created when phase 1 is done")
	goPath := flag.String("wait", "", "file to wait for before phase 2")
	newPCs := flag.Bool("new-pcs", false, "phase 2 uses PCs not seen in phase 1")
	flag.Parse()

	pcs1 := goPCs(*path, *n, 1)
	pcs2 := pcs1
	if *newPCs {
		pcs2 = goPCs(*path, *n, 2)
	}

	fileID, _ := host.FileIDFromBytes([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	ref := pfelf.NewReference(*path, os.DirFS("/"))
	d, err := golang.GetLoader(golang.Config{}).Load(nil, interpreter.NewLoaderInfo(fileID, ref, nil))
	ref.Close()
	if err != nil || d == nil {
		fmt.Println("load:", err)
		os.Exit(1)
	}
	inst, err := d.Attach(nopEbpf{}, 1, 0, remotememory.RemoteMemory{})
	if err != nil {
		panic(err)
	}
	release := func() {
		if r, ok := inst.(interface{ ReleaseResources() error }); ok {
			_ = r.ReleaseResources()
		}
	}

	phase := func(name string, pcs []uint64) {
		fails := 0
		var sample string
		for i, pc := range pcs {
			ef := libpf.NewEbpfFrame(libpf.NativeFrame, 0, 2, pc)
			ef[1] = uint64(fileID)
			frames := libpf.Frames{}
			if err := inst.Symbolize(ef, &frames, libpf.FrameMapping{}); err != nil {
				fails++
			} else if sample == "" {
				sample = frames[0].Value().FunctionName.String()
			}
			if *every > 0 && (i+1)%*every == 0 {
				release()
			}
		}
		fmt.Printf("%s: %d PCs, %d failed, e.g. %s\n", name, len(pcs), fails, sample)
	}

	phase("phase 1", pcs1)
	if *readyPath != "" {
		_ = os.WriteFile(*readyPath, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o644)
	}
	if *goPath != "" {
		for {
			if _, err := os.Stat(*goPath); err == nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	phase("phase 2", pcs2)
}
