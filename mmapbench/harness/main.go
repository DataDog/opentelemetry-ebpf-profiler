// mmapbench measures ELF parsing and Go symbolization cost, memory and I/O.
package main

import (
	"debug/elf"
	"debug/gosym"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"go.opentelemetry.io/ebpf-profiler/host"
	"go.opentelemetry.io/ebpf-profiler/interpreter"
	golang "go.opentelemetry.io/ebpf-profiler/interpreter/go"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	"go.opentelemetry.io/ebpf-profiler/remotememory"
)

type nopEbpf struct{ interpreter.EbpfHandler }

func (nopEbpf) UpdateProcData(libpf.InterpreterType, libpf.PID, unsafe.Pointer) error {
	return nil
}

func (nopEbpf) DeleteProcData(libpf.InterpreterType, libpf.PID) error { return nil }

// statusKB returns RssAnon and RssFile in KiB.
func statusKB() (anon, file int64) {
	data, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseInt(f[1], 10, 64)
		switch f[0] {
		case "RssAnon:":
			anon = v
		case "RssFile:":
			file = v
		}
	}
	return
}

func ioStats() (syscr, rchar int64) {
	data, _ := os.ReadFile("/proc/self/io")
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseInt(f[1], 10, 64)
		switch f[0] {
		case "syscr:":
			syscr = v
		case "rchar:":
			rchar = v
		}
	}
	return
}

type sampler struct {
	mu                   sync.Mutex
	maxAnon, maxFile     int64
	stop                 chan struct{}
	done                 chan struct{}
}

func startSampler() *sampler {
	s := &sampler{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		t := time.NewTicker(2 * time.Millisecond)
		defer t.Stop()
		for {
			a, f := statusKB()
			s.mu.Lock()
			s.maxAnon = max(s.maxAnon, a)
			s.maxFile = max(s.maxFile, f)
			s.mu.Unlock()
			select {
			case <-s.stop:
				return
			case <-t.C:
			}
		}
	}()
	return s
}

func (s *sampler) reset() {
	a, f := statusKB()
	s.mu.Lock()
	s.maxAnon, s.maxFile = a, f
	s.mu.Unlock()
}

func (s *sampler) peaks() (int64, int64) {
	a, f := statusKB()
	s.mu.Lock()
	defer s.mu.Unlock()
	return max(s.maxAnon, a), max(s.maxFile, f)
}

// residentPct returns the percentage of the file pages in the page cache.
func residentPct(path string) float64 {
	f, err := os.Open(path)
	if err != nil {
		return -1
	}
	defer f.Close()
	fi, _ := f.Stat()
	size := int(fi.Size())
	data, err := unix.Mmap(int(f.Fd()), 0, size, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		return -1
	}
	defer unix.Munmap(data)
	pg := os.Getpagesize()
	vec := make([]byte, (size+pg-1)/pg)
	if _, _, e := unix.Syscall(unix.SYS_MINCORE, uintptr(unsafe.Pointer(&data[0])),
		uintptr(size), uintptr(unsafe.Pointer(&vec[0]))); e != 0 {
		return -1
	}
	n := 0
	for _, v := range vec {
		n += int(v & 1)
	}
	return 100 * float64(n) / float64(len(vec))
}

func evict(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	_ = unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED)
}

type phase struct {
	WallMs     float64 `json:"wall_ms"`
	UserMs     float64 `json:"user_ms"`
	SysMs      float64 `json:"sys_ms"`
	MinFlt     int64   `json:"minflt"`
	MajFlt     int64   `json:"majflt"`
	Syscr      int64   `json:"read_syscalls"`
	RcharKB    int64   `json:"rchar_kb"`
	AllocKB    int64   `json:"alloc_kb"`
	Mallocs    int64   `json:"mallocs"`
	PeakAnonKB int64   `json:"peak_rss_anon_kb"`
	PeakFileKB int64   `json:"peak_rss_file_kb"`
	EndFileKB  int64   `json:"end_rss_file_kb"`
	HeapInuseKB int64  `json:"heap_inuse_kb"`
}

type snap struct {
	t       time.Time
	ru      syscall.Rusage
	syscr   int64
	rchar   int64
	alloc   uint64
	mallocs uint64
}

func take() snap {
	var s snap
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	s.alloc, s.mallocs = ms.TotalAlloc, ms.Mallocs
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &s.ru)
	s.syscr, s.rchar = ioStats()
	s.t = time.Now()
	return s
}

func tv(t syscall.Timeval) float64 { return float64(t.Sec)*1e3 + float64(t.Usec)/1e3 }

func diff(a, b snap, smp *sampler) phase {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	pa, pf := smp.peaks()
	_, ef := statusKB()
	return phase{
		WallMs:      float64(b.t.Sub(a.t).Microseconds()) / 1e3,
		UserMs:      tv(b.ru.Utime) - tv(a.ru.Utime),
		SysMs:       tv(b.ru.Stime) - tv(a.ru.Stime),
		MinFlt:      b.ru.Minflt - a.ru.Minflt,
		MajFlt:      b.ru.Majflt - a.ru.Majflt,
		Syscr:       b.syscr - a.syscr,
		RcharKB:     (b.rchar - a.rchar) / 1024,
		AllocKB:     int64(b.alloc-a.alloc) / 1024,
		Mallocs:     int64(b.mallocs - a.mallocs),
		PeakAnonKB:  pa,
		PeakFileKB:  pf,
		EndFileKB:   ef,
		HeapInuseKB: int64(ms.HeapInuse) / 1024,
	}
}

// goPCs returns n PCs inside Go functions, drawn from nfuncs random functions
// (0 means all functions).
func goPCs(path string, n, nfuncs int) ([]uint64, error) {
	ef, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer ef.Close()
	sec := ef.Section(".gopclntab")
	text := ef.Section(".text")
	if sec == nil || text == nil {
		return nil, fmt.Errorf("no .gopclntab/.text")
	}
	data, err := sec.Data()
	if err != nil {
		return nil, err
	}
	tab, err := gosym.NewTable(nil, gosym.NewLineTable(data, text.Addr))
	if err != nil {
		return nil, err
	}
	funcs := tab.Funcs
	if len(funcs) == 0 {
		return nil, fmt.Errorf("no funcs")
	}
	rnd := rand.New(rand.NewSource(42))
	if nfuncs > 0 && nfuncs < len(funcs) {
		rnd.Shuffle(len(funcs), func(i, j int) { funcs[i], funcs[j] = funcs[j], funcs[i] })
		funcs = funcs[:nfuncs]
	}
	pcs := make([]uint64, n)
	for i := range pcs {
		f := funcs[rnd.Intn(len(funcs))]
		sz := f.End - f.Entry
		if sz == 0 {
			sz = 1
		}
		pcs[i] = f.Entry + uint64(rnd.Int63n(int64(sz)))
	}
	return pcs, nil
}

func releaseResources(inst interpreter.Instance) {
	if r, ok := inst.(interface{ ReleaseResources() error }); ok {
		_ = r.ReleaseResources()
	}
}

func main() {
	mode := flag.String("mode", "extract", "extract|symbolize")
	path := flag.String("file", "", "ELF file")
	cold := flag.Bool("cold", false, "evict the file from the page cache first")
	n := flag.Int("n", 200000, "symbolizations")
	nfuncs := flag.Int("funcs", 0, "restrict PCs to this many functions (0: all)")
	every := flag.Int("release-every", 8, "call ReleaseResources every N symbolizations (0: never)")
	tree := flag.String("tree", "", "label")
	flag.Parse()

	out := map[string]any{"tree": *tree, "mode": *mode, "file": *path, "cold": *cold}
	var pcs []uint64
	if *mode == "symbolize" {
		var err error
		if pcs, err = goPCs(*path, *n, *nfuncs); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		out["n"], out["funcs"], out["release_every"] = *n, *nfuncs, *every
	}
	runtime.GC()
	if *cold {
		evict(*path)
	}
	out["resident_pct_before"] = residentPct(*path)

	smp := startSampler()
	defer close(smp.stop)
	smp.reset()
	name := strings.TrimPrefix(*path, "/")

	switch *mode {
	case "extract":
		a := take()
		_, err := elfunwindinfo.Extract(os.DirFS("/"), name)
		b := take()
		if err != nil {
			out["error"] = err.Error()
		}
		out["extract"] = diff(a, b, smp)
	case "symbolize":
		fileID, _ := host.FileIDFromBytes([]byte{1, 2, 3, 4, 5, 6, 7, 8})
		a := take()
		ref := pfelf.NewReference(*path, os.DirFS("/"))
		d, err := golang.GetLoader(golang.Config{}).Load(nil, interpreter.NewLoaderInfo(fileID, ref, nil))
		ref.Close()
		b := take()
		if err != nil || d == nil {
			fmt.Fprintln(os.Stderr, "load:", err)
			os.Exit(1)
		}
		out["load"] = diff(a, b, smp)
		inst, err := d.Attach(nopEbpf{}, 1, 0, remotememory.RemoteMemory{})
		if err != nil {
			fmt.Fprintln(os.Stderr, "attach:", err)
			os.Exit(1)
		}
		// Mirror the processmanager: the loader result is followed by traces.
		releaseResources(inst)
		smp.reset()
		fails := 0
		a = take()
		for i, pc := range pcs {
			ef := libpf.NewEbpfFrame(libpf.NativeFrame, 0, 2, pc)
			ef[1] = uint64(fileID)
			frames := libpf.Frames{}
			if err := inst.Symbolize(ef, &frames, libpf.FrameMapping{}); err != nil {
				fails++
			}
			if *every > 0 && (i+1)%*every == 0 {
				releaseResources(inst)
			}
		}
		b = take()
		p := diff(a, b, smp)
		out["symbolize"] = p
		out["ns_per_symbolize"] = p.WallMs * 1e6 / float64(len(pcs))
		out["fails"] = fails
		_ = inst.Detach(nopEbpf{}, 1)
		d.Unload(nil)
	}
	enc := json.NewEncoder(os.Stdout)
	_ = enc.Encode(out)
}
