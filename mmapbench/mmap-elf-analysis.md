# `mmap` of ELF Files in the eBPF Profiler: OOM, `SIGBUS`, and the Cost of Removing It

**Context:** Upstream wants to stop memory-mapping ELF files ([#1577](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/issues/1577)).
PoC: [#2052](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/pull/2052); implementation PRs: [#2067](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/pull/2067) (merged 2026-11-24) and [#2154](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/pull/2154) (open).
Stated reasons: RSS growth leading to OOM kills, `SIGBUS` ([#1316](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/issues/1316)), and TOCTOU.

**Environment:** Code examined: upstream `main` @ `36fadc88`. Kernel source: v6.12 unless noted.
Experiments: Lima VM (Apple Virtualization), arm64, Linux 6.8.0 (Ubuntu), cgroup v2.

---

## TL;DR

1. **OOM:** `mmap` does not trigger kernel OOM kills on its own — container or host, cgroup v1 or v2. Page cache is charged identically for `pread` and `mmap` faults, and clean file pages are reclaimable. `mmap` inflates **`RssFile`** (`VmRSS`), which affects RSS-based watchdogs and OOM *victim selection*, not when a cgroup OOM triggers. Go symbolization is the only long-lived mapping, and #799 (`MADV_DONTNEED`) already bounds it. Beyond ~0.2% page-table overhead, `mmap` never triggers a cgroup OOM that `pread` would not; two cases change the outcome rather than the trigger: victim selection in a multi-process cgroup (Appendix A, V5) and Go heap aborts under `ulimit -v` / `LimitAS=` (Appendix A, V11). Conversely, a naive `pread` design that copies whole sections into the Go heap *does* increase OOM risk.
2. **`SIGBUS`:** Occurs only when a fault cannot be served — offset beyond current file size (truncation) or a failed page read (I/O error). Reproduced on `main` with the exact #1316 stack both ways, and end-to-end with the eBPF profiler: an unprivileged user running two copies of a Go binary and overwriting the first after it exits crashes the root profiler deterministically. `MADV_DONTNEED` is not a cause and removing it does not prevent `SIGBUS` (the AI analysis posted in #1316 is wrong). The no-`mmap` trees do not crash.
3. **Complexity:** The zero-copy `ViewAt`/`PinAt`/`StableViewer` layer in #2067 (~+915 non-test net LOC across #2067 + #2052) buys no measurable production performance; cost is dominated by syscalls and access patterns, not copies. A plain `io.ReaderAt` design with small page caches and a sparse function index ([`nsavoire/pfelf-pread`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/pfelf-pread), +87 non-test net LOC, deleting `internal/mmap`) reaches parity after two straightforward fixes.

---

## 1. Memory Accounting and OOM

### Summary by environment

| Environment / Enforcer | Does `mmap` cause OOM kills where `pread` wouldn't? | Why |
|---|---|---|
| **Single-process container** (cgroup v1 `memory.limit_in_bytes` or v2 `memory.max`) | **No** (barring ~0.2% `pgtables`) | Clean `PROT_READ \| MAP_SHARED` file pages are reclaimable before OOM (Appendix A, V4). Cold page-cache charge (`file`) is identical for `mmap` and `pread`. |
| **Multi-process container / shared cgroup** (without `memory.oom.group=1`) | **Yes — victim selection** | `oom_badness()` includes `RssFile`. Pages charged to profiled apps stay mapped during the profiler cgroup's reclaim and inflate the profiler's score, getting it killed instead of the leaking process (Appendix A, V5). |
| **Host (global) OOM** (profiler as host service) | **Possible — victim selection** | Global reclaim strips most cold mapped pages before OOM fires, but any remaining `RssFile` still counts equally with `RssAnon` in `oom_badness()`. |
| **Kubernetes node-pressure eviction** (`working_set_bytes`) | **No difference** | Uses `memory.current - inactive_file` (v2) / `usage_in_bytes - total_inactive_file` (v1), not RSS. One-shot reads stay inactive and repeated profiler-owned reads can become active for both `mmap` and `pread`. |
| **Userspace RSS watchdogs / alerts / `earlyoom`** | **Yes — directly** | Enforces caps on `/proc/<pid>/status` `VmRSS` or `/proc/<pid>/oom_score`, both of which include `RssFile` (even for pages charged to other cgroups). |
| **Address-space limit** (`ulimit -v`, systemd `LimitAS=`) | **Yes — Go runtime abort** | File mappings consume virtual address space, causing Go heap growth to fail with `fatal error: out of memory` (Appendix A, V11). |

**cgroup v1 vs. v2:** Both share the same page-cache charging and reclaim paths. v1 differs in metric names (`cache`, `mapped_file`, `rss` = anon only) and lacks v2's `memory.oom.group=1` (enabled by default in Kubernetes ≥ 1.28, killing the whole container regardless of scores; opt out since 1.32 via `singleProcessOOMKill`, [kubernetes#117793](https://github.com/kubernetes/kubernetes/pull/117793), [kubernetes#126096](https://github.com/kubernetes/kubernetes/pull/126096); Docker does not set it).

### How Linux accounts ELF pages (`mmap` vs. `pread`)

- **First-touch page-cache charging:** Both `read()`/`pread()` and `mmap` faults charge a newly loaded page to the faulting task's memcg via the exact same path: `__filemap_add_folio` → `mem_cgroup_charge(folio, NULL, gfp)` (`mm/filemap.c:967`). The charge never moves across cgroups (Appendix A, V1–V2).
  - Pages already cached by the profiled app cost the profiler's cgroup **nothing** — `mmap` only adds them to the profiler's `RssFile` (and `file_mapped` on the *owner's* cgroup, not the mapper's).
  - Pages the profiler touches first stay charged to the profiler's cgroup even after `munmap`/`close`, until evicted or deleted — **identically for `pread` and `mmap`**.
  - In practice, the profiler is usually the first toucher of what it reads: `.symtab`/`.strtab` are never loaded by the app, `.eh_frame` is only read on C++ exceptions, and the Go runtime only touches the `.gopclntab` entries of functions on its stacks while the profiler walks every function entry and stack-delta table. Removing `mmap` does not change `memory.current` for any of these.
- **Reclaimability:** Clean file pages (mapped or unmapped) are reclaimable. Mapped `PROT_READ` pages get a second chance in `folio_check_references` (`mm/vmscan.c:858`) before activation (only `VM_EXEC` pages activate on first use, and the profiler maps `PROT_READ`). Reclaim is slightly more work (rmap + unmap) but succeeds before OOM. Page faults that fail allocation return `VM_FAULT_OOM` (`mm/filemap.c:3360`) — the same OOM path as `read()`, never `SIGBUS`.
- **Fault-around amplifies `RssFile`:** Each read fault maps up to 16 neighboring cached pages (64 KiB) even with `MADV_RANDOM` (`should_fault_around`, `mm/memory.c:5264`), so `RssFile` can exceed the bytes the profiler actually read.

**Measurement ([`mmapbench/sigbus/cgacct.c`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/sigbus/cgacct.c), Linux 6.8 cgroup v2):** 256 MiB file evicted with `POSIX_FADV_DONTNEED` before each test; deltas in MiB:

| Step | `memory.current` | `file` | `file_mapped` | `anon` | `RssFile` |
|---|---:|---:|---:|---:|---:|
| `pread` 256 MiB (cold) | +256 | +256 | 0 | 0 | 0 |
| `mmap` + touch 256 MiB (cold) | +256 | +256 | +256 | 0 | +256 |
| Second touch pass (`mmap`) | 0 | 0 | 0 | 0 | 0 |
| `MADV_DONTNEED` | 0 | 0 | -256 | 0 | -256 |
| `munmap` | 0 | 0 | 0 | 0 | 0 |
| `unlink` (drops page cache) | -256 | -256 | 0 | 0 | 0 |

`pread` and `mmap` charge the cgroup identically; `MADV_DONTNEED` drops `RssFile`/`file_mapped`, not `memory.current`.

### Reclaim, victim selection, and edge cases

- **Why profiler-charged pages still don't OOM:** When the profiler's cgroup hits its limit, reclaim ignores references from processes in other cgroups (`invalid_folio_referenced_vma`, `mm/rmap.c:958`, Appendix A, V3). Pages only the app uses look cold and are evicted first (the app then major-faults and absorbs the charge). The profiler's own mapping never prevents eviction (`PROT_READ | MAP_SHARED`, no `mlock`/`MAP_LOCKED`/`MAP_POPULATE`; Appendix A, V6).
- **OOM victim scoring (`oom_badness`, `mm/oom_kill.c:231-237`):**
  ```text
  points = RssAnon + RssFile + RssShmem + swap + page tables
         + oom_score_adj * totalpages / 1000
  ```
  `RssFile` weighs the same as `RssAnon`, even though killing the profiler only frees its anon memory (shared file pages remain in page cache).
  - **Host OOM:** Candidates are all processes (`for_each_process`, `:375`). Global reclaim strips most cold file pages before OOM fires, so with per-trace `MADV_DONTNEED` the profiler's `RssFile` is small — main exposure is a host service with default `oom_score_adj = 0`.
  - **Cgroup OOM:** Candidates are tasks in the hitting cgroup (`mem_cgroup_scan_tasks`, `:370`). Single-process container (or k8s `memory.oom.group=1`): score is irrelevant. Multi-process container: cgroup reclaim only scans pages charged to that cgroup, so pages owned by profiled apps stay mapped and inflate the profiler's score (Appendix A, V5). On k8s node-level OOM (`kubepods`), QoS `oom_score_adj` dominates (Guaranteed -997, BestEffort 1000, Burstable ~`1000 - 1000 * request / capacity`).
  - **Userspace killers:** `earlyoom` reads `/proc/<pid>/oom_score` before kernel reclaim strips mapped pages; `systemd-oomd` uses cgroup PSI + usage, not RSS.
- **Cases where ELF pages escape eviction** (none caused by the profiler; all apply equally to `pread`, though with `mmap` they also stay in `RssFile`):
  1. Another process `mlock`s the pages (`mlockall`/`MAP_LOCKED`, e.g., Elasticsearch `memory_lock` — covers `.text`, `.eh_frame`, `.gopclntab`, not `.symtab`; if first-touched by the profiler, both `pread` and `mmap` can OOM the profiler's cgroup, Appendix A, V7).
  2. `tmpfs`/`memfd`/`shm` without swap (`RssShmem`), or `ramfs` (marked unevictable, `fs/ramfs/inode.c:67`).
  3. cgroup v2 `memory.min` / `memory.low` on the owning cgroup (`mm/vmscan.c:5894-5900`, e.g. systemd `MemoryMin=` or k8s MemoryQoS; Appendix A, V12).
  4. Long-term page pins (RDMA/vfio/`io_uring` — theoretical for ELFs) or dirty pages during an in-place rewrite (must write back first).
  *(Delaying but not preventing eviction: recent reference bit, `VM_EXEC` active-list protection `mm/vmscan.c:2097` for `.text`/`.eh_frame` in executable segments, or contended rmap locks.)*
- **`mmap`-only non-reclaimable memory & non-OOM failures:**
  1. **Page tables (`pgtables`):** Charged to memcg (`GFP_PGTABLE_USER` includes `__GFP_ACCOUNT`, `include/asm-generic/pgalloc.h:8`), freed only on `munmap` (not reclaim or `MADV_DONTNEED` on 6.12; Appendix A, V8). ~4 KiB per 2 MiB of touched mapping (~0.2%): ≤44 KiB for a 21 MB `.gopclntab`, and at most ~240 KiB for a fully touched 123 MB `libLLVM` mapping (much less for the sparse pages a parse actually touches).
  2. **VMA structs:** ~200 B per mapping.
  3. **Holes in `tmpfs`/`memfd`:** A `mmap` read fault allocates and keeps a new zeroed page (`shmem_fault` uses `SGP_CACHE`) where `read()` allocates nothing (Appendix A, V9). Theoretical for ELF files.
  4. **`ulimit -v` / `LimitAS=`:** Mappings eat VA space and can make Go's heap allocator abort (Appendix A, V11). Strict overcommit is unaffected (`PROT_READ | MAP_SHARED` is not commit-charged, `mm/mmap.c:593`; Appendix A, V10).
  5. **Reverse risk with `pread`:** Copying whole sections into the Go heap (`Data()` fallback) adds unreclaimable `RssAnon` (21 MB for a `.gopclntab`). Streaming/bounded caches avoid this — all four benchmarked trees show identical peak `RssAnon`.

### Field evidence

- No upstream issue shows a kernel OOM caused by `mmap`. #798 asserted the risk without data (fabled replied that mapped files typically increase shared memory, not commit RSS).
- [#1891](https://github.com/open-telemetry/opentelemetry-ebpf-profiler/issues/1891) is a real cgroup OOM (2 GiB `MemoryMax`, 64 MiB Go heap), attributed to BPF maps (kernel memory charged to memcg since Linux 5.11), not `mmap`.

### Is Go symbolization the culprit?

**Yes — `Gopclntab` is the only long-lived `mmap` in the codebase.** It is the sole caller of `pfelf.File.Take()`; every other `pfelf.File` closes at the end of `newFrameMapping`. `goData` keeps the mapping while any process runs the binary, plus `ExecutableUnloadDelay` (5 min, `times/times.go:109`) after the last process exits.

Measured on `docker-buildx` (63 MB binary, 21 MB `.gopclntab`, stripped; harness baseline `RssFile` ≈ 5.7 MB):

| Situation | Peak `RssFile` above baseline |
|---|---|
| Load: `NewGopclntab` + TLS `LookupSymbol` walk (`mmap` trees) | +14.7 MB (kept until next `ReleaseResources`) |
| 200k symbolizations, no `MADV_DONTNEED` (pre-#799 behavior) | +20.2 MB (whole `.gopclntab`), per binary, forever |
| 200k symbolizations, `MADV_DONTNEED` every 8 calls (current) | +3 MB |
| Stack-delta extraction (transient, released at `Close`) | +9 to +12 MB (`buildx` `.gopclntab`), +5 to +10 MB (`libLLVM`) |

- Before #799, Go symbolization accumulated up to the sum of every tracked Go binary's `.gopclntab` in `RssFile`. Today `ReleaseResources` calls `MADV_DONTNEED` on the entire mapping after every trace (`processmanager/manager.go:423`), capping RSS at the cost of refaulting 5–9 pages per symbolization (see §3).
- **`Prog`/`Section` vs. `.eh_frame`:** Both before and after #2067, `Prog`/`Section` reads (`Data()`, `VirtualMemory()`) go through the mapping (`getReader`, `libpf/pfelf/file.go:494` in `pre`, `:600` in `main`), while `.eh_frame` walks read through `ef.Underlying()` (`os.File` in `pre`, `readatbuf` in `main`) — never `mmap`.
- **Source of transient `RssFile` on native binaries:** `isSignalTrampoline` (`elfehframe.go:833`) reads 8 bytes of `.text` via `VirtualMemory` for every FDE matching the sigreturn length: 2,900 FDEs across 1,239 distinct `.text` pages in `libLLVM`, and 1,593 FDEs across 402 pages in `cc1plus` (matching cold major faults: 1,235–1,237 and 398–402). Before #2067, section/symbol string tables also used `Section.Data()` (`mmap`); #2067 moved them to `readatbuf`, *lowering* transient `RssFile` (`libLLVM` 15.4 → 10.4 MB, `cc1plus` 8.3 → 7.1 MB, `buildx` 17.9 → 14.4 MB).
- **If only Go symbolization stopped using `mmap`:** All long-lived `RssFile` disappears. Only transient extraction spikes remain (bounded to files currently being parsed).

---

## 2. `SIGBUS` and TOCTOU

Verified at three levels: raw C `mmap` probes (`T1–T7`), in-process Go symbolizer (`R1–R2`), and full eBPF profiler end-to-end (`E2E`).

### Kernel conditions and role of `MADV_DONTNEED`

`filemap_fault` returns `VM_FAULT_SIGBUS` → `SIGBUS` with `si_code = BUS_ADRERR (2)` (`arch/x86/mm/fault.c:948`, matching #1316's `code=0x2`) in exactly two cases:
1. **Truncation beyond accessed page:** `index >= DIV_ROUND_UP(i_size, PAGE_SIZE)` (`mm/filemap.c:3315`, `:3421`). `truncate_pagecache` → `unmap_mapping_range` (`mm/truncate.c:726`) unmaps truncated pages from **every** mapping, even if resident and hot.
2. **I/O error on major fault:** `->read_folio` fails (`mm/filemap.c:3444`) — `EIO`/`ESTALE` from disk, NFS, FUSE, lazy-pull snapshotters (stargz, SOCI, Nydus), or detached block devices.

*(Hardware memory poison yields `BUS_MCEERR_AR (4)`. Ordinary `unlink()` and atomic `rename()` keep the inode alive and never fault.)*

**Why `MADV_DONTNEED` is not the cause (and why #1316's AI analysis is wrong):**
- `MADV_DONTNEED` on a file mapping only zaps PTEs (`madvise_dontneed_single_vma` → `zap_page_range_single`, `mm/madvise.c:846`). Pages stay in the page cache; the next read simply takes a minor fault and succeeds.
- In #1316, the AI analysis blamed a race between `Symbolize` and `ReleaseResources`. In both v0.0.202610 (`internal/controller/controller.go:179`) and `main` (`collector/receiver_linux.go:206`), traces are processed by a **single goroutine**, so those calls are sequential — and a use-after-`munmap` race would be `SIGSEGV (SEGV_MAPERR)`, not `SIGBUS`.
- **Without `MADV_DONTNEED`, `SIGBUS` still occurs** on truncation (which unmaps PTEs itself) and on I/O errors after kernel memory reclaim (which unmaps and evicts mapped pages anyway). `MADV_DONTNEED` only widens exposure to explicit cache invalidation (`fadvise(DONTNEED)`/`drop_caches`, which skip mapped pages) and clears accessed bits so profiler-only pages look colder.

**Realistic production triggers:**
- **Two copies of the same Go binary (deterministic unprivileged DoS, see E2E below):** `execinfomanager` deduplicates `goData` and its `mmap` by `FileID` (`processmanager/execinfomanager/manager.go:124`). A second copy (identical content, different inode) symbolizes through the first copy's mapping. Once the first process exits, `ETXTBSY` is lifted; overwriting the first copy in place (`cp` / `O_TRUNC`) makes the next symbolization for the second process crash the profiler with `SIGBUS`.
- **Single Go binary after exit:** Running executables are `ETXTBSY`-locked (except Linux 6.11 and early 6.12.y; the revert is present in 6.12.10 and 6.13). During the 5-minute `ExecutableUnloadDelay` after exit, an in-place `cp new old` deploy can `SIGBUS` stale queued traces (atomic `rename` deploys are safe).
- **Shared libraries:** Not protected by `ETXTBSY` (an in-place overwrite also crashes the app).
- **I/O errors on profiler-only pages:** `.gopclntab`, `.text` probed by `VirtualMemory`, and other `Prog`/`Section` reads on NFS/FUSE/lazy-pull filesystems — the app survives because it never faults those pages, while the profiler crashes with `SIGBUS` (`pread` returns `EIO` instead).

### Level 1: Raw C probes ([`mmapbench/sigbus/sigbus.c`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/sigbus/sigbus.c), Linux 6.8)

```text
T1 MADV_DONTNEED then access
  after MADV_DONTNEED                              off= 524288 -> ok (byte=0xaa)
T2 page cache eviction then access
  after DONTNEED + FADV_DONTNEED (re-read)         off= 524288 -> ok (byte=0xaa)
T3 truncate to 64 KiB while mapped, pages resident and mapped
  inside new EOF                                   off=  32768 -> ok (byte=0xaa)
  beyond new EOF (was resident+mapped)             off= 524288 -> SIGBUS si_code=2 (BUS_ADRERR)
  last page of the old mapping                     off=1048575 -> SIGBUS si_code=2 (BUS_ADRERR)
T4 file grows back to 1 MiB (sparse)
  previously faulting offset                       off= 524288 -> ok (byte=0x00)
T5 replace via rename
  old mapping after rename                         off= 524288 -> ok (byte=0xaa)
T6 rewrite in place (cp-like: O_TRUNC then write)
  between O_TRUNC and write                        off= 524288 -> SIGBUS si_code=2 (BUS_ADRERR)
  after rewrite (content changed under us)         off= 524288 -> ok (byte=0xcc)
T7 open running executable for writing
  open(/proc/self/exe, O_WRONLY) -> Text file busy
```

### Level 2: In-process Go symbolizer ([`mmapbench/repro/`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/mmap-elf-analysis/mmapbench/repro))

Drives the production Go loader (`pfelf` → `Gopclntab` → TLS walk → `Attach` → `goInstance.Symbolize`) on `docker-buildx`: symbolize 2,000 random Go PCs (Phase 1), trigger failure, symbolize again (Phase 2). Log: [`mmapbench/results/repro.log`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/results/repro.log).

Crash on `main` matches #1316 (`elfgopclntab.go:520/569/568` on the older build):
```text
[signal SIGBUS: bus error code=0x2 addr=0xe8760b6d0ba0 pc=0x231550]
runtime.sigpanic (signal_unix.go:928)
elfunwindinfo.(*Gopclntab).getFuncMapEntry (elfgopclntab.go:547)
elfunwindinfo.(*Gopclntab).Symbolize.func1 (elfgopclntab.go:629)
sort.Search (search.go:65)
elfunwindinfo.(*Gopclntab).Symbolize (elfgopclntab.go:628)
```

- **R1 — Truncation** (copy truncated to 1 MiB between phases):

  | Tree | Per-trace `MADV_DONTNEED` | Without `MADV_DONTNEED` |
  |---|---|---|
  | `main` (`mmap`) | **`SIGBUS`** | **`SIGBUS`** |
  | `p2052`, `pread` | No crash (phase 2 fails) | No crash (phase 2 fails) |

- **R2 — FUSE I/O errors** ([`mmapbench/fusefail/`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/mmap-elf-analysis/mmapbench/fusefail), go-fuse v2.5.1): Binary cached in app cgroup `mmv-own`; repro runs in `mmv-prof`. Between phases, FUSE flips to returning `EIO` and pages are evicted:

  | Case | `main` (`mmap`) | `p2052`, `pread` |
  |---|---|---|
  | a) per-trace `MADV_DONTNEED` + `fadvise(DONTNEED)` | **`SIGBUS`** | No crash (fails) |
  | b) no `MADV_DONTNEED` + `fadvise(DONTNEED)` | No crash (`fadvise` skips mapped pages) | |
  | c) no `MADV_DONTNEED` + `memory.reclaim` on app cgroup | **`SIGBUS`** (reclaim evicts mapped pages) | No crash (fails) |
  | d) no `MADV_DONTNEED` + `fadvise(DONTNEED)`, new PCs | No crash (load-time TLS walk + 64 KiB fault-around already mapped ~all of `.gopclntab`) | |

### Level 3: End-to-end eBPF profiler ([`mmapbench/e2e/`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/mmap-elf-analysis/mmapbench/e2e))

Runs the real `collector.BuildProfilesReceiver` (default config, 2 s report interval) against [`e2e/burner`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/e2e/burner/burner.go) (Go binary burning CPU in 40 `burnA` functions, then 40 never-run `burnB` functions on trigger):

1. Create two identical copies (`a/burner`, `b/burner` — same content, different inodes).
2. Start profiler, run A (12 s), then run B (12 s). B reuses A's `goData`/mapping via `FileID`.
3. Kill A, overwrite `a/burner` in place (`cp /bin/true a/burner`, same inode, 68,048 bytes).
4. Trigger B's `burnB` phase (new PCs → frame-cache misses → symbolization).

| Profiler | Control (no overwrite) | A overwritten after exit | All user steps as unprivileged uid 2000 |
|---|---|---|---|
| `main` (`mmap`) | alive, `burnB` symbolized (18–26/report) | **dead, `SIGBUS`** | **dead, `SIGBUS`** |
| `p2052` | alive, `burnB` symbolized (16–21/report) | alive, `burnB` unsymbolized (0) | |

Full crash stack on `main` (matches #1316, where `MultiInstance.Symbolize` wraps processes with multiple interpreters):
```text
[signal SIGBUS: bus error code=0x2 addr=0xe8f5c015c690 pc=0x3f32d0]
runtime.sigpanic (signal_unix.go:928)
elfunwindinfo.(*Gopclntab).getFuncMapEntry (elfgopclntab.go:547)
elfunwindinfo.(*Gopclntab).Symbolize.func1 (elfgopclntab.go:629)
sort.Search (search.go:65)
elfunwindinfo.(*Gopclntab).Symbolize (elfgopclntab.go:628)
golang.(*goInstance).Symbolize (symbolize.go:47)
processmanager.(*ProcessManager).symbolizeFrame (manager.go:237)
processmanager.(*ProcessManager).convertFrame (manager.go:301)
processmanager.(*ProcessManager).HandleTrace (manager.go:409)
tracer.(*Tracer).HandleTrace (tracer.go:1619)
collector.(*profilesReceiver).startProfiler.func1 (receiver_linux.go:211)
```

- **Security note:** Any local user can deterministically crash the root profiler (tested as uid 2000). A container workload able to write and run a Go binary should be able to do the same, since the profiler opens files through `/proc/<pid>/map_files` and deduplicates by content (not tested from a separate container). Treat this as a security issue (unprivileged DoS, like #1601/#1603) and report via the project's security process rather than publicly.
- Even on `p2052`, B loses symbolization until the binary's data is unloaded (all processes with that `FileID` exited plus `ExecutableUnloadDelay`), because `goData` keeps reading A's inode. Overwriting A with a different file of sufficient size would likely make it return wrong names (not tested).

### Mitigation (`SetPanicOnFault`) and TOCTOU

- **`debug.SetPanicOnFault(true)` + `recover`** converts mapped-file `SIGBUS` into a recoverable `runtime.Error` with `Addr()` (verified in [`mmapbench/sigbus/panicfault/`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/sigbus/panicfault/main.go)). Caveats: it is goroutine-local (any `unsafe.String` over the mapping must be copied/interned before leaving the guarded scope), and wrapping broad parser scopes masks real bad-pointer bugs.
- **TOCTOU (`mmap` vs. `pread`):** Cross-read TOCTOU exists with `pread` too (an in-place overwrite between two `pread` calls yields mismatched data, so every read must still be validated). However, `mmap` adds two **intra-buffer / Go-specific** hazards that `pread` eliminates when a root profiler parses container-writable files:
  1. **Double fetch:** A value validated on one load can change before the next load from the same offset (e.g., `elfgopclntab.go:643-650` loads `fun.pcfileOff` and `fun.pclnOff` twice through an `unsafe.Pointer` into `MAP_SHARED` memory).
  2. **Broken Go `string` immutability:** `getString` (`elfgopclntab.go:248`) returns an `unsafe.String` over `MAP_SHARED` memory, passed straight to `libpf.Intern()` (`unique.Make`, `interpreter/go/symbolize.go:59`). Concurrent writes can mutate bytes mid-hash, comparison, or clone.

---

## 3. Is the #2067 Complexity Necessary?

### What is being compared

- **Upstream (#2067 + #2052):** Adds a zero-copy view/pinning abstraction layer across `libpf`, `readatbuf`, and `pfbufio`: `ViewAtReader` (`ViewAt`, `PinAt`, `Unpin`, `PinHandle`), `StableViewer` (`StableViewAt`), `BytesView`, a fixed `[4]pinRecord` side table with generation counters and GC-drop-on-eviction in `readatbuf`, and a 3-mode `pfbufio.Reader` (`Init`/`InitFromView`/`InitSlideView` + `InitSubReader`) with straddle copy-out fallbacks. (#2067 also aimed to remove double-buffering in the offline `tools/coredump/modulestore` test suite and allow external callers to pass their own `mmap`/`BytesView` via `StableViewer`.)
  - Review of #2067 already surfaced several view/pin lifetime bugs: `InitSubReader` not resetting reused sub-readers, `Seek` past `nlim` panicking in `ReadSlice`, `slideView` not cleared on re-init, symbol walks aborting on names >4 KiB, and read errors reported as missing terminators.
  - Note: #2052 still leaves `mmap.OpenFile` in `libpf/pfelf/file.go` for `Prog`/`Section` reads; deleting default `mmap` requires another PR.
- **Simple alternative ([`nsavoire/pfelf-pread`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/pfelf-pread)):** Uses plain `io.ReaderAt` with **zero changes** to `pfbufio` or `readatbuf`, adds a 30-line `libpf.ReadCString` and a 25-line `stringTable` wrapper over `readatbuf`, converts `elfgopclntab.go` to `readatbuf` + sparse function index, and deletes `internal/mmap` completely.

### Code size (Go lines)

| Change | Non-test | Tests |
|---|---|---|
| #2067 `ViewAt` architecture | +972 / -226 | +1,409 / -37 |
| #2052 part 2 (`gopclntab` stack deltas, = #2154) | +439 / -357 | +174 / -73 |
| #2052 part 3 (`gopclntab` symbolization) | +302 / -215 | +178 / -62 |
| **Upstream total** | **+1,623 / -708 (net +915)** | +1,766 / -177 |
| **[`nsavoire/pfelf-pread`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/pfelf-pread) (3 commits, removes `mmap` entirely)** | **+478 / -391 (net +87)** | +131 / -82 |

### Benchmark setup

Harness [`mmapbench/harness/main.go`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/harness/main.go), one process per measurement, exercising `elfunwindinfo.Extract(os.DirFS("/"), ...)` and the real Go loader + `goInstance.Symbolize` (with `ReleaseResources` every `N` calls).

| Label | Ref | Description |
|---|---|---|
| `pre` | `5295e213` | Before #2067: `mmap` for `Prog`/`Section` reads, `Data()`/`VirtualMemory()` (incl. `.gopclntab`) and string tables; `os.File` `pread` for `Underlying()` (`.eh_frame` walk) |
| `main` | `36fadc88` | After #2067: same `mmap` use except string tables; `Underlying()` goes through a 16 × 4 KiB `readatbuf` |
| `p2052` | `55af7e06` | #2052 head: no `mmap` for `.gopclntab`; `mmap` kept for `Prog`/`Section` (`VirtualMemory`, etc.) |
| `pread` | [`e77cbda4`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/pfelf-pread) | `nsavoire/pfelf-pread`: no `mmap` at all |

*(Note: `pre` and the `pread` base have identical `libpf`, `nativeunwind`, and `interpreter/go` code.)*
Files: `docker-buildx` (Go, 63 MB, 21 MB `.gopclntab`), `libLLVM.so.19.1` (123 MB, 6.3 MB `.eh_frame`), `cc1plus` (33 MB, 2.6 MB `.eh_frame`). Cold = evicted with `POSIX_FADV_DONTNEED` (confirmed via 15,393 vs. 0 major faults on a full touch; `mincore` cannot verify since Linux 5.0 reports all pages resident without write permission).

### Stack-delta extraction (median of 5)

| File | Cache | Tree | Wall (ms) | `majflt` | Read syscalls | Read (MB) | Alloc (MB) | Peak `RssFile` (MB) |
|---|---|---|---:|---:|---:|---:|---:|---:|
| `docker-buildx` | warm | `pre` | 8 | 1 | 123 | 6.4 | 5.7 | 17.9 |
| | | `main` | 8 | 1 | 123 | 6.4 | 5.7 | 14.4 |
| | | `p2052` | 12 | 1 | 3,437 | 26.0 | 6.4 | 5.6 |
| | | `pread` | 33 | 1 | 4,736 | 292.1 | 25.1 | 5.7 |
| `docker-buildx` | cold | `pre` | 115 | 3,251 | 285 | 6.5 | 6.2 | 18.3 |
| | | `main` | 112 | 3,252 | 278 | 6.5 | 6.2 | 18.3 |
| | | `p2052` | 13 | 1 | 3,440 | 26.0 | 6.4 | 5.6 |
| | | `pread` | 35 | 1 | 4,742 | 292.1 | 25.0 | 5.7 |
| `libLLVM` | warm | `pre` | 54 | 1 | 187 | 6.1 | 68.9 | 15.4 |
| | | `main` | 53 | 1 | 1,548 | 6.1 | 69.1 | 10.4 |
| | | `p2052` | 51 | 1 | 1,546 | 6.1 | 69.1 | 10.5 |
| | | `pread` | 60 | 1 | 3,095 | 6.1 | 68.9 | 5.7 |
| `libLLVM` | cold | `pre` | 96 | 1,235 | 247 | 6.1 | 69.0 | 10.5 |
| | | `main` | 95 | 1,236 | 1,609 | 6.1 | 69.2 | 10.4 |
| | | `p2052` | 102 | 1,237 | 1,621 | 6.1 | 69.3 | 10.5 |
| | | `pread` | 85 | 1 | 3,131 | 6.1 | 69.0 | 5.7 |
| `cc1plus` | warm | `pre`/`main`/`p2052`/`pread` | 25 / 22 / 23 / 22 | 1 | 85 / 677 / 678 / 1,675 | 2.5 | 26 | 8.3 / 7.1 / 7.1 / 5.7 |
| `cc1plus` | cold | `pre`/`main`/`p2052`/`pread` | 38 / 36 / 36 / 33 | 402 / 398 / 399 / 1 | | 2.5 | 26 | |

Peak `RssAnon` is identical across all trees (6 MB `buildx`, 31 MB `libLLVM`, 13 MB `cc1plus`).

### Go symbolization (`docker-buildx`, 200k distinct PCs, median of 3)

"uniform": PCs across all functions. "local": PCs from 2,000 random functions. `rel`: `ReleaseResources` every N calls (0 = never). All PCs are frame-cache misses.

| Tree | `rel` | ns/call uniform | ns/call local | `minflt`/call | Read syscalls/call | Read KB/call | Alloc B/call | Peak `RssFile` (MB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `pre` | 0 | 2,418 | 1,460 | 0.01 | 0 | 0 | 624 | 25.9 |
| `main` | 0 | 2,512 | 1,425 | 0.01 | 0 | 0 | 625 | 25.8 |
| `p2052` | 0 | 6,092 | 4,980 | 0 | 6.7 | 26.9 | 906 | 5.9 |
| `pread` | 0 | 5,991 | 5,754 | 0.02 | 6.3 | 25.4 | 1,895 | 5.9 |
| `pre` | 8 | 8,676 | 7,813 | 5.15 | 0 | 0 | 666 | 8.7 |
| `main` | 8 | 8,696 | 7,712 | 5.15 | 0 | 0 | 668 | 8.8 |
| `p2052` | 8 | 6,253 | 4,625 | 0 | 6.7 | 26.9 | 906 | 5.9 |
| `pread` | 8 | 6,019 | 6,342 | 0.02 | 6.4 | 25.6 | 1,897 | 5.9 |
| `pre` | 1 | 16,681 | 15,794 | 9.0 | 0 | 0 | 710 | 6.5 |
| `main` | 1 | 16,528 | 15,531 | 9.0 | 0 | 0 | 709 | 6.4 |
| `p2052` | 1 | 6,306 | 5,459 | 0 | 6.7 | 26.9 | 907 | 5.9 |
| `pread` | 1 | 6,158 | 5,900 | 0.02 | 6.7 | 26.9 | 1,895 | 5.9 |

Cold cache (`rel=8`): same per-call numbers (`pre` 8,900, `main` 8,907, `p2052` 6,246, `pread` 6,284 ns uniform); the cold penalty lands in load.

### Go load (`NewGopclntab` + TLS symbol walk)

| Tree | Warm (ms) | Cold (ms) | Read (MB) | `RssFile` after load |
|---|---:|---:|---:|---:|
| `pre` | 1.6 | 117 | 0 | +14.7 MB |
| `main` | 1.6 | 118 | 0 | +14.7 MB |
| `p2052` | 2.8 | 3.5 | 6.6 | 0 |
| `pread` | 4.0 | 4.7 | 13.1 | 0 |

Cold `mmap` is **30× slower** because `MADV_RANDOM` (`libpf/pfelf/internal/mmap/mmap.go:145`) disables readahead, causing ~1,365 synchronous 4 KiB reads (florianl noted this readahead issue during #2067 review). On cloud disks with sub-millisecond random-read latency, that is 0.5–1.5 s per Go binary.

### Why the numbers look the way they do

- **Per-trace `MADV_DONTNEED` makes `mmap` slowest:** `mmap` is only fastest without `MADV_DONTNEED` (3–5% of the process's CPU time in kernel mode, unbounded `RssFile`). In the shipped config, the kernel share of the process's CPU time rises to **63–70%** at `rel=8` and **76–80%** at `rel=1` from refaulting 5–9 pages per lookup.
- **No-`mmap` symbolization is syscall-bound, not copy-bound:** Both `p2052` and `pread` issue ~6.5 `pread`s (~25 KB) per uncached lookup, spending **38–43%** of total CPU time in kernel `sys` time. Zero-copy views save tiny `memcpy`s that do not register.
- **Locality (`p2052` 4,625 vs. `pread` 6,342 ns/call):** `p2052` wins due to its 1,024-entry `funcDataCache` LRU and not purging its cache on `ReleaseResources` — neither requires `ViewAt`.
- **Go stack-delta extraction (`p2052` 12 ms / 26 MB vs. `pread` 33 ms / 292 MB):** `p2052` uses separate readers for `funcmap`, `pctab`, and file tables, plus a 6-line `firstFileIndex` map caching repeated back-referencing `pcfileOff` offsets. `pread` funneled all streams through one 16 × 64 KiB cache (11× read amplification). Again an access-pattern issue, not copying. On arm64 `cuStrategy` is `nil`, yet both trees still decode `pcfileOff` for every function and discard it; skipping that read on arm64 is a free optimization for both, and part of `pread`'s amplification on this arm64 benchmark comes from it (separate readers per stream are still needed on x86_64).
- **Native `.eh_frame` extraction (`libLLVM` / `cc1plus`):** Within ~10% warm across all trees. `pread`'s extra warm syscalls and ~7 ms gap on `libLLVM` (3,095 vs. 1,548 syscalls; `sys` 13.5 vs. 7.9 ms) come from `isSignalTrampoline` issuing ~2,900 uncached 8-byte `pread`s on `os.File` (~1,590 on `cc1plus`), whereas `pre`/`main` serve `VirtualMemory` from the mapping (0 syscalls) and `main` reads `.eh_frame` in 4 KiB cache pages (1,548 vs. `pre`'s 187 64 KiB reads). Cold, `pread` is fastest because `pre`/`main`/`p2052` hit `isSignalTrampoline` over `mmap` + `MADV_RANDOM`.
- **`majflt` caveat:** `getrusage().ru_majflt` counts page-fault disk reads only; `pread`'s `majflt = 1` still reads the cold file from disk, just via `pread()` with kernel readahead.

### Verdict and fixes for `pfelf-pread`

The performance comes from **access patterns** (sparse in-memory function index, separate sequential vs. random streams, small decoded-function LRU), not from `ViewAt`/`PinAt`/`StableViewer`. Once `os.File` is no longer mapped, nothing in-tree outside tests reaches `StableViewAt` — so #2067's view/pin machinery serves tests (`tools/coredump/modulestore`) and hypothetical external callers at the cost of ~915 net non-test LOC and fragile lifetime/pin rules.

To match or beat `p2052`, `pfelf-pread` only needs:
1. **Go stack-delta extraction:** separate reader per stream (`funcmap`, `pctab`, file tables) + `firstFileIndex` cache to eliminate the 11× read amplification.
2. **Symbolize:** keep the 64 KiB cache across `ReleaseResources`, and optionally add a small LRU of decoded function data.
3. **Allocations (1.9 KB vs. 0.9 KB/call):** Two root causes (verified with `-gcflags=-m`):
   - Stack scratch buffers passed to `io.ReaderAt.ReadAt` escape to the heap on every call (`chunk` in `libpf.ReadCString`, `fmap` in `getFuncMapEntry`, `buf` in `getFunc`, `v` in `getCUFileOffset`, and `pcval`'s 64-byte buffer). Passing a concrete `*readatbuf.Reader` or reusing mutex-guarded scratch buffers on `Gopclntab` eliminates them.
   - `ReadCString` allocates a new Go `string` per name instead of interning from a stack/reused buffer and caching the interned function name in the LRU.

---

## 4. Implications for #1577

- **The RSS argument is moot as a kernel OOM argument:** `mmap` does not change cgroup memory charging or trigger single-process memcg OOMs (Appendix A, V1, V4, V6), and Kubernetes eviction uses cgroup `working_set`, not RSS. What survives is **RSS optics** (watchdogs, alerts, dashboards) plus victim selection in multi-process containers (V5) or host OOMs. #799 (Sep 2025) already predated #1577 (Jul 2026) and capped long-lived `RssFile` to ~+3 MB per Go binary (+15 MB after load until next trace, +5–20 MB transient during parsing). The issue should frame this as "RSS metrics look inflated", not "risk of OOM kills".
- **Why simply removing `MADV_DONTNEED` isn't enough:** Dropping `MADV_DONTNEED` restores `mmap` symbolization speed (2.4 µs uniform / 1.4 µs local vs. 8.7 / 7.7 µs with per-trace `DONTNEED` and ~6 µs without `mmap`), at the cost of pre-#799 persistent `RssFile` (+20 MB per Go binary for lifetime + 5 min; periodic or budget-based `DONTNEED` could bound it cheaper, untested). However, it does **not** fix the 30× cold-load / 8.5× cold-extraction penalties (caused by `MADV_RANDOM`), nor `SIGBUS` from truncation or post-reclaim I/O errors (R1, R2c). Meanwhile, the frame cache keeps the absolute symbolization difference modest: 10k first-seen Go frames cost 24 ms with `mmap` vs. 60 ms without.
- **The real case for removing `mmap`:** **`SIGBUS`** — including the deterministic unprivileged two-copy DoS against the root profiler (`E2E`) — and **`mmap`-specific TOCTOU hazards** (double-fetch, mutable `unsafe.String`) on container-writable files. `SetPanicOnFault` can contain `SIGBUS` if `mmap` is kept, but not TOCTOU. Performance is not decisive once `MADV_RANDOM` is dropped on parse paths, and removing `mmap` does **not** require #2067's `ViewAt`/`PinAt` complexity.

---

## Appendix A: Validation of Memory Claims (`V1–V12`)

Suite [`mmapbench/validate/validate.sh`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/validate/validate.sh) ([`memtool.c`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/validate/memtool.c), Go [`aslimit/`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/validate/aslimit/main.go)), run as root in dedicated test cgroups on Linux 6.8.0 (4 KiB pages, MGLRU enabled `lru_gen=0x0001`, no swap, `overcommit_memory=0`). Logs: [`mmapbench/results/validate.log`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/results/validate.log) (33/34; V3 had an overly strict `y >= 90%` bound due to shrink overshoot) and [`mmapbench/results/t3repeat.log`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/results/t3repeat.log) (V3 + control rerun 3×: 9/9).

| # | Claim | Measured | Verdict |
|---|---|---|---|
| V1 | Page cached by cgroup A costs B nothing when B maps/reads it; only B's `RssFile` grows | A `file` 256M. B `memory.current` 0M after `mmap`+touch and `pread`. B `RssFile` 257M. `file_mapped`: A 256M, B 0M | Confirmed (`file_mapped` follows page owner) |
| V2 | First touch stays charged to B after B exits; A's later use doesn't move it | B `file` 256M after exit, stays 256M while A maps/touches; A `file` 0M | Confirmed |
| V3 | B's reclaim ignores references from A | B reads `x` (older) then `y` (newer), A keeps `x` hot, B shrunk 256 → 160M: `x` fully evicted & recharged to A (+128M), `y` 83% resident. Control (toucher in B): `x` 100%, `y` 24% | Confirmed (3× repeat, identical) |
| V4 | `mmap` of a cold file 4× the limit, touched for 10 s, does not OOM (`pread` neither; anon does) | 64M limit, 256 MiB file: `mmap` exit 0, `oom_kill 0`, max `RssFile` 63M, `memory.peak` 64M, 327,680 majflt. `pread` exit 0. 128 MiB anon: killed (137), `oom_kill 1` | Confirmed |
| V5 | In a multi-process cgroup, `RssFile` charged elsewhere skews OOM victim selection | B 256M, P holds 512 MiB file charged to A, Q allocates anon. P via `mmap`: `RssFile` 513M, B usage 1M, **P killed first** then Q (`oom_kill 2`). P via `pread`: only Q killed (`oom_kill 1`) | Confirmed |
| V6 | Profiler's mapping does not protect pages from the owner's reclaim | P (in B) `RssFile` 513M → 1M after `memory.reclaim` on A | Confirmed |
| V7 | Pages first touched by B, then `mlock`ed by A: unevictable, charged to B, B OOMs (same for `pread`) | B 192M: unevictable 128M; 128 MiB anon in B killed (`oom_kill 1`) for both `read` and `mmap` first-touch. Control without `mlock`: exit 0 | Confirmed |
| V8 | Page tables charged to cgroup (~0.2%), kept by `MADV_DONTNEED`, freed by `munmap` | 256 MiB mapping: +524 KiB, +524 after `MADV_DONTNEED`, +8 after `munmap` | Confirmed |
| V9 | `tmpfs` holes: `read()` allocates nothing; `mmap` read faults allocate & keep pages | 32 MiB sparse file: +0 after `read()`, +32,768 KiB after `mmap` touch, +32,768 after `munmap`, +0 after `unlink` | Confirmed |
| V10 | Read-only shared mappings are not commit-charged | 1 GiB file: `Committed_AS` +0 shared RO, +1,024 MiB private RW | Confirmed |
| V11 | Address-space limit makes Go runtime OOM with a file mapping | `ulimit -v` 2,478M, Go baseline `VmSize` 1,198M: 512 MiB heap fits without mapping; with 1 GiB mapping `runtime: out of memory`, exit 2 | Confirmed |
| V12 | `memory.min` prevents reclaim | `memory.reclaim` on parent: protected child 256M → 256M, unprotected 256M → 0M | Confirmed |

### Caveats and untested items

- Validation ran under MGLRU; classic LRU mechanics cited from source (`folio_check_references` second chance, `VM_EXEC` extra active trips) were not exercised (V3's behavior under MGLRU matches `invalid_folio_referenced_vma`).
- Host (global) OOM victim selection was not directly triggered; V5 exercises the same `oom_badness()` scoring inside a memcg OOM.
- I/O-error `SIGBUS` (R2) was reproduced in-process only: the FUSE server fails every read permanently (real failures may be partial or transient), and eviction is forced immediately after the failure (in production it depends on timing and memory pressure). The E2E run covers the overwrite trigger (not from a separate container mount namespace, though `/proc/<pid>/map_files` + `FileID` dedup should behave identically). Transient stack-delta extraction mappings were not fault-injected.
- Single Go binary benchmarked; the VM disk image lives on the macOS host and is cached there, so cold I/O is cheap and real-disk `mmap` cold penalties will be larger. Harness RSS sampling every 2 ms can miss brief peaks.

---

## Appendix B: Reproduction

All artifacts are committed on branch [`nsavoire/mmap-elf-analysis`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/mmap-elf-analysis/mmapbench) in `DataDog/opentelemetry-ebpf-profiler` under `mmapbench/` (the `pread` comparison tree is on branch [`nsavoire/pfelf-pread`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/pfelf-pread)):

- [`mmapbench/export-trees.sh`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/export-trees.sh): exports `trees/{pre,main,p2052,pread}` via `git archive` from commits `5295e213`, `36fadc88`, `55af7e06`, and `e77cbda4`.
- [`mmapbench/harness/main.go`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/harness/main.go), [`build.sh`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/build.sh), [`run.sh`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/run.sh), [`results/results.jsonl`](https://github.com/DataDog/opentelemetry-ebpf-profiler/blob/nsavoire/mmap-elf-analysis/mmapbench/results/results.jsonl): benchmark harness, matrix, and raw results (216 runs).
- [`mmapbench/sigbus/`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/mmap-elf-analysis/mmapbench/sigbus): kernel and Go fault probes (`sigbus.c`, `cgacct.c`, `coldcheck.c`, `resident.c`, `panicfault/main.go`).
- [`mmapbench/validate/`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/mmap-elf-analysis/mmapbench/validate): memory validation suite (`validate.sh`, `memtool.c`, `aslimit/main.go`, `t3repeat.sh`; creates/removes `mmv-*` cgroups).
- [`mmapbench/repro/`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/mmap-elf-analysis/mmapbench/repro), [`mmapbench/fusefail/`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/mmap-elf-analysis/mmapbench/fusefail): in-process `SIGBUS` reproduction (R1, R2; `repro.sh` uses `/tmp/mmval/memtool` built by `validate.sh`).
- [`mmapbench/e2e/`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/mmap-elf-analysis/mmapbench/e2e): end-to-end eBPF profiler reproduction (`profiler/main.go`, `burner/burner.go`, `e2e.sh`; logs in [`mmapbench/results/`](https://github.com/DataDog/opentelemetry-ebpf-profiler/tree/nsavoire/mmap-elf-analysis/mmapbench/results)).

```bash
# Check out the artifacts branch (set B to the mmapbench/ directory inside the checkout)
git checkout nsavoire/mmap-elf-analysis
B=$(pwd)/mmapbench

# Export the four compared source trees into $B/trees/{pre,main,p2052,pread}
"$B/export-trees.sh"

# In-process SIGBUS reproduction (build as build user, run as root)
mkdir -p /tmp/mmrepro
for t in main p2052 pread; do
  mkdir -p "$B/trees/$t/cmd/sigbusrepro"
  cp "$B/repro/main.go" "$B/trees/$t/cmd/sigbusrepro/"
  (cd "$B/trees/$t" && go build -o "/tmp/mmrepro/repro-$t" ./cmd/sigbusrepro)
done
(cd "$B/fusefail" && go build -o /tmp/mmrepro/fusefail .)
sudo bash "$B/repro/repro.sh"

# End-to-end eBPF profiler reproduction (MODE: overwrite | control, optional unpriv)
mkdir -p /tmp/e2e
(cd "$B/e2e/burner" && GO111MODULE=off go build -o /tmp/e2e/burner .)
for t in main p2052; do
  mkdir -p "$B/trees/$t/cmd/e2eprofiler"
  cp "$B/e2e/profiler/main.go" "$B/trees/$t/cmd/e2eprofiler/"
  (cd "$B/trees/$t" && go build -o "/tmp/e2e/e2eprofiler-$t" ./cmd/e2eprofiler)
done
sudo bash "$B/e2e/e2e.sh" main overwrite unpriv

# Memory validation, benchmarks, and C probes
sudo env PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin bash "$B/validate/validate.sh"
"$B/build.sh" && "$B/run.sh"
gcc -o /tmp/sigbus "$B/sigbus/sigbus.c" && /tmp/sigbus /tmp
CG=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
gcc -o /tmp/cgacct "$B/sigbus/cgacct.c" && /tmp/cgacct /tmp/cgacct.bin "$CG"
```
