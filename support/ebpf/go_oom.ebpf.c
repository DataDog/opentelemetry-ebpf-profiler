// this file contains the code for collecting profiles on Go OOMs

#include "bpfdefs.h"
#include "extmaps.h"
#include "kernel.h"
#include "tracemgmt.h"
#include "types.h"

#define E2BIG       7
#define SIGKILL     9
#define MAX_BUCKETS 30000

struct _trace_event_raw_mark_victim {
  u64 unused;
  int pid;
};

struct loop_ctx {
  u64 gobp;
  bool complete;
  bool go126_bucket;
};

typedef struct oom_profile_task {
  u64 mbuckets_addr;
  u64 mem_profile_rate_addr;
  u64 bias;
  u64 file_id;
  bool go126_bucket;
} oom_profile_task;

BPF_RODATA_VAR(u16, origin_id_oom, 0)

struct mbuckets_data_t {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __type(key, int);
  __type(value, struct Go126Bucket);
  __uint(max_entries, MAX_BUCKETS);
  __uint(map_flags, BPF_F_MMAPABLE);
} mbuckets_data SEC(".maps");

struct profile_task_t {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, u32);
  __type(value, oom_profile_task);
  __uint(max_entries, 4096);
} profile_task SEC(".maps");

SEC("tp_btf/mark_victim")
int mark_victim_handler(u64 *ctx)
{
  u64 task = ctx[0];
  u32 pid  = 0;
  if (!task_tgid_offset) {
    DEBUG_PRINT("invalid tgid offset");
    return 0;
  }
  if (bpf_probe_read_kernel(&pid, sizeof(pid), (void *)(task + task_tgid_offset))) {
    DEBUG_PRINT("unable to read task tgid");
    return 0;
  }

  GoRuntimeOffsets *go_offsets = bpf_map_lookup_elem(&go_procs, &pid);
  if (!go_offsets || !go_offsets->mbuckets_addr) {
    DEBUG_PRINT("victim is not a Go process, or runtime.mbuckets was not located. pid=%u", pid);
    return 0;
  }
  DEBUG_PRINT("marking victim pid=%u mbuckets=%lx", pid, go_offsets->mbuckets_addr);

  oom_profile_task oomtask = {
    .mbuckets_addr         = go_offsets->mbuckets_addr,
    .mem_profile_rate_addr = go_offsets->mem_profile_rate_addr,
    .bias                  = go_offsets->bias,
    .file_id               = go_offsets->file_id,
    .go126_bucket          = go_offsets->go126_mbuckets,
  };
  if (bpf_map_update_elem(&profile_task, &pid, &oomtask, BPF_ANY)) {
    DEBUG_PRINT("error updating profile_task");
    return 0;
  }
  return 0;
}

static long read_mbucket(u64 index, void *raw_ctx)
{
  struct loop_ctx *ctx = (struct loop_ctx *)raw_ctx;
  Go126Bucket *mbp     = bpf_map_lookup_elem(&mbuckets_data, &index);
  if (!mbp) {
    return 1;
  }

  u64 gobp = ctx->gobp;
  long err = 0;
  if ((err = bpf_probe_read_user(&mbp->header, sizeof(GoBucketHeader), (void *)gobp))) {
    DEBUG_PRINT("failed to read bucket header at %lx err: %ld\n", gobp, err);
    return 1;
  }
  ctx->gobp = mbp->header.allnext;

  u64 orig_nstk    = mbp->header.nstk;
  u64 clamped_nstk = MIN(orig_nstk, (u64)MAX_GO_OOM_STACK_DEPTH);
  mbp->header.nstk = clamped_nstk;

  u32 stack_size = (u32)(clamped_nstk * sizeof(u64));
  if (
    stack_size > 0 &&
    (err = bpf_probe_read_user(&mbp->stk, stack_size, (void *)(gobp + sizeof(GoBucketHeader))))) {
    DEBUG_PRINT(
      "failed to read bucket stack at %lx err: %ld\n", gobp + sizeof(GoBucketHeader), err);
    return 1;
  }

  if (orig_nstk > MAX_GO_OOM_STACK_DEPTH) {
    DEBUG_PRINT(
      "clamped bucket %lu: nstk=%lu > MAX=%d\n", index, orig_nstk, MAX_GO_OOM_STACK_DEPTH);
  }

  u64 mem_addr  = gobp + sizeof(GoBucketHeader) + orig_nstk * sizeof(u64);
  u32 read_size = ctx->go126_bucket ? sizeof(Go126MemRecord) : sizeof(GoMemRecord);
  if ((err = bpf_probe_read_user(&mbp->mem, read_size, (void *)mem_addr))) {
    DEBUG_PRINT("failed to read bucket memRecord at %lx err: %ld\n", mem_addr, err);
    return 1;
  }

  if (!ctx->gobp) {
    ctx->complete = true;
    return 1;
  }

  return 0;
}

SEC("tp_btf/signal_deliver")
int signal_deliver_handler(u64 *ctx)
{
  u32 pid          = 0;
  u32 tid          = 0;
  u64 group_leader = 0;
  if (!get_pid_tgid_leader(&pid, &tid, &group_leader)) {
    DEBUG_PRINT("error getting pid/tgid/leader");
    return 0;
  }

  int sig = (int)ctx[0];
  if (sig != SIGKILL) {
    return 0;
  }
  DEBUG_PRINT("SIGKILL pid=%u", pid);

  u32 zero_index   = 0;
  Go126Bucket *mbp = bpf_map_lookup_elem(&mbuckets_data, &zero_index);
  if (!mbp) {
    return 0;
  }
  if (mbp->header.allnext != 0) {
    DEBUG_PRINT("OOM: another mbuckets read in progress");
    return 0;
  }

  oom_profile_task *oomtask = bpf_map_lookup_elem(&profile_task, &pid);
  if (!oomtask) {
    DEBUG_PRINT("no oom task pid=%u", pid);
    return 0;
  }
  u64 mbuckets_addr = oomtask->mbuckets_addr;
  if (!mbuckets_addr) {
    DEBUG_PRINT("invalid mbuckets pointer pid=%u", pid);
    return 0;
  }
  u64 mem_profile_rate_addr = oomtask->mem_profile_rate_addr;
  if (!mem_profile_rate_addr) {
    DEBUG_PRINT("invalid memprofilerate pointer pid=%u", pid);
    return 0;
  }
  DEBUG_PRINT("OOM killing pid=%u", pid);
  if (bpf_map_delete_elem(&profile_task, &pid)) {
    DEBUG_PRINT("error deleting profile_task pid=%u", pid);
    return 0;
  }

  s64 mem_profile_rate = 0;
  long err             = 0;
  if ((err = bpf_probe_read_user(&mem_profile_rate, sizeof(s64), (void *)mem_profile_rate_addr))) {
    DEBUG_PRINT("error reading runtime.MemProfileRate pointer pid=%u err=%ld", pid, err);
    return 0;
  }
  if (mem_profile_rate <= 0) {
    DEBUG_PRINT("memory profiling disabled via runtime.MemProfileRate pid=%u", pid);
    return 0;
  }

  u64 gobp = 0;
  if ((err = bpf_probe_read_user(&gobp, sizeof(void *), (void *)mbuckets_addr))) {
    DEBUG_PRINT("error read mbuckets pointer pid=%u err=%ld", pid, err);
    return 0;
  }
  if (!gobp) {
    DEBUG_PRINT("zero gobucket pointer pid=%u", pid);
    return 0;
  }
  DEBUG_PRINT("starting mbuckets data collection");

  PerCPURecord *record = prepare_trace(origin_id_oom, pid, tid, group_leader, bpf_ktime_get_ns());
  if (!record) {
    DEBUG_PRINT("error preparing trace pid=%u", pid);
    return 0;
  }

  struct loop_ctx lctx = {.gobp = gobp, .complete = false, .go126_bucket = oomtask->go126_bucket};
  long buckets_read    = bpf_loop(MAX_BUCKETS, read_mbucket, &lctx, 0);
  if (buckets_read == -E2BIG) {
    buckets_read = MAX_BUCKETS;
  }
  if (buckets_read <= 0 || !lctx.complete) {
    return 0;
  }
  DEBUG_PRINT("read %ld buckets", buckets_read);

  Trace *trace = &record->trace;
  u64 *values  = push_context_values(trace, 5);
  if (!values) {
    DEBUG_PRINT("error pushing context values pid=%u", pid);
    return 0;
  }
  values[0] = (u64)buckets_read;
  values[1] = oomtask->go126_bucket ? 1 : 0;
  values[2] = (u64)mem_profile_rate;
  values[3] = oomtask->bias;
  values[4] = oomtask->file_id;
  send_trace(ctx, trace);
  return 0;
}
