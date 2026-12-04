// This file contains the code and map definitions for the tracepoint on the scheduler to
// report the stopping of a process.

#include "bpfdefs.h"
#include "lineage.h"
#include "tracemgmt.h"

#include "types.h"

BPF_RODATA_VAR(u8, process_lineage_enabled, 0)
BPF_RODATA_VAR(u32, task_pid_offset, 0)
BPF_RODATA_VAR(u32, task_tgid_offset, 0)
BPF_RODATA_VAR(FamilyIterLayout, family_iter_layout, {})

static inline EBPF_INLINE bool read_pid_level(u64 task, u64 *pid, u32 *level)
{
  return !bpf_probe_read_kernel(
           pid, sizeof(*pid), (void *)(task + pid_namespace_layout.task_thread_pid_offset)) &&
         *pid &&
         !bpf_probe_read_kernel(
           level, sizeof(*level), (void *)(*pid + pid_namespace_layout.pid_level_offset)) &&
         *level <= 32;
}

struct process_lineage_t process_lineage SEC(".maps");

static inline EBPF_INLINE bool comm_matches(const char *comm, const char *name, u32 size)
{
#pragma unroll
  for (u32 i = 0; i < size; ++i) {
    if (comm[i] != name[i])
      return false;
  }
  return true;
}

#define COMM_IS(name) comm_matches(comm, name, sizeof(name))

static inline EBPF_INLINE bool is_app(const char *comm)
{
  return comm[0] && !COMM_IS("sh") && !COMM_IS("bash") && !COMM_IS("dash") && !COMM_IS("ash") &&
         !COMM_IS("zsh") && !COMM_IS("busybox") && !COMM_IS("pause") && !COMM_IS("runc") &&
         !COMM_IS("runc:[2:INIT]") && !COMM_IS("tini") && !COMM_IS("tini-static") &&
         !COMM_IS("docker-init") && !COMM_IS("dumb-init") && !COMM_IS("systemd") &&
         !COMM_IS("init") && !COMM_IS("supervisord") && !COMM_IS("s6-svscan") &&
         !COMM_IS("s6-supervise") && !COMM_IS("runsvdir") && !COMM_IS("runsv");
}

#undef COMM_IS

// Linux calls sched_process_fork(current, child) before the child can run.
SEC("raw_tracepoint/sched_process_fork")
int family_fork(u64 *args)
{
  u64 parent = args[0];
  u64 child  = args[1];
  if (parent != bpf_get_current_task() || !child)
    return 0;

  u32 tid              = 0;
  ProcessBirth birth   = {};
  ProcessBirth creator = {};
  if (
    bpf_probe_read_kernel(&tid, sizeof(tid), (void *)(child + task_pid_offset)) ||
    bpf_probe_read_kernel(&birth.tgid, sizeof(birth.tgid), (void *)(child + task_tgid_offset)) ||
    !birth.tgid || tid != birth.tgid || !read_current_birth(0, &creator))
    return 0;

  FamilyState *from = bpf_map_lookup_elem(&process_lineage, &creator);
  if (!from || bpf_get_current_cgroup_id() != from->cgroup_id)
    return 0;

  // A forked process can only stay in this PID namespace or enter a deeper one.
  // Check here, even if the child never execs.
  u64 pid          = 0;
  u32 parent_level = 0;
  u32 child_level  = 0;
  if (
    !read_pid_level(parent, &pid, &parent_level) || !read_pid_level(child, &pid, &child_level) ||
    parent_level != child_level || !read_leader_birth(child, &birth) ||
    birth.start_time < from->epoch)
    return 0;

  FamilyState state = {.cgroup_id = from->cgroup_id, .epoch = from->epoch};
  ProcessBirth root = {};
  if (from->kind == FAMILY_LAUNCHER) {
    state.kind = FAMILY_LAUNCHER;
  } else if (current_family(&creator, from, &root)) {
    state.ref_start_time = root.start_time;
    state.ref_tgid       = root.tgid;
    state.kind           = FAMILY_MEMBER;
  } else {
    return 0;
  }
  bpf_map_update_elem(&process_lineage, &birth, &state, BPF_NOEXIST);
  return 0;
}

SEC("raw_tracepoint/sched_process_exec")
int family_exec(UNUSED void *ctx)
{
  u64 task           = bpf_get_current_task();
  u64 pid            = 0;
  u32 level          = 0;
  ProcessBirth birth = {};
  if (!read_current_birth(task, &birth) || !read_pid_level(task, &pid, &level) || !level)
    return 0;

  u64 upid =
    pid + pid_namespace_layout.pid_numbers_offset + (u64)level * pid_namespace_layout.upid_size;
  u32 namespace_tgid = 0;
  if (bpf_probe_read_kernel(
        &namespace_tgid,
        sizeof(namespace_tgid),
        (void *)(upid + pid_namespace_layout.upid_nr_offset)))
    return 0;

  FamilyState *old = (void *)0;
  if (namespace_tgid != 1) {
    old = bpf_map_lookup_elem(&process_lineage, &birth);
    if (!old || old->kind == FAMILY_MEMBER)
      return 0;
  }

  char comm[16] = {};
  u64 cgroup    = bpf_get_current_cgroup_id();
  u64 now       = bpf_ktime_get_ns();
  if (!cgroup || bpf_get_current_comm(comm, sizeof(comm)))
    goto forget;
  if (old && old->cgroup_id != cgroup)
    goto forget;

  FamilyState state = {.cgroup_id = cgroup, .epoch = now};
  if (is_app(comm)) {
    state.kind = FAMILY_ROOT;
  } else if (namespace_tgid == 1 || (old && old->kind == FAMILY_LAUNCHER)) {
    state.kind = FAMILY_LAUNCHER;
  } else {
    goto forget;
  }
  bpf_map_update_elem(&process_lineage, &birth, &state, BPF_ANY);
  return 0;

forget:
  bpf_map_delete_elem(&process_lineage, &birth);
  return 0;
}

struct seq_file;
struct bpf_iter_meta {
  struct seq_file *seq;
  u64 session_id;
  u64 seq_num;
};
struct bpf_iter__task {
  struct bpf_iter_meta *meta;
  struct task_struct *task;
};

// One-shot startup iterator emitting containerized thread-group leaders with exact kernel births.
SEC("iter/task")
int family_iter_task(struct bpf_iter__task *ctx)
{
  struct seq_file *seq = ctx->meta->seq;
  u64 task             = (u64)ctx->task;
  if (!task)
    return 0;

  u32 tid  = 0;
  u32 tgid = 0;
  if (
    bpf_probe_read_kernel(&tid, sizeof(tid), (void *)(task + task_pid_offset)) ||
    bpf_probe_read_kernel(&tgid, sizeof(tgid), (void *)(task + task_tgid_offset)) || !tid ||
    tid != tgid)
    return 0;

  u64 pid   = 0;
  u32 level = 0;
  if (!read_pid_level(task, &pid, &level) || !level)
    return 0;

  u64 upid =
    pid + pid_namespace_layout.pid_numbers_offset + (u64)level * pid_namespace_layout.upid_size;
  FamilyTaskSnapshot snap = {.tgid = tgid, .ns_level = level};
  if (
    bpf_probe_read_kernel(
      &snap.ns_tgid, sizeof(snap.ns_tgid), (void *)(upid + pid_namespace_layout.upid_nr_offset)) ||
    bpf_probe_read_kernel(
      &snap.start_time, sizeof(snap.start_time), (void *)(task + task_start_time_offset)) ||
    !snap.start_time)
    return 0;

  u64 css  = 0;
  u64 cgrp = 0;
  u64 kn   = 0;
  if (
    bpf_probe_read_kernel(
      &css, sizeof(css), (void *)(task + family_iter_layout.task_cgroups_offset)) ||
    !css ||
    bpf_probe_read_kernel(
      &cgrp, sizeof(cgrp), (void *)(css + family_iter_layout.css_set_dfl_cgrp_offset)) ||
    !cgrp ||
    bpf_probe_read_kernel(&kn, sizeof(kn), (void *)(cgrp + family_iter_layout.cgroup_kn_offset)) ||
    !kn ||
    bpf_probe_read_kernel(
      &snap.cgroup_id,
      sizeof(snap.cgroup_id),
      (void *)(kn + family_iter_layout.kernfs_node_id_offset)) ||
    !snap.cgroup_id)
    return 0;

  bpf_probe_read_kernel(
    snap.comm, sizeof(snap.comm), (void *)(task + family_iter_layout.task_comm_offset));

  u64 parent = 0;
  if (
    !bpf_probe_read_kernel(
      &parent, sizeof(parent), (void *)(task + family_iter_layout.task_real_parent_offset)) &&
    parent) {
    u64 ppid = 0;
    bpf_probe_read_kernel(
      &snap.parent_tgid, sizeof(snap.parent_tgid), (void *)(parent + task_tgid_offset));
    bpf_probe_read_kernel(
      &snap.parent_start_time,
      sizeof(snap.parent_start_time),
      (void *)(parent + task_start_time_offset));
    read_pid_level(parent, &ppid, &snap.parent_ns_level);
  }

  bpf_seq_write(seq, &snap, sizeof(snap));
  return 0;
}

// Free runs after the task has been reaped, rather than at an individual
// thread's exit. The task argument works with both formatted tracepoint layouts.
SEC("raw_tracepoint/sched_process_free")
int family_free(u64 *args)
{
  u64 task           = args[0];
  u32 tid            = 0;
  ProcessBirth birth = {};
  if (
    !task || bpf_probe_read_kernel(&tid, sizeof(tid), (void *)(task + task_pid_offset)) ||
    bpf_probe_read_kernel(&birth.tgid, sizeof(birth.tgid), (void *)(task + task_tgid_offset)) ||
    !tid || tid != birth.tgid || !read_leader_birth(task, &birth))
    return 0;
  bpf_map_delete_elem(&process_lineage, &birth);
  return 0;
}

// See /sys/kernel/tracing/events/sched/sched_process_free/format
// for struct layout. This is pre-6.16 format which uses a fixed-size
// (TASK_COMM_LEN) array for comm.
struct sched_process_free_ctx_pre616 {
  unsigned char skip[24];
  u32 pid;
  int prio;
};

// This is the newer kernel version 6.16+ format.
// The change was introduced upstream with
// https://github.com/torvalds/linux/commit/155fd6c3e2f02efdc71a9b62888942efc217aff0
struct sched_process_free_ctx {
  unsigned char skip[12];
  u32 pid;
  int prio;
};

static EBPF_INLINE int do_process_free(void *ctx, u32 pid)
{
  if (pid_ns_translation_mode != PID_NS_TRANSLATION_MODE_NONE) {
    // pid is always the PID within the root/init PID namespace, since it comes straight
    // from the task_struct field the tracepoint copies, and get_pid_tgid() cannot
    // translate it. Therefore skip the fast exit-notification and ratelimit-reset below.
    // Process exit is still detected via ProcessManager's periodic /proc liveness sweep
    // and ENOENT/ESRCH handling during synchronization.
    return 0;
  }

  if (!bpf_map_lookup_elem(&reported_pids, &pid) && !pid_information_exists(pid)) {
    // Only report PIDs that we explicitly track. This avoids sending kernel worker PIDs
    // to userspace.
    goto exit;
  }

  if (report_pid(ctx, (u64)pid << 32 | pid, RATELIMIT_ACTION_RESET)) {
    increment_metric(metricID_NumProcExit);
  }
exit:
  return 0;
}

// tracepoint__sched_process_free is a tracepoint attached to the scheduler that frees processes.
// Every time a processes exits this hook is triggered.
SEC("tracepoint/sched/sched_process_free/v2")
int tracepoint__sched_process_free(struct sched_process_free_ctx *ctx)
{
  return do_process_free(ctx, ctx->pid);
}

SEC("tracepoint/sched/sched_process_free/v1")
int tracepoint__sched_process_free_pre616(struct sched_process_free_ctx_pre616 *ctx)
{
  return do_process_free(ctx, ctx->pid);
}
