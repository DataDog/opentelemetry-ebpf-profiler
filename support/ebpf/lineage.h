#ifndef OPTI_LINEAGE_H
#define OPTI_LINEAGE_H

#include "bpfdefs.h"

typedef struct ProcessBirth {
  u64 start_time;
  u32 tgid;
  u32 pad;
} ProcessBirth;

enum {
  FAMILY_LAUNCHER = 1,
  FAMILY_ROOT     = 2,
  FAMILY_MEMBER   = 3,
};

// A compact 32-byte lineage entry keyed by ProcessBirth.
// - FAMILY_LAUNCHER: non-app shell/init/supervisor descended from container PID 1.
// - FAMILY_ROOT: first app process in a launcher chain (or container PID 1 itself).
// - FAMILY_MEMBER: descendant carrying ref_* = root birth and epoch = root epoch.
typedef struct FamilyState {
  u64 cgroup_id;
  u64 epoch;
  u64 ref_start_time;
  u32 ref_tgid;
  u8 kind;
  u8 pad[3];
} FamilyState;

typedef struct FamilyTaskSnapshot {
  u64 start_time;
  u64 parent_start_time;
  u64 cgroup_id;
  u32 tgid;
  u32 parent_tgid;
  u32 ns_tgid;
  u32 ns_level;
  u32 parent_ns_level;
  char comm[16];
  u8 pad[4];
} FamilyTaskSnapshot;

extern struct process_lineage_t {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 16384);
  __type(key, ProcessBirth);
  __type(value, FamilyState);
} process_lineage;

static inline EBPF_INLINE bool
current_family(const ProcessBirth *birth, const FamilyState *member, ProcessBirth *root_out)
{
  if (!member)
    return false;
  if (member->kind == FAMILY_ROOT) {
    *root_out = *birth;
    return true;
  }
  if (member->kind != FAMILY_MEMBER)
    return false;
  ProcessBirth root_key   = {.start_time = member->ref_start_time, .tgid = member->ref_tgid};
  const FamilyState *root = bpf_map_lookup_elem(&process_lineage, &root_key);
  if (
    !root || root->kind != FAMILY_ROOT || root->epoch != member->epoch ||
    root->cgroup_id != member->cgroup_id)
    return false;
  *root_out = root_key;
  return true;
}

extern u8 process_lineage_enabled;
extern u32 task_group_leader_offset;
extern u32 task_start_time_offset;
extern u32 task_pid_offset;
extern u32 task_tgid_offset;

static inline EBPF_INLINE bool read_leader_birth(u64 leader, ProcessBirth *birth)
{
  return leader &&
         !bpf_probe_read_kernel(
           &birth->start_time,
           sizeof(birth->start_time),
           (void *)(leader + task_start_time_offset)) &&
         birth->start_time != 0;
}

static inline EBPF_INLINE bool read_current_birth(u64 leader, ProcessBirth *birth)
{
  birth->tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
  if (!birth->tgid)
    return false;
  if (
    !leader &&
    bpf_probe_read_kernel(
      &leader, sizeof(leader), (void *)(bpf_get_current_task() + task_group_leader_offset)))
    return false;
  return read_leader_birth(leader, birth);
}

#endif
