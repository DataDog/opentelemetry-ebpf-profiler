#ifndef OPTI_LINEAGE_H
#define OPTI_LINEAGE_H

#include "bpfdefs.h"

typedef struct ProcessBirth {
  u64 start_time;
  u32 tgid;
  u32 pad;
} ProcessBirth;

enum {
  FAMILY_ROOT       = 1,
  FAMILY_MEMBER     = 2,
  FAMILY_TINI       = 3,
  FAMILY_TINI_CHILD = 4,
};

// A compact 32-byte lineage entry keyed by ProcessBirth.
// - FAMILY_ROOT: root of an app family; ref_* holds Tini's birth when from_tini is set.
// - FAMILY_MEMBER: descendant carrying ref_* = root birth and epoch = root epoch.
// - FAMILY_TINI / FAMILY_TINI_CHILD: Tini PID-1 anchor and its direct-child candidate.
typedef struct FamilyState {
  u64 cgroup_id;
  u64 epoch;
  u64 ref_start_time;
  u32 ref_tgid;
  u8 kind;
  u8 from_tini;
  u16 pad;
} FamilyState;

extern struct process_lineage_t {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 16384);
  __type(key, ProcessBirth);
  __type(value, FamilyState);
} process_lineage;

static inline EBPF_INLINE bool live_tini(const FamilyState *state)
{
  ProcessBirth tini         = {.start_time = state->ref_start_time, .tgid = state->ref_tgid};
  const FamilyState *anchor = bpf_map_lookup_elem(&process_lineage, &tini);
  return anchor && anchor->kind == FAMILY_TINI && anchor->cgroup_id == state->cgroup_id &&
         (state->kind != FAMILY_TINI_CHILD || anchor->epoch == state->epoch);
}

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
