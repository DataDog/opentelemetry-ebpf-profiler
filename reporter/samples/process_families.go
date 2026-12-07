// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package samples // import "go.opentelemetry.io/ebpf-profiler/reporter/samples"

import (
	"fmt"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

// GroupCPU groups CPU samples already stamped by the tracer into per-family resources.
func GroupCPU(tree TraceEventsTree, bootID string) {
	if bootID == "" {
		return
	}
	containers, hasFamilies := cpuContainerIDs(tree)
	if !hasFamilies {
		return
	}
	resolver := familyGrouping{
		bootID:     bootID,
		ids:        make(map[libpf.ProcessFamily]string),
		containers: containers,
	}
	resolver.meta = resolver.familyMeta(tree)

	for resource, profiles := range tree {
		if resource.FamilyID != "" {
			continue
		}
		resolver.groupResourceCPU(tree, resource, profiles)
	}
}

// cpuContainerIDs indexes container IDs verified on CPU samples in this window
// and reports whether any CPU sample carries a process family token.
func cpuContainerIDs(tree TraceEventsTree) (map[uint64]libpf.String, bool) {
	var ids map[uint64]libpf.String
	var hasFamilies bool
	for resource, profiles := range tree {
		if resource.FamilyID != "" {
			continue
		}
		for kind, events := range profiles.Events {
			if !kind.IsCPUSampling() {
				continue
			}
			for key := range events {
				if key.ProcessFamily.Epoch != 0 && key.ProcessFamily.Root.TGID != 0 {
					hasFamilies = true
				}
				if resource.ContainerID == libpf.NullString || key.ProcessCgroupID == 0 ||
					key.FamilyFlags&FamilyFlagCgroupVerified == 0 {
					continue
				}
				if ids == nil {
					ids = make(map[uint64]libpf.String)
				}
				id, seen := ids[key.ProcessCgroupID]
				if !seen {
					ids[key.ProcessCgroupID] = resource.ContainerID
					continue
				}
				if id != resource.ContainerID {
					// Keep conflicts marked even if later rows agree with one ID.
					ids[key.ProcessCgroupID] = libpf.NullString
				}
			}
		}
	}
	return ids, hasFamilies
}

type familyGrouping struct {
	bootID     string
	ids        map[libpf.ProcessFamily]string
	containers map[uint64]libpf.String
	meta       map[ResourceKey]familyMeta
}

func (r *familyGrouping) familyID(family libpf.ProcessFamily) string {
	if id, ok := r.ids[family]; ok {
		return id
	}
	id := fmt.Sprintf("%s/%d/%d/%d", r.bootID, family.Root.TGID, family.Root.StartTimeNS, family.Epoch)
	r.ids[family] = id
	return id
}

type valueConsensus[T comparable] struct {
	value    T
	conflict bool
}

func (c *valueConsensus[T]) observe(v T) {
	var zero T
	if v == zero {
		return
	}
	if c.value == zero {
		c.value = v
		return
	}
	c.conflict = c.conflict || c.value != v
}

type rootConsensus[T comparable] struct {
	root    valueConsensus[T]
	members valueConsensus[T]
}

func (c *rootConsensus[T]) observe(isRoot bool, v T) {
	if isRoot {
		c.root.observe(v)
	} else {
		c.members.observe(v)
	}
}

func (c rootConsensus[T]) preferred() valueConsensus[T] {
	var zero T
	if c.root.value != zero {
		return c.root
	}
	return c.members
}

type familyMeta struct {
	service rootConsensus[string]
	exe     rootConsensus[libpf.String]
}

func explicitService(resource ResourceKey, attrs attribute.Set) string {
	if resource.APMServiceName != "" {
		return resource.APMServiceName
	}
	if value, ok := attrs.Value("service.name"); ok && value.Type() == attribute.STRING {
		return value.AsString()
	}
	return ""
}

// Decide attribution and representative executable before moving rows so map iteration order cannot choose them.
func (r *familyGrouping) familyMeta(tree TraceEventsTree) map[ResourceKey]familyMeta {
	meta := make(map[ResourceKey]familyMeta)
	for resource, profiles := range tree {
		name := explicitService(resource, profiles.ResourceAttrs)
		if resource.FamilyID != "" || (name == "" && resource.ExecutablePath == libpf.NullString) {
			continue
		}
		for kind, events := range profiles.Events {
			if kind.IsCPUSampling() {
				r.observeFamilyMeta(meta, resource, events, name)
			}
		}
	}
	return meta
}

func (r *familyGrouping) observeFamilyMeta(meta map[ResourceKey]familyMeta,
	resource ResourceKey, events SampleToEvents, name string,
) {
	for key := range events {
		dest := r.familyForSample(resource, key)
		if dest.FamilyID == "" {
			continue
		}
		m := meta[dest]
		isRoot := key.FamilyFlags&FamilyFlagRoot != 0
		m.service.observe(isRoot, name)
		m.exe.observe(isRoot, resource.ExecutablePath)
		meta[dest] = m
	}
}

func (r *familyGrouping) familyForSample(resource ResourceKey, key SampleKey) ResourceKey {
	if key.ProcessFamily.Epoch == 0 || key.ProcessFamily.Root.TGID == 0 || key.ProcessCgroupID == 0 {
		return ResourceKey{}
	}
	// A proven mismatch is different from missing verification. Don't carry
	// an old cgroup's container ID into the new cgroup's family.
	if key.FamilyFlags&FamilyFlagCgroupMismatch != 0 {
		return ResourceKey{}
	}
	containerID := resource.ContainerID
	if containerID == libpf.NullString {
		containerID = r.containers[key.ProcessCgroupID]
	}
	if containerID == libpf.NullString {
		return ResourceKey{}
	}
	return ResourceKey{FamilyID: r.familyID(key.ProcessFamily), ContainerID: containerID}
}

func (r *familyGrouping) groupResourceCPU(tree TraceEventsTree, resource ResourceKey, profiles ResourceToProfiles) {
	for kind, events := range profiles.Events {
		if !kind.IsCPUSampling() {
			continue
		}
		r.moveCPUProfile(tree, resource, profiles.ResourceAttrs, profiles.EnvVars, kind, events)
		if len(events) == 0 {
			delete(profiles.Events, kind)
		}
	}
	if len(profiles.Events) == 0 {
		delete(tree, resource)
	}
}

func (r *familyGrouping) moveCPUProfile(tree TraceEventsTree, resource ResourceKey, attrs attribute.Set,
	envVars map[libpf.String]libpf.String, kind *TypeMetadata, events SampleToEvents,
) {
	name := explicitService(resource, attrs)
	for key, trace := range events {
		dest := r.familyForSample(resource, key)
		if dest.FamilyID == "" {
			continue
		}
		m := r.meta[dest]
		service := m.service.preferred()
		if service.conflict || (name != "" && name != service.value) {
			continue // Keep explicitly different services in their original profiles.
		}
		delete(events, key)

		dest.APMServiceName = service.value
		if exe := m.exe.preferred(); !exe.conflict && exe.value != libpf.NullString {
			dest.ExecutablePath = exe.value
		}
		out := tree[dest]
		isRoot := key.FamilyFlags&FamilyFlagRoot != 0
		// Copy non-empty root resource attributes without letting an empty row clobber them.
		if isRoot && resource.ContainerID != libpf.NullString &&
			attrs.Len() > 0 && out.ResourceAttrs.Len() == 0 {
			out.ResourceAttrs = attrs
		}
		// Preserve configured include_env_vars (e.g. DD_SERVICE/DD_ENV/DD_VERSION), preferring the root.
		if len(envVars) > 0 && resource.ContainerID != libpf.NullString && (isRoot || len(out.EnvVars) == 0) {
			out.EnvVars = envVars
		}
		key.ProcessFamily = libpf.ProcessFamily{}
		key.ProcessCgroupID = 0
		key.FamilyFlags = 0
		key.ProcessPID, key.ProcessExecutable = resource.PID, resource.ExecutablePath
		out.appendFamilySample(kind, key, trace)
		tree[dest] = out
	}
}

func (out *ResourceToProfiles) appendFamilySample(kind *TypeMetadata, key SampleKey, trace *TraceEvents) {
	if out.Events == nil {
		out.Events = make(map[*TypeMetadata]SampleToEvents)
	}
	members := out.Events[kind]
	if members == nil {
		members = make(SampleToEvents)
		out.Events[kind] = members
	}
	if sample := members[key]; sample != nil {
		sample.Timestamps = append(sample.Timestamps, trace.Timestamps...)
		sample.Values = append(sample.Values, trace.Values...)
		return
	}
	members[key] = trace
}
