// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package samples

import (
	"fmt"
	"testing"

	"go.opentelemetry.io/ebpf-profiler/libpf"
)

func BenchmarkGroupCPU(b *testing.B) {
	// Compare sustained workers with short-lived helpers in a busier service.
	for _, workers := range []int{3, 200} {
		b.Run(fmt.Sprintf("workers=%d", workers), func(b *testing.B) {
			b.ReportAllocs()
			root := libpf.ProcessBirth{TGID: 100, StartTimeNS: 10}
			familyID := libpf.ProcessFamily{Root: root, Epoch: 20}
			cpu := &TypeMetadata{PeriodType: "cpu", PeriodUnit: "nanoseconds", SampleType: "samples", SampleUnit: "count"}
			container := libpf.Intern("container")
			for b.Loop() {
				b.StopTimer()
				tree := make(TraceEventsTree, workers+1)
				for i := 0; i <= workers; i++ {
					pid := root.TGID + libpf.PID(i)
					flags := FamilyFlagCgroupVerified
					if i == 0 {
						flags |= FamilyFlagRoot
					}
					resource := ResourceKey{PID: int64(pid), ContainerID: container, APMServiceName: "service"}
					rows := make(SampleToEvents)
					for j := range 8 {
						key := SampleKey{Hash: libpf.NewTraceHash(0, uint64(j)), TID: int64(pid),
							ProcessFamily: familyID, ProcessCgroupID: 1, FamilyFlags: flags}
						rows[key] = &TraceEvents{Timestamps: []uint64{1000, 2000, 3000, 4000}}
					}
					tree[resource] = ResourceToProfiles{Events: map[*TypeMetadata]SampleToEvents{cpu: rows}}
				}
				b.StartTimer()
				GroupCPU(tree, "boot")
				b.StopTimer()
				family := tree[ResourceKey{FamilyID: "boot/100/10/20", ContainerID: container, APMServiceName: "service"}]
				if len(family.Events[cpu]) != (workers+1)*8 {
					b.Fatal("benchmark did not group the expected number of rows")
				}
				b.StartTimer()
			}
		})
	}
}
