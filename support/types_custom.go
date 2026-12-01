// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package support // import "go.opentelemetry.io/ebpf-profiler/support"

func (b *Go126Bucket) AllocObjects() uint64 {
	allocObjects := b.Mem.Active.Allocs
	for j := range 3 {
		allocObjects += b.Mem.Future[j].Allocs
	}
	return allocObjects
}

func (b *Go126Bucket) FreeObjects() uint64 {
	freeObjects := b.Mem.Active.Frees
	for j := range 3 {
		freeObjects += b.Mem.Future[j].Frees
	}
	return freeObjects
}

func (b *Go126Bucket) StackSize() uint64 {
	return min(b.Header.Nstk, uint64(len(b.Stk)))
}

func (b *Go126Bucket) Stack(x uint64) uint64 {
	return b.Stk[x]
}

func (b *Go126Bucket) ObjectSize() uint64 {
	return b.Header.Size
}

func (b *GoBucket) AllocObjects() uint64 {
	allocObjects := b.Mem.Active.Allocs
	for j := range 3 {
		allocObjects += b.Mem.Future[j].Allocs
	}
	return allocObjects
}

func (b *GoBucket) FreeObjects() uint64 {
	freeObjects := b.Mem.Active.Frees
	for j := range 3 {
		freeObjects += b.Mem.Future[j].Frees
	}
	return freeObjects
}

func (b *GoBucket) StackSize() uint64 {
	return min(b.Header.Nstk, uint64(len(b.Stk)))
}

func (b *GoBucket) Stack(x uint64) uint64 {
	return b.Stk[x]
}

func (b *GoBucket) ObjectSize() uint64 {
	return b.Header.Size
}
