// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package samples // import "go.opentelemetry.io/ebpf-profiler/reporter/samples"

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAppendFirstContextValue(t *testing.T) {
	assert.Equal(t, []int64{0}, AppendFirstContextValue(nil, &TraceEventMeta{}))
	assert.Equal(t, []int64{7, 42}, AppendFirstContextValue([]int64{7}, &TraceEventMeta{
		ContextValues: []uint64{42, 99},
	}))
}
