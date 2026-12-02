// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package golang // import "go.opentelemetry.io/ebpf-profiler/interpreter/go"
import (
	"errors"

	"go.opentelemetry.io/ebpf-profiler/internal/log"
	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
)

func extractMemProfileRateAddress(file *pfelf.File, pclntab *elfunwindinfo.Gopclntab) uint64 {
	var memProfileRateSym libpf.Symbol
	err := file.VisitSymbols(func(sym libpf.Symbol) bool {
		if sym.Name == "runtime.MemProfileRate" {
			memProfileRateSym = sym
			return false
		}
		return true
	})
	if err != nil && !errors.Is(err, pfelf.ErrSectionNotPresent) {
		log.Debugf("failed to visit symbols for MemProfileRate extraction: %v", err)
	}
	if err == nil && memProfileRateSym.Address != 0 {
		return uint64(memProfileRateSym.Address)
	}

	if pclntab == nil {
		return 0
	}

	return extractMemProfileRateFromPclntab(file, pclntab)
}

func extractMemProfileRateFromPclntab(file *pfelf.File, pclntab *elfunwindinfo.Gopclntab) uint64 {
	// TODO implement
	return 0
}
