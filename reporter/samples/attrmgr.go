// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package samples // import "go.opentelemetry.io/ebpf-profiler/reporter/samples"

import (
	"encoding/binary"
	"encoding/hex"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pprofile"
	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/reporter/internal/orderedset"
)

// SampleAttrProducer provides a hook point to:
//
// - inspect each trace and its meta when it is enqueued in the reporter
// - produce extra meta info
// - attach extra attributes to the trace
type SampleAttrProducer interface {
	// CollectExtraSampleMeta gathers extra sample meta-info and returns it as
	// a pointer to a **hashable** struct.
	CollectExtraSampleMeta(trace *libpf.Trace, meta *TraceEventMeta) any

	// ExtraSampleAttrs is called when the reporter populates the Sample struct
	// before sending it out. Attributes returned from this function are added
	// as Sample attributes. `meta` receives the pointer that was returned from
	// CollectExtraSampleMeta.
	ExtraSampleAttrs(attrMgr *AttrTableManager, meta any) []int32
}

// DirectSampleAttrProducer is an optional fast-path interface implemented by
// SampleAttrProducer types to append attribute indices directly into dst,
// avoiding intermediate []int32 allocations.
type DirectSampleAttrProducer interface {
	AppendExtraSampleAttrs(dst pcommon.Int32Slice, attrMgr *AttrTableManager, meta any)
}

type attrValueKind uint8

const (
	attrKindStr attrValueKind = iota
	attrKindInt
	attrKindHex64
)

type attrTableKey struct {
	key  attribute.Key
	str  string
	num  int64
	kind attrValueKind
}

// AttrTableManager maintains index allocation and deduplication for attribute tables.
type AttrTableManager struct {
	// indices maps typed attribute keys to indices in the attribute table (0 allocs on lookup).
	indices map[attrTableKey]int32

	// strSet to read and write strings from the string table
	strSet orderedset.OrderedSet[string]

	// attrTable being populated.
	attrTable pprofile.KeyValueAndUnitSlice
}

func NewAttrTableManager(strSet orderedset.OrderedSet[string], attrTable pprofile.KeyValueAndUnitSlice) *AttrTableManager {
	return &AttrTableManager{
		indices:   make(map[attrTableKey]int32),
		strSet:    strSet,
		attrTable: attrTable,
	}
}

// AppendInt adds the index for the given integer attribute to an attribute index slice.
func (m *AttrTableManager) AppendInt(
	attrs pcommon.Int32Slice, key attribute.Key, value int64,
) {
	attrs.Append(m.getOrInsertInt(key, value))
}

// AppendOptionalString adds the index for the given string attribute to an
// attribute index slice if it is non-empty.
func (m *AttrTableManager) AppendOptionalString(
	attrs pcommon.Int32Slice, key attribute.Key, value string,
) {
	if value == "" {
		return
	}
	attrs.Append(m.getOrInsertStr(key, value))
}

// AppendOptionalHex64 adds the index for a non-zero uint64 formatted lazily as
// 16 lowercase hex characters (zero allocations on cache hit).
func (m *AttrTableManager) AppendOptionalHex64(
	attrs pcommon.Int32Slice, key attribute.Key, value uint64,
) {
	if value == 0 {
		return
	}
	attrs.Append(m.getOrInsertHex64(key, value))
}

func (m *AttrTableManager) getOrInsertInt(key attribute.Key, value int64) int32 {
	k := attrTableKey{key: key, num: value, kind: attrKindInt}
	if idx, exists := m.indices[k]; exists {
		return idx
	}
	newIndex := int32(m.attrTable.Len())
	a := m.attrTable.AppendEmpty()
	a.SetKeyStrindex(m.strSet.Add(string(key)))
	a.Value().SetInt(value)
	m.indices[k] = newIndex
	return newIndex
}

func (m *AttrTableManager) getOrInsertStr(key attribute.Key, value string) int32 {
	k := attrTableKey{key: key, str: value, kind: attrKindStr}
	if idx, exists := m.indices[k]; exists {
		return idx
	}
	newIndex := int32(m.attrTable.Len())
	a := m.attrTable.AppendEmpty()
	a.SetKeyStrindex(m.strSet.Add(string(key)))
	a.Value().SetStr(value)
	m.indices[k] = newIndex
	return newIndex
}

func (m *AttrTableManager) getOrInsertHex64(key attribute.Key, value uint64) int32 {
	k := attrTableKey{key: key, num: int64(value), kind: attrKindHex64}
	if idx, exists := m.indices[k]; exists {
		return idx
	}
	var raw [8]byte
	var dst [16]byte
	binary.BigEndian.PutUint64(raw[:], value)
	hex.Encode(dst[:], raw[:])

	newIndex := int32(m.attrTable.Len())
	a := m.attrTable.AppendEmpty()
	a.SetKeyStrindex(m.strSet.Add(string(key)))
	a.Value().SetStr(string(dst[:]))
	m.indices[k] = newIndex
	return newIndex
}
