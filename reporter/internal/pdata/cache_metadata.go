// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package pdata // import "go.opentelemetry.io/ebpf-profiler/reporter/internal/pdata"

import (
	"go.opentelemetry.io/collector/pdata/pprofile"

	"go.opentelemetry.io/ebpf-profiler/reporter/internal/orderedset"
	"go.opentelemetry.io/ebpf-profiler/reporter/samples"
)

func setProfileHeader(
	profile pprofile.Profile,
	stringSet orderedset.OrderedSet[string],
	attrMgr *samples.AttrTableManager,
	profileType *samples.TypeMetadata,
	samplesPerSecond int,
) {
	if period := profileType.EffectivePeriod(); period > 0 {
		profile.SetPeriod(period)
	} else if profileType.PeriodType != "" {
		profile.SetPeriod(1e9 / int64(samplesPerSecond))
	}
	if profileType.PeriodType != "" {
		pt := profile.PeriodType()
		pt.SetTypeStrindex(stringSet.Add(profileType.PeriodType))
		pt.SetUnitStrindex(stringSet.Add(profileType.PeriodUnit))
	}
	if profileType.PMUEvent != "" {
		attrMgr.AppendOptionalString(profile.AttributeIndices(),
			samples.AttrUarchPMUEvent, profileType.PMUEvent)
		attrMgr.AppendOptionalString(profile.AttributeIndices(),
			samples.AttrUarchAttributionPrecision,
			samples.AttributionPrecision(profileType.EffectivePreciseIP()))
	}
	st := profile.SampleType()
	st.SetTypeStrindex(stringSet.Add(profileType.SampleType))
	st.SetUnitStrindex(stringSet.Add(profileType.SampleUnit))
}
