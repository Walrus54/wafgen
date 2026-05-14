package model

import (
	"fmt"
	"testing"
)

func TestReservoirBoundsValues(t *testing.T) {
	prof := NewEndpointProfileWithSampler(
		EndpointKey{Method: "GET", Endpoint: "/x"},
		SamplerConfig{ReservoirSize: 64, MaxDistinct: 8},
	)
	for i := 0; i < 10000; i++ {
		prof.Observe(&ParsedRequest{
			Method:   "GET",
			Endpoint: "/x",
			Parameters: []Parameter{{
				Name:   "p",
				Value:  fmt.Sprintf("val-%d", i),
				Source: ParamQuery,
			}},
		})
	}
	pp := prof.Parameters[paramID{Source: ParamQuery, Name: "p"}]
	if pp == nil {
		t.Fatal("parameter profile missing")
	}
	if got := len(pp.Values); got > 64 {
		t.Errorf("reservoir exceeded cap: len=%d, want ≤64", got)
	}
	if pp.Seen != 10000 {
		t.Errorf("Seen = %d, want 10000", pp.Seen)
	}
	if pp.MinLen == 0 {
		t.Errorf("MinLen should be > 0; got %d", pp.MinLen)
	}
	if pp.MaxLen < pp.MinLen {
		t.Errorf("MaxLen (%d) < MinLen (%d)", pp.MaxLen, pp.MinLen)
	}
	if !pp.DistinctOverflow {
		t.Errorf("Distinct should have overflowed past MaxDistinct=8")
	}
	if pp.Distinct != nil {
		t.Errorf("Distinct should be released after overflow; still has %d entries", len(pp.Distinct))
	}
}

func TestEnumDetectedBeforeOverflow(t *testing.T) {
	prof := NewEndpointProfileWithSampler(
		EndpointKey{Method: "GET", Endpoint: "/x"},
		SamplerConfig{MaxDistinct: 8},
	)
	// 1000 observations but only 3 distinct values — must not overflow.
	for i := 0; i < 1000; i++ {
		v := []string{"asc", "desc", "rand"}[i%3]
		prof.Observe(&ParsedRequest{
			Method:     "GET",
			Endpoint:   "/x",
			Parameters: []Parameter{{Name: "order", Value: v, Source: ParamQuery}},
		})
	}
	pp := prof.Parameters[paramID{Source: ParamQuery, Name: "order"}]
	if pp.DistinctOverflow {
		t.Fatal("3 distinct values should NOT overflow MaxDistinct=8")
	}
	if got := len(pp.Distinct); got != 3 {
		t.Errorf("Distinct size = %d, want 3", got)
	}
}

func TestMaxBodySizeTracksObservedMaximum(t *testing.T) {
	prof := NewEndpointProfile(EndpointKey{Method: "POST", Endpoint: "/x"})
	sizes := []int{128, 0, 4096, 512, 4097, 200}
	for _, n := range sizes {
		prof.Observe(&ParsedRequest{Method: "POST", Endpoint: "/x", BodyLen: n})
	}
	if got := prof.MaxBodySize; got != 4097 {
		t.Errorf("MaxBodySize = %d, want 4097", got)
	}
}

func TestMaxBodySizeStaysZeroForBodyless(t *testing.T) {
	prof := NewEndpointProfile(EndpointKey{Method: "GET", Endpoint: "/x"})
	for i := 0; i < 5; i++ {
		prof.Observe(&ParsedRequest{Method: "GET", Endpoint: "/x", BodyLen: 0})
	}
	if prof.MaxBodySize != 0 {
		t.Errorf("MaxBodySize = %d, want 0 (no body observed)", prof.MaxBodySize)
	}
}

func TestDeterministicReservoir(t *testing.T) {
	build := func() *ParameterProfile {
		prof := NewEndpointProfileWithSampler(
			EndpointKey{Method: "GET", Endpoint: "/y"},
			SamplerConfig{ReservoirSize: 16},
		)
		for i := 0; i < 200; i++ {
			prof.Observe(&ParsedRequest{
				Method:   "GET",
				Endpoint: "/y",
				Parameters: []Parameter{{
					Name:   "p",
					Value:  fmt.Sprintf("v-%d", i),
					Source: ParamQuery,
				}},
			})
		}
		return prof.Parameters[paramID{Source: ParamQuery, Name: "p"}]
	}
	a, b := build(), build()
	if len(a.Values) != len(b.Values) {
		t.Fatalf("nondeterministic reservoir length: %d vs %d", len(a.Values), len(b.Values))
	}
	for i := range a.Values {
		if a.Values[i] != b.Values[i] {
			t.Fatalf("reservoir slot %d differs: %q vs %q", i, a.Values[i], b.Values[i])
		}
	}
}
