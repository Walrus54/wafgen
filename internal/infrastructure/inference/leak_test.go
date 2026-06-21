package inference

import (
	"testing"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

func TestConstraintLeaks(t *testing.T) {
	cases := []struct {
		name      string
		c         model.Constraint
		wantLeak  bool
		wantCheck bool
	}{
		{
			name:      "integer rejects all",
			c:         model.Constraint{Kind: model.ConstraintInteger, Regex: `^\d{1,4}$`},
			wantLeak:  false,
			wantCheck: true,
		},
		{
			name:      "uuid regex rejects all",
			c:         model.Constraint{Kind: model.ConstraintRegex, Regex: canonicalUUIDRegex},
			wantLeak:  false,
			wantCheck: true,
		},
		{
			name:      "tight enum rejects all",
			c:         model.Constraint{Kind: model.ConstraintEnum, Enum: []string{"asc", "desc"}},
			wantLeak:  false,
			wantCheck: true,
		},
		{
			name:      "permissive printable fallback leaks",
			c:         model.Constraint{Kind: model.ConstraintRegex, Regex: `^[\x20-\x7e]{1,64}$`},
			wantLeak:  true,
			wantCheck: true,
		},
		{
			name:      "length-only constraint is not checkable",
			c:         model.Constraint{Kind: model.ConstraintLength, MaxLen: 64},
			wantLeak:  false,
			wantCheck: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			leaks, checkable := ConstraintLeaks(tc.c)
			if leaks != tc.wantLeak || checkable != tc.wantCheck {
				t.Errorf("got (leaks=%v, checkable=%v), want (%v, %v)", leaks, checkable, tc.wantLeak, tc.wantCheck)
			}
		})
	}
}

func TestMeasureLeak(t *testing.T) {
	rules := []*model.EndpointRules{{
		Constraints: []model.Constraint{
			{Kind: model.ConstraintInteger, Regex: `^\d+$`},                                                                        // ok
			{Kind: model.ConstraintRegex, Regex: `^[\x20-\x7e]{1,64}$`},                                                            // leaks
			{Kind: model.ConstraintRegex, Regex: `^[\x20-\x7e]{1,64}$`, Dist: model.NewCharMarkov([]string{"alpha", "beta"}, 0.5)}, // leaks, but has Dist
			{Kind: model.ConstraintLength, MaxLen: 10},                                                                             // not checkable
		},
	}}
	rep := MeasureLeak(rules)
	if rep.Checkable != 3 {
		t.Errorf("Checkable = %d, want 3", rep.Checkable)
	}
	if rep.Leaks != 2 {
		t.Errorf("Leaks = %d, want 2", rep.Leaks)
	}
	if rep.LeaksWithDist != 1 {
		t.Errorf("LeaksWithDist = %d, want 1", rep.LeaksWithDist)
	}
	if got := rep.Rate(); got < 0.66 || got > 0.67 {
		t.Errorf("Rate = %.3f, want ~0.667", got)
	}
}
