package inference

import (
	"context"
	"regexp"
	"testing"

	"github.com/walrus/wafcurs/internal/domain/model"
)

func TestEngineInfer(t *testing.T) {
	cases := []struct {
		name      string
		values    []string
		wantKind  model.ConstraintKind
		wantRegex string   // for ConstraintRegex / ConstraintInteger
		wantEnum  []string // for ConstraintEnum
	}{
		{
			name:     "small literal set → enum",
			values:   []string{"asc", "desc", "asc", "desc", "asc"},
			wantKind: model.ConstraintEnum,
			wantEnum: []string{"asc", "desc"},
		},
		{
			name:      "pure digits → integer regex",
			values:    []string{"1", "42", "9999", "7", "10001", "55", "8", "13", "2", "100"},
			wantKind:  model.ConstraintInteger,
			wantRegex: `^\d{1,5}$`,
		},
		{
			name:      "canonical UUID set → uuid regex",
			values:    []string{"550e8400-e29b-41d4-a716-446655440000", "f47ac10b-58cc-4372-a567-0e02b2c3d479", "16fd2706-8baf-433b-82eb-8c7fada847da", "6ba7b810-9dad-11d1-80b4-00c04fd430c8", "00112233-4455-6677-8899-aabbccddeeff", "12345678-1234-1234-1234-123456789012", "00000000-0000-0000-0000-000000000001", "ffffffff-ffff-ffff-ffff-ffffffffffff", "deadbeef-dead-beef-dead-beefdeadbeef", "cafebabe-cafe-babe-cafe-babecafebabe"},
			wantKind:  model.ConstraintRegex,
			wantRegex: `^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`,
		},
		{
			name:      "lowercase hex strings",
			values:    []string{"deadbeef", "cafebabe", "0123abcd", "ffffffff", "abcdef01", "12345678", "fedcba98", "01234567", "a1b2c3d4", "e5f6a7b8"},
			wantKind:  model.ConstraintRegex,
			wantRegex: `^[a-f0-9]{8,8}$`,
		},
		{
			name:      "alphanumeric tokens",
			values:    []string{"abc123XYZ", "qwe456RTY", "zzz999AAA", "mix1mix2OK", "tokA1B2C3", "rndXYZ789", "ZZZ000aaa", "Q1W2E3R4T5", "fooBAR42", "lorem1ipsum"},
			wantKind:  model.ConstraintRegex,
			wantRegex: `^[a-zA-Z0-9]{8,11}$`,
		},
	}

	eng := New()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pp := &model.ParameterProfile{Name: "p", Source: model.ParamQuery, Values: tc.values}
			c := eng.constraintFor(pp)

			if c.Kind != tc.wantKind {
				t.Fatalf("kind = %d, want %d", c.Kind, tc.wantKind)
			}
			switch tc.wantKind {
			case model.ConstraintEnum:
				if !equalStrings(c.Enum, tc.wantEnum) {
					t.Fatalf("enum = %v, want %v", c.Enum, tc.wantEnum)
				}
			case model.ConstraintRegex, model.ConstraintInteger:
				if c.Regex != tc.wantRegex {
					t.Fatalf("regex = %q, want %q", c.Regex, tc.wantRegex)
				}
				// The synthesised regex must actually accept every training value.
				re, err := regexp.Compile(c.Regex)
				if err != nil {
					t.Fatalf("compile %q: %v", c.Regex, err)
				}
				for _, v := range tc.values {
					if !re.MatchString(v) {
						t.Fatalf("regex %q rejects training value %q", c.Regex, v)
					}
				}
			}
		})
	}
}

func TestEngineInferDeterministic(t *testing.T) {
	// Same input twice → identical output. The thesis depends on this.
	build := func() *model.EndpointProfile {
		prof := model.NewEndpointProfile(model.EndpointKey{Method: "POST", Endpoint: "/users"})
		samples := []*model.ParsedRequest{
			{Method: "POST", Endpoint: "/users", Parameters: []model.Parameter{
				{Name: "role", Value: "admin", Source: model.ParamForm},
				{Name: "id", Value: "1", Source: model.ParamForm},
			}},
			{Method: "POST", Endpoint: "/users", Parameters: []model.Parameter{
				{Name: "role", Value: "user", Source: model.ParamForm},
				{Name: "id", Value: "2", Source: model.ParamForm},
			}},
			{Method: "POST", Endpoint: "/users", Parameters: []model.Parameter{
				{Name: "role", Value: "admin", Source: model.ParamForm},
				{Name: "id", Value: "3", Source: model.ParamForm},
			}},
		}
		for _, r := range samples {
			prof.Observe(r)
		}
		return prof
	}
	eng := New()
	a, _ := eng.Infer(context.Background(), build())
	b, _ := eng.Infer(context.Background(), build())
	if len(a.Constraints) != len(b.Constraints) {
		t.Fatalf("constraint count differs: %d vs %d", len(a.Constraints), len(b.Constraints))
	}
	for i := range a.Constraints {
		if a.Constraints[i].ParamName != b.Constraints[i].ParamName {
			t.Fatalf("order differs at %d: %q vs %q", i, a.Constraints[i].ParamName, b.Constraints[i].ParamName)
		}
		if a.Constraints[i].Regex != b.Constraints[i].Regex {
			t.Fatalf("regex differs at %d: %q vs %q", i, a.Constraints[i].Regex, b.Constraints[i].Regex)
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
