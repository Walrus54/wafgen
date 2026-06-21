package inference

import (
	"context"
	"regexp"
	"testing"

	"github.com/Walrus54/wafgen/internal/domain/model"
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
			wantRegex: `^[a-f0-9]{8}$`,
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

// observeProfile drives values through the real Observe path so Seen > 0 and
// the whole-stream aggregates (ClassUnion / AllInteger / AllUUID / rune-length)
// are populated exactly as in production.
func observeProfile(t *testing.T, name string, values ...string) *model.EndpointProfile {
	t.Helper()
	prof := model.NewEndpointProfile(model.EndpointKey{Method: "GET", Endpoint: "/x"})
	for _, v := range values {
		prof.Observe(&model.ParsedRequest{
			Method: "GET", Endpoint: "/x",
			Parameters: []model.Parameter{{Name: name, Value: v, Source: model.ParamQuery}},
		})
	}
	return prof
}

// A whitelist must accept every value it trained on. Non-ASCII / control bytes
// used to collapse to `[\x20-\x7e]`, which rejected the very value that set the
// clsOther bit; byte-vs-rune length bounds rejected multibyte values too.
func TestInferAcceptsObservedValues(t *testing.T) {
	cases := map[string][]string{
		"cyrillic":   {"Москва", "Питер", "Казань"},
		"emoji":      {"a🔥b", "c🚀d"},
		"accented":   {"café", "naïve", "résumé"},
		"controlled": {"line1\tline2", "a\nb"},
		"mixed":      {"user_42", "Ωmega-7"},
	}
	eng := New()
	for name, vals := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := eng.Infer(context.Background(), observeProfile(t, name, vals...))
			if err != nil {
				t.Fatal(err)
			}
			if len(out.Constraints) != 1 {
				t.Fatalf("want 1 constraint, got %d", len(out.Constraints))
			}
			rx := out.Constraints[0].Regex
			re, err := regexp.Compile(rx)
			if err != nil {
				t.Fatalf("compile %q: %v", rx, err)
			}
			for _, v := range vals {
				if !re.MatchString(v) {
					t.Fatalf("regex %q rejects trained value %q", rx, v)
				}
			}
		})
	}
}

// Aggregates fold over the full stream, not the Values reservoir, so a single
// non-matching value anywhere disqualifies the integer/UUID shortcut even if it
// would have been evicted from a small sample.
func TestInferAggregatesUseFullStream(t *testing.T) {
	eng := New()
	prof := model.NewEndpointProfileWithSampler(
		model.EndpointKey{Method: "GET", Endpoint: "/x"},
		model.SamplerConfig{ReservoirSize: 2, MaxDistinct: 2},
	)
	// Many integers then one non-integer; with a 2-slot reservoir the outlier
	// would likely be absent from Values, but AllInteger must still be false.
	for _, v := range []string{"1", "2", "3", "4", "5", "x9"} {
		prof.Observe(&model.ParsedRequest{
			Method: "GET", Endpoint: "/x",
			Parameters: []model.Parameter{{Name: "p", Value: v, Source: model.ParamQuery}},
		})
	}
	out, _ := eng.Infer(context.Background(), prof)
	got := out.Constraints[0].Regex
	if got == `^\d{1,2}$` || regexp.MustCompile(`^\^\\d`).MatchString(got) {
		t.Fatalf("outlier ignored: classified as integer, regex=%q", got)
	}
	re := regexp.MustCompile(got)
	if !re.MatchString("x9") {
		t.Fatalf("regex %q rejects trained outlier x9", got)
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
