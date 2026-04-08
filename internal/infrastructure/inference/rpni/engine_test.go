package rpni

import (
	"context"
	"regexp"
	"testing"

	"github.com/walrus/wafcurs/internal/domain/model"
)

func TestRPNISoundness(t *testing.T) {
	cases := map[string][]string{
		"enum-like":       {"asc", "desc"},
		"integer ids":     {"1", "42", "9999", "100", "55"},
		"hex tokens":      {"deadbeef", "cafebabe", "0123abcd", "ffffffff"},
		"prefixed tokens": {"tok_abc", "tok_xyz", "tok_qqq", "tok_zzz"},
		"semver":          {"1.0.0", "1.2.3", "2.0.0", "1.5.7"},
		"single value":    {"const"},
	}
	eng := New()
	for name, samples := range cases {
		t.Run(name, func(t *testing.T) {
			pp := &model.ParameterProfile{
				Name:   "p",
				Source: model.ParamQuery,
				Values: samples,
			}
			c := eng.constraintFor(pp)
			re, err := regexp.Compile(c.Regex)
			if err != nil {
				t.Fatalf("invalid regex %q: %v", c.Regex, err)
			}
			for _, v := range samples {
				if !re.MatchString(v) {
					t.Errorf("regex %q rejected training value %q (case %q)", c.Regex, v, name)
				}
			}
		})
	}
}

func TestRPNIGeneralisation(t *testing.T) {
	// Cyclic structure: increasing number of `a`s followed by `b`. k-tails
	// should collapse the chain of equivalent non-accept states with an
	// outgoing-on-`a`-and-`b` shape into a single self-looped state — the
	// canonical Trakhtenbrot example where state merging beats literal
	// enumeration. The lattice engine would emit `^[ab]{2,6}$`; RPNI gets
	// closer to the true language `^a+b$`.
	samples := []string{"ab", "aab", "aaab", "aaaab", "aaaaab"}
	eng := New()
	pp := &model.ParameterProfile{Name: "p", Source: model.ParamQuery, Values: samples}
	pp.MinLen, pp.MaxLen = 2, 6
	pp.Seen = uint64(len(samples))
	c := eng.constraintFor(pp)

	re, err := regexp.Compile(c.Regex)
	if err != nil {
		t.Fatalf("invalid regex %q: %v", c.Regex, err)
	}
	// Heldout values that follow the same shape — RPNI should accept them
	// even though they were not in the training set. (This is the entire
	// point of using state merging vs. enum literal matching.)
	holdout := []string{"aaaaaab", "aaaaaaab"}
	for _, v := range holdout {
		if !re.MatchString(v) {
			t.Errorf("RPNI failed to generalise; regex %q rejected holdout %q", c.Regex, v)
		}
	}
}

func TestRPNIDeterminism(t *testing.T) {
	samples := []string{"abc-1", "abc-2", "abc-3", "xyz-9", "xyz-8"}
	eng := New()
	build := func() string {
		pp := &model.ParameterProfile{Name: "p", Source: model.ParamQuery, Values: samples}
		return eng.constraintFor(pp).Regex
	}
	a, b := build(), build()
	if a != b {
		t.Errorf("RPNI nondeterministic: %q vs %q", a, b)
	}
}

func TestRPNIIntegrationViaInfer(t *testing.T) {
	prof := model.NewEndpointProfile(model.EndpointKey{Method: "GET", Endpoint: "/x"})
	for _, v := range []string{"a", "b", "a", "b", "c"} {
		prof.Observe(&model.ParsedRequest{
			Method:     "GET",
			Endpoint:   "/x",
			Parameters: []model.Parameter{{Name: "p", Value: v, Source: model.ParamQuery}},
		})
	}
	out, err := New().Infer(context.Background(), prof)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Constraints) != 1 {
		t.Fatalf("expected 1 constraint, got %d", len(out.Constraints))
	}
	re, err := regexp.Compile(out.Constraints[0].Regex)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"a", "b", "c"} {
		if !re.MatchString(v) {
			t.Errorf("training value %q rejected by %q", v, out.Constraints[0].Regex)
		}
	}
}
