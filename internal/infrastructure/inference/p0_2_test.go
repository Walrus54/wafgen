package inference

import (
	"context"
	"regexp"
	"testing"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

// profileFromValues builds an EndpointProfile with one query parameter carrying
// the given values, exercising the same online folds the live profiler feeds the
// engine. Seen is set so sampleComplete() is true (no eviction).
func profileFromValues(name string, values []string) *model.EndpointProfile {
	prof := model.NewEndpointProfile(model.EndpointKey{Method: "GET", Endpoint: "/x"})
	for _, v := range values {
		prof.Observe(&model.ParsedRequest{
			Method: "GET", Endpoint: "/x", RawPath: "/x",
			Parameters: []model.Parameter{{Name: name, Value: v, Source: model.ParamQuery}},
		})
	}
	prof.Hits = uint64(len(values))
	return prof
}

func regexFor(t *testing.T, values []string) string {
	t.Helper()
	e := New()
	e.EmitSchema = false
	rules, err := e.Infer(context.Background(), profileFromValues("p", values))
	if err != nil {
		t.Fatal(err)
	}
	if len(rules.Constraints) != 1 {
		t.Fatalf("want 1 constraint, got %d", len(rules.Constraints))
	}
	return matchableRegex(rules.Constraints[0])
}

// TestSafePunctFallbackRejectsInjection is the core P0-2 guarantee: a field whose
// legitimate values carry only benign punctuation (':' '@' ',') no longer renders
// the wide [\x20-\x7e] fallback, so it rejects injection payloads while still
// accepting every training value. These values are deliberately high-cardinality
// and multi-shape so they fall through enum/template to the class-union fallback.
func TestSafePunctFallbackRejectsInjection(t *testing.T) {
	train := []string{
		"user:alice@host", "admin:bob@host", "guest:carol@node",
		"svc:dave@gw", "op:erin@edge", "root:frank@core",
		"ci:grace@build", "qa:heidi@lab", "dev:ivan@box",
		"sre:judy@rack", "net:mallory@hub", "db:oscar@store",
	}
	rx := regexFor(t, train)

	if rx == `^[\x20-\x7e]{1,64}$` || regexp.MustCompile(`\\x20-\\x7e`).MatchString(rx) {
		t.Fatalf("fallback still renders the wide printable range: %s", rx)
	}
	re := regexp.MustCompile(rx)
	for _, v := range train {
		if !re.MatchString(v) {
			t.Errorf("training value rejected by %s: %q", rx, v)
		}
	}
	for _, atk := range []string{
		`<script>alert(1)</script>`, `' OR '1'='1`, `$(whoami)`, `{{7*7}}`, `; cat /etc/passwd`,
	} {
		if re.MatchString(atk) {
			t.Errorf("injection payload accepted by %s: %q", rx, atk)
		}
	}
	if !RejectsAll(rx) {
		t.Errorf("constraint %s leaks the attack corpus despite only benign punctuation in training", rx)
	}
}

// TestInjPunctFieldStillLeaks pins the honest boundary: a genuine free-text field
// whose legitimate values DO contain injection punctuation (apostrophes, parens)
// cannot be narrowed without rejecting that legitimate data, so its class-union
// fallback still leaks — this is exactly the case the distributional layer
// (Layer C) exists to cover, not the regex.
func TestInjPunctFieldStillLeaks(t *testing.T) {
	train := []string{
		"it's great (really)", "don't buy (broken)", "can't recommend (sadly)",
		"love it (a lot)", "works (mostly)", "meh (whatever)",
		"fine (i guess)", "great (5 stars)", "bad (1 star)", "ok (3 stars)",
		"nice (would buy)", "poor (returned)",
	}
	rx := regexFor(t, train)
	re := regexp.MustCompile(rx)
	for _, v := range train {
		if !re.MatchString(v) {
			t.Errorf("legitimate free-text rejected by %s: %q", rx, v)
		}
	}
	// Honest: this field admits SQLi-shaped punctuation because its own data did.
	if RejectsAll(rx) {
		t.Logf("note: %s happens to reject the corpus; boundary test is informational", rx)
	}
}

// TestSafePunctDoesNotAdmitInjPunct verifies the class split at the renderer
// level: ClassPrintable alone must not render any injection metacharacter.
func TestSafePunctDoesNotAdmitInjPunct(t *testing.T) {
	body := regexForClass(clsLowerHex | clsLowerAlpha | clsPrintable)
	re := regexp.MustCompile("^" + body + "+$")
	for _, bad := range []string{"<", ">", "'", "\"", ";", "(", ")", "{", "}", "|", "$", "&", "`"} {
		if re.MatchString(bad) {
			t.Errorf("safe-punct render %q wrongly admits injection char %q", body, bad)
		}
	}
	for _, ok := range []string{"a", "z", ":", "@", ",", "!", "#", "?"} {
		if !re.MatchString(ok) {
			t.Errorf("safe-punct render %q wrongly rejects benign char %q", body, ok)
		}
	}
}
