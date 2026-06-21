package inference

import (
	"context"
	"testing"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

func observeAll(prof *model.EndpointProfile, name string, src model.ParamSource, values []string) {
	for _, v := range values {
		prof.Observe(&model.ParsedRequest{
			Method: "GET", Endpoint: "/x", RawPath: "/x",
			Parameters: []model.Parameter{{Name: name, Value: v, Source: src}},
		})
	}
}

// freeText is 32 distinct natural review-comment values with the mixed case,
// digits and light punctuation real free text carries. The variety yields far
// more than the template cap of token shapes, so inference lands on the
// permissive class-union fallback — exactly where Layer C applies — and the
// broad class union makes that regex leak structurally-different payloads.
var freeText = []string{
	"Great product, 5 stars!", "Works as described, thanks.",
	"Fast shipping; good quality.", "Not what I expected, but ok.",
	"Excellent value for the price!", "Would buy again, very happy.",
	"The color is nice and bright.", "A bit small, still useful.",
	"Arrived on time, well packed.", "Does the job, no complaints.",
	"Better than I thought it'd be.", "Comfortable and easy to use.",
	"My kids love this so much!", "Perfect size for my desk.",
	"Sturdy build, feels premium.", "Battery lasts all day long.",
	"Simple setup, right out of box.", "Looks exactly like the photo.",
	"Great gift for any occasion.", "Holds up after 6 months of use.",
	"Soft material, very breathable.", "Bright screen, sharp picture!",
	"Quiet motor, barely any noise.", "Fits perfectly in my bag.",
	"Smells fresh and very clean.", "Light weight, easy to carry.",
	"Good grip, does not slip.", "Warm and cozy for winter.",
	"Crisp sound, clear treble.", "Smooth finish, no rough edges.",
	"Handy little tool to have!", "Tastes great and very filling.",
}

func TestEngineAttachesDistToFreeTextFallback(t *testing.T) {
	prof := model.NewEndpointProfile(model.EndpointKey{Method: "GET", Endpoint: "/x"})
	observeAll(prof, "q", model.ParamQuery, freeText)

	e := New()
	e.EmitDist = true
	rules, err := e.Infer(context.Background(), prof)
	if err != nil {
		t.Fatal(err)
	}
	c := rules.Constraints[0]
	if c.Kind != model.ConstraintRegex || c.Dist == nil {
		t.Fatalf("expected permissive fallback with a Dist model, got kind=%v dist=%v", c.Kind, c.Dist)
	}
	// Soundness: no training value is ever flagged (Threshold ≥ training max).
	for _, v := range freeText {
		if c.Dist.Anomalous(v) {
			t.Errorf("Dist flagged a training value %q (score %.3f > %.3f)", v, c.Dist.Score(v), c.Dist.Threshold)
		}
	}
	// The distributional layer flags injection payloads whose class-transition
	// profile is clearly unlike the training register. The char-class model is
	// deliberately coarse — a payload mimicking the training distribution can
	// still evade it (see positive-WAF limits) — so this asserts the
	// structurally-obvious injections, not the full corpus.
	for _, atk := range []string{
		`' OR '1'='1`,
		`1'; DROP TABLE users--`,
		`../../etc/passwd`,
		`{{7*7}}`,
		`*)(uid=*))(|(uid=*`,
		`<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>`,
	} {
		if !c.Dist.Anomalous(atk) {
			t.Errorf("Dist failed to flag %q (score %.3f, threshold %.3f)", atk, c.Dist.Score(atk), c.Dist.Threshold)
		}
	}
}

func TestEngineNoDistByDefault(t *testing.T) {
	prof := model.NewEndpointProfile(model.EndpointKey{Method: "GET", Endpoint: "/x"})
	observeAll(prof, "q", model.ParamQuery, freeText)
	if c := inferOne(t, freeText); c.Dist != nil {
		t.Error("default engine (EmitDist off) must not attach a Dist model")
	}
}

func TestEngineNoDistOnTightFields(t *testing.T) {
	// Integer field: tight constraint, no permissive fallback, so no Dist even
	// with the layer enabled.
	ints := make([]string, 0, 40)
	for i := 0; i < 40; i++ {
		ints = append(ints, itoa(1000+i))
	}
	prof := model.NewEndpointProfile(model.EndpointKey{Method: "GET", Endpoint: "/x"})
	observeAll(prof, "id", model.ParamQuery, ints)
	e := New()
	e.EmitDist = true
	rules, err := e.Infer(context.Background(), prof)
	if err != nil {
		t.Fatal(err)
	}
	if c := rules.Constraints[0]; c.Dist != nil {
		t.Errorf("integer field must not get a Dist model, kind=%v", c.Kind)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
