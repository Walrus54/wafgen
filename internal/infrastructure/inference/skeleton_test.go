package inference

import (
	"context"
	"regexp"
	"testing"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

// legitComments is a free-text corpus that genuinely uses injection punctuation
// (apostrophes in contractions, parenthetical asides) — exactly the permissive
// case where a class-union admits `' ( )` anywhere and an injection built from
// the same characters slips through. There are enough values to clear the
// engine's SkeletonMinSamples gate, but only a handful of distinct skeletons.
var legitComments = []string{
	"it's great", "don't buy this", "she's happy", "can't wait", "won't break",
	"i love it", "works as expected", "what a deal", "highly recommend",
	"love it (really)", "good value (mostly)", "nice product (a gift)",
	"that's it's best", "you're the best", "it's fine (i guess)",
	"we'll see", "they're solid", "could've been better", "should've waited",
	"a great buy", "no complaints here", "fast shipping", "would buy again",
	"it's okay", "not bad at all", "perfect for me", "exactly as described",
	"can't recommend enough", "she'll love it", "he's pleased",
	"five stars", "best i've owned", "really nice (truly)",
}

// shapeAccepts compiles an anchored regex and reports whether it matches v.
func shapeAccepts(t *testing.T, rx, v string) bool {
	t.Helper()
	re, err := regexp.Compile(rx)
	if err != nil {
		t.Fatalf("compile %q: %v", rx, err)
	}
	return re.MatchString(v)
}

func TestSkeletonClosedWorld(t *testing.T) {
	benign := regexForClass(classOf(joinAll(legitComments)) &^ clsInjPunct)
	rx, ok := skeletonRegex(legitComments, benign, 16, 64)
	if !ok {
		t.Fatal("skeletonRegex declined a well-formed free-text corpus")
	}

	// Positive preservation: every training value is accepted.
	for _, v := range legitComments {
		if !shapeAccepts(t, rx, v) {
			t.Fatalf("skeleton %q rejects training value %q", rx, v)
		}
	}

	// Held-out prose sharing a learned skeleton is accepted.
	for _, v := range []string{"it's nice", "great find (truly)", "they're good"} {
		if !shapeAccepts(t, rx, v) {
			t.Errorf("skeleton rejects held-out legit %q", v)
		}
	}

	// Injections whose metacharacter arrangement never appeared in legit text
	// are rejected — the whole point of the layer.
	for _, payload := range []string{
		`' OR '1'='1`,
		`admin'--`,
		`<script>alert(1)</script>`,
		`<img src=x onerror=alert(1)>`,
		`$(whoami)`,
		`{"$ne": null}`,
		`*)(uid=*))(|(uid=*`,
	} {
		if shapeAccepts(t, rx, payload) {
			t.Errorf("skeleton %q leaks injection payload %q", rx, payload)
		}
	}
}

// The class-union fallback for the same corpus admits every injection above,
// because they reuse its alphabet. This pins the layer's contribution: the
// skeleton rejects what the union it replaces accepts.
func TestSkeletonTighterThanClassUnion(t *testing.T) {
	cls := classOf(joinAll(legitComments))
	union := `^` + regexForClass(cls) + `*$`
	// Built only from the legit alphabet (lowercase, space, quote, parens) but
	// arranged as an injection — the class-union admits it; the skeleton must not.
	const inAlphabetInjection = `') or ('`
	if !shapeAccepts(t, union, inAlphabetInjection) {
		t.Fatal("precondition: class-union should accept the in-alphabet injection")
	}
	benign := regexForClass(cls &^ clsInjPunct)
	rx, ok := skeletonRegex(legitComments, benign, 16, 64)
	if !ok {
		t.Fatal("skeletonRegex declined")
	}
	if shapeAccepts(t, rx, inAlphabetInjection) {
		t.Fatal("skeleton no tighter than the class-union it replaces")
	}
}

// Too many distinct skeletons ⇒ the closed-world set would not generalise, so
// the layer abstains and the caller keeps the looser-but-sound fallback.
func TestSkeletonAbstainsOnHighVariety(t *testing.T) {
	var noisy []string
	for i, sep := range []rune{'\'', '"', '(', ')', ';', '<', '>', '[', ']', '{', '}', '|', '&', '*', '%', '$'} {
		// Each value places a different structural rune at a different position,
		// so every value yields a unique skeleton.
		noisy = append(noisy, "ab"+string(sep)+"cd")
		_ = i
	}
	if _, ok := skeletonRegex(noisy, "[a-z]", 4, 8); ok {
		t.Fatal("skeletonRegex should abstain when skeletons exceed maxFingerprints")
	}
}

// Engine level: the skeleton engages on a free-text field that used injection
// punctuation (fields whose alphabet excludes it already get a tight class-union
// — see TestEngineInfer "alphanumeric tokens", which the skeleton leaves alone).
func TestEngineSkeletonEngagement(t *testing.T) {
	eng := New()
	freeText := eng.constraintFor(&model.ParameterProfile{
		Name: "comment", Source: model.ParamForm, Values: legitComments,
	})
	if shapeAccepts(t, freeText.Regex, `') or ('`) {
		t.Errorf("free-text constraint %q leaks in-alphabet injection (skeleton not engaged)", freeText.Regex)
	}
}

// Under reservoir eviction the skeleton set is folded online over the full
// stream (ParameterProfile.Skeletons), so the layer must STILL engage — a
// 3-slot reservoir can't hold the corpus, yet the closed-world skeleton must be
// built from every observed value and still reject an in-alphabet injection.
func TestSkeletonEvictionUsesOnlineSet(t *testing.T) {
	prof := model.NewEndpointProfileWithSampler(
		model.EndpointKey{Method: "POST", Endpoint: "/c"},
		model.SamplerConfig{ReservoirSize: 3},
	)
	for _, v := range legitComments {
		prof.Observe(&model.ParsedRequest{
			Method: "POST", Endpoint: "/c", RawPath: "/c",
			Parameters: []model.Parameter{{Name: "comment", Value: v, Source: model.ParamForm}},
		})
	}
	rules, err := New().Infer(context.Background(), prof)
	if err != nil {
		t.Fatal(err)
	}
	rx := rules.Constraints[0].Regex
	// Skeleton engaged (not the looser class-union): an in-alphabet injection is
	// rejected even though the reservoir held only 3 of the values.
	if shapeAccepts(t, rx, `') or ('`) {
		t.Errorf("under eviction the skeleton did not engage: %q leaks in-alphabet injection", rx)
	}
	// And every observed value is still accepted (online bounds are sound).
	for _, v := range legitComments {
		if !shapeAccepts(t, rx, v) {
			t.Errorf("regex %q rejects observed value %q", rx, v)
		}
	}
}

func joinAll(xs []string) string {
	s := ""
	for _, x := range xs {
		s += x
	}
	return s
}
