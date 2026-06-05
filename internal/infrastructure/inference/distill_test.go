package inference

import (
	"regexp"
	"testing"
)

func TestDistillBigramDeny(t *testing.T) {
	// A field of lowercase words with spaces: the only legit class transitions
	// are lower↔lower and lower↔space. Anything else (digits, punctuation,
	// case mixing, control bytes) is a forbidden bigram.
	train := []string{
		"alpha beta", "gamma delta", "epsilon zeta", "eta theta iota",
		"kappa lambda", "mu nu xi", "omicron pi rho", "sigma tau",
	}
	rx := distillBigramDeny(train)
	if rx == "" {
		t.Fatal("distillBigramDeny returned empty for a structured corpus")
	}
	re, err := regexp.Compile(rx)
	if err != nil {
		t.Fatalf("distilled regex does not compile: %v\n%s", err, rx)
	}

	// Legit held-out values use only seen transitions ⇒ no forbidden bigram.
	for _, v := range []string{"phi chi psi", "alpha omega"} {
		if re.MatchString(v) {
			t.Errorf("distilled deny matches legit value %q (false positive)", v)
		}
	}

	// Injections introduce transitions the field never showed (letter→digit,
	// letter→quote/paren/operator, etc.) and must be flagged.
	for _, atk := range []string{
		`' OR '1'='1`,
		`<script>alert(1)</script>`,
		`admin'--`,
		`../../etc/passwd`,
		`abc123`, // even a benign-looking case: lower→digit was never seen
	} {
		if !re.MatchString(atk) {
			t.Errorf("distilled deny misses anomalous value %q", atk)
		}
	}
}

// Determinism: identical input ⇒ byte-identical regex (the thesis invariant).
func TestDistillDeterministic(t *testing.T) {
	train := []string{"one two", "three four", "five six seven"}
	if a, b := distillBigramDeny(train), distillBigramDeny(train); a != b {
		t.Fatalf("non-deterministic distillation:\n%s\nvs\n%s", a, b)
	}
}

// No transitions (empty / single-rune values) ⇒ nothing to learn ⇒ no rule.
func TestDistillEmpty(t *testing.T) {
	if rx := distillBigramDeny(nil); rx != "" {
		t.Errorf("nil values should yield no rule, got %q", rx)
	}
	if rx := distillBigramDeny([]string{"", "a", "b"}); rx != "" {
		t.Errorf("transition-free values should yield no rule, got %q", rx)
	}
}
