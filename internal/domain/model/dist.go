package model

import (
	"math"
	"math/bits"
)

// NumCharClasses is the number of disjoint atoms in CharClass (ClassDigit ..
// ClassNonASCII). Classify returns exactly one atom, so any value maps to a
// sequence of indices in [0, NumCharClasses). A guard test asserts this stays
// in sync with the CharClass enum.
const NumCharClasses = 15

// classIndex maps a single-atom CharClass (a Classify result) to its ordinal in
// [0, NumCharClasses). The START sentinel used by the Markov model is the extra
// row at index NumCharClasses.
func classIndex(c CharClass) int {
	return bits.TrailingZeros16(uint16(c))
}

// CharMarkov is a deterministic order-1 Markov model over character classes —
// the distributional layer (Layer C) of the positive model. It exists for the
// free-text parameters (search boxes, comments) where a per-value regex
// degrades to a permissive class union that both accepts the legitimate data
// and leaks structurally-different attack payloads.
//
// It scores a value by the mean surprisal (negative log-probability) of its
// class-transition sequence under a Laplace-smoothed transition table learned
// from legitimate values. A value whose score exceeds Threshold has transitions
// rare or unseen in training — e.g. the punctuation-dense shape of an injection
// payload inside an otherwise alphabetic field — and is flagged anomalous.
//
// The model is char-class level rather than raw byte, so its footprint is
// bounded ((K+1)·K counts, K == NumCharClasses) and it reuses the alphabet
// partition the rest of the engine already speaks. Threshold is the maximum
// score over the training values widened by a margin, so every training value
// passes by construction and legitimate variation in the same register gets
// headroom; the margin is the false-positive/recall knob a holdout set tunes.
//
// It is intentionally NOT exported to Coraza (no @rx/@within operator can
// evaluate a per-request log-likelihood); it is enforced by the Go matcher used
// for holdout coverage and adversarial evaluation, and measures how much extra
// attack discrimination the distributional layer buys over regex alone.
type CharMarkov struct {
	// rows is a (K+1)×K transition table flattened row-major: rows[i*K+j] is the
	// smoothed probability P(class j | class i), with row K the START state.
	rows      []float64
	Threshold float64
}

// NewCharMarkov learns a model from legitimate values. The Threshold is the
// maximum training score multiplied by (1 + margin); margin ≥ 0 trades recall
// for a lower false-positive rate (0 is the strict no-headroom setting). Returns
// nil when there is nothing to learn (no values, or no value carried a
// transition), so callers can treat "no distributional model" as a nil check.
func NewCharMarkov(values []string, margin float64) *CharMarkov {
	const K = NumCharClasses
	counts := make([]float64, (K+1)*K)
	any := false
	for _, v := range values {
		prev := K // START
		for _, r := range v {
			cur := classIndex(Classify(r))
			counts[prev*K+cur]++
			prev = cur
			any = true
		}
	}
	if !any {
		return nil
	}

	// Laplace add-1 smoothing per row, so an unseen transition costs a finite
	// (large) surprisal instead of +Inf.
	rows := make([]float64, (K+1)*K)
	for i := 0; i <= K; i++ {
		var total float64
		for j := 0; j < K; j++ {
			total += counts[i*K+j]
		}
		denom := total + float64(K)
		for j := 0; j < K; j++ {
			rows[i*K+j] = (counts[i*K+j] + 1) / denom
		}
	}

	m := &CharMarkov{rows: rows}
	var max float64
	for _, v := range values {
		if s := m.Score(v); s > max {
			max = s
		}
	}
	if margin < 0 {
		margin = 0
	}
	m.Threshold = max * (1 + margin)
	return m
}

// Score returns the mean per-transition surprisal of v under the model. An empty
// or single-class-free value (no transitions) scores 0.
func (m *CharMarkov) Score(v string) float64 {
	const K = NumCharClasses
	prev := K
	var sum float64
	var n int
	for _, r := range v {
		cur := classIndex(Classify(r))
		sum += -math.Log(m.rows[prev*K+cur])
		n++
		prev = cur
	}
	if n == 0 {
		return 0
	}
	return sum / float64(n)
}

// Anomalous reports whether v scores strictly above Threshold. Because Threshold
// is ≥ the training maximum, every training value is accepted.
func (m *CharMarkov) Anomalous(v string) bool {
	return m.Score(v) > m.Threshold
}
