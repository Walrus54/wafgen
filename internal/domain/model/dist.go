package model

import (
	"math"
	"math/bits"
)

// NumCharClasses is the number of disjoint atoms in CharClass (ClassDigit ..
// ClassInjPunct). Classify returns exactly one atom, so any value maps to a
// sequence of indices in [0, NumCharClasses). A guard test asserts this stays
// in sync with the CharClass enum.
const NumCharClasses = 16

// classIndex maps a single-atom CharClass (a Classify result) to its ordinal in
// [0, NumCharClasses). The START sentinel used by the Markov model is the extra
// row at index NumCharClasses.
func classIndex(c CharClass) int {
	return bits.TrailingZeros16(uint16(c))
}

// CharMarkov is a deterministic order-N Markov model over character classes —
// the distributional layer (Layer C) of the positive model. It exists for the
// free-text parameters (search boxes, comments) where a per-value regex
// degrades to a permissive class union that both accepts the legitimate data
// and leaks structurally-different attack payloads.
//
// It scores a value by the mean surprisal (negative log-probability) of its
// class-transition sequence under a Laplace-smoothed transition table learned
// from legitimate values, conditioning each class on the previous `order`
// classes. A value whose score exceeds Threshold has transitions rare or unseen
// in training — e.g. the punctuation-dense shape of an injection payload inside
// an otherwise alphabetic field — and is flagged anomalous. Order 1 is the
// minimal "grammar"; higher orders capture longer class patterns at the cost of
// a (K+1)^order × K table and a higher sample requirement to populate it.
//
// The model is char-class level rather than raw byte, so its footprint is
// bounded and it reuses the alphabet partition the rest of the engine already
// speaks. Threshold is the maximum score over the training values widened by a
// margin, so every training value passes by construction and legitimate
// variation in the same register gets headroom; the margin is the
// false-positive/recall knob a holdout set tunes.
//
// It is intentionally NOT exported to Coraza (no @rx/@within operator can
// evaluate a per-request log-likelihood); it is enforced by the Go matcher used
// for holdout coverage and adversarial evaluation, and measures how much extra
// attack discrimination the distributional layer buys over regex alone.
type CharMarkov struct {
	// order is the number of preceding classes each transition conditions on.
	order int
	// rows is a numContexts×K transition table flattened row-major, where
	// numContexts == (K+1)^order and a context is the last `order` class indices
	// (the START sentinel, index K, padding the start of every value) encoded as
	// a base-(K+1) integer. rows[ctx*K+j] is the smoothed P(class j | context).
	rows      []float64
	Threshold float64
}

// encodeContext folds the rolling class history (most recent last) into the
// base-(K+1) integer that indexes the transition table.
func encodeContext(hist []int) int {
	const base = NumCharClasses + 1
	c := 0
	for _, h := range hist {
		c = c*base + h
	}
	return c
}

// NewCharMarkov learns an order-1 model — the original Layer C. Kept as the
// default constructor so existing call sites and the thesis's "order-1" framing
// stay valid; NewCharMarkovOrder is the generalised entry point.
func NewCharMarkov(values []string, margin float64) *CharMarkov {
	return NewCharMarkovOrder(values, margin, 1)
}

// NewCharMarkovOrder learns an order-N model from legitimate values. The
// Threshold is the maximum training score multiplied by (1 + margin); margin ≥ 0
// trades recall for a lower false-positive rate (0 is the strict no-headroom
// setting). Returns nil when there is nothing to learn (no values, or no value
// carried a transition), so callers can treat "no model" as a nil check.
func NewCharMarkovOrder(values []string, margin float64, order int) *CharMarkov {
	const K = NumCharClasses
	if order < 1 {
		order = 1
	}
	numCtx := 1
	for i := 0; i < order; i++ {
		numCtx *= K + 1
	}

	counts := make([]float64, numCtx*K)
	any := false
	for _, v := range values {
		hist := startHistory(order)
		for _, r := range v {
			cur := classIndex(Classify(r))
			counts[encodeContext(hist)*K+cur]++
			pushHistory(hist, cur)
			any = true
		}
	}
	if !any {
		return nil
	}

	// Laplace add-1 smoothing per context row, so an unseen transition costs a
	// finite (large) surprisal instead of +Inf.
	rows := make([]float64, numCtx*K)
	for ctx := 0; ctx < numCtx; ctx++ {
		var total float64
		for j := 0; j < K; j++ {
			total += counts[ctx*K+j]
		}
		denom := total + float64(K)
		for j := 0; j < K; j++ {
			rows[ctx*K+j] = (counts[ctx*K+j] + 1) / denom
		}
	}

	m := &CharMarkov{order: order, rows: rows}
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

// startHistory returns the order-length context of START sentinels that every
// value's scan begins from.
func startHistory(order int) []int {
	hist := make([]int, order)
	for i := range hist {
		hist[i] = NumCharClasses // START
	}
	return hist
}

// pushHistory shifts the rolling context left and appends the newest class.
func pushHistory(hist []int, cur int) {
	copy(hist, hist[1:])
	hist[len(hist)-1] = cur
}

// Score returns the mean per-transition surprisal of v under the model. An empty
// or single-class-free value (no transitions) scores 0.
func (m *CharMarkov) Score(v string) float64 {
	const K = NumCharClasses
	hist := startHistory(m.order)
	var sum float64
	var n int
	for _, r := range v {
		cur := classIndex(Classify(r))
		sum += -math.Log(m.rows[encodeContext(hist)*K+cur])
		n++
		pushHistory(hist, cur)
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
