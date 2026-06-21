package inference

import (
	"math/bits"
	"sort"
	"strings"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

// distill.go bridges the distributional layer (Layer C) into the portable
// Coraza export. The Markov model in model.CharMarkov scores a value by the
// surprisal of its character-class transitions; Coraza has no operator for a
// per-request log-likelihood, so that model can only be enforced by the Go
// matcher and never ships in a .conf. distillBigramDeny extracts the crispest
// exportable shadow of it: the closed-world set of adjacent class pairs
// (bigrams) actually seen in legitimate values. Any value exhibiting a class
// transition that legit traffic never produced — the punctuation-against-letter
// or control-against-text adjacency typical of an injection dropped into a
// free-text field — is rejected. This is a stricter, smoothing-free, order-1
// approximation of the Markov model, but unlike it the result is an ordinary
// regex that exports as a deny-on-match `@rx`.

// classIndexOf returns the ordinal of the (single) class atom r belongs to.
func classIndexOf(r rune) int {
	return bits.TrailingZeros16(uint16(model.Classify(r)))
}

// atomCharset maps a single class atom (by ordinal) to a regex character class
// matching EXACTLY that atom's runes. It deliberately differs from
// regexForClass, which widens ClassControl / ClassNonASCII to `[\s\S]` for the
// whitelist render: a forbidden-bigram pattern `<a><b>` must match only the
// (a,b) transition, so `[\s\S]` (any char) would make the deny rule fire on
// almost everything. Returns "" for an out-of-range index.
func atomCharset(i int) string {
	switch charClass(1) << uint(i) {
	case clsDigit:
		return `[0-9]`
	case clsLowerHex:
		return `[a-f]`
	case clsUpperHex:
		return `[A-F]`
	case clsLowerAlpha:
		return `[g-z]`
	case clsUpperAlpha:
		return `[G-Z]`
	case clsUnderscore:
		return `_`
	case clsDash:
		return `\-`
	case clsDot:
		return `\.`
	case clsSlash:
		return `/`
	case clsPlus:
		return `\+`
	case clsEquals:
		return `=`
	case clsSpace:
		return ` `
	case clsPrintable:
		return `[` + bracketEscape(safePunctRunes) + `]`
	case clsControl:
		return `[\x00-\x1f\x7f]`
	case clsNonASCII:
		return `[^\x00-\x7f]`
	case clsInjPunct:
		return `[` + bracketEscape(injPunctRunes) + `]`
	}
	return ""
}

// distillBigramDeny returns an unanchored regex matching any value that contains
// an adjacent character-class pair absent from the legitimate values, or "" when
// there is no usable structure (no transitions) or the rendered regex would be
// implausibly large. The regex is the alternation of every forbidden pair
// rendered as `<classA><classB>`, so an `@rx` deny-on-match rule built from it
// rejects exactly the values whose class transitions legit traffic never showed.
func distillBigramDeny(values []string) string {
	const K = model.NumCharClasses
	var seen [K][K]bool
	for _, v := range values {
		prev := -1
		for _, r := range v {
			cur := classIndexOf(r)
			if prev >= 0 {
				seen[prev][cur] = true
			}
			prev = cur
		}
	}
	return distillBigramDenyFromSeen(seen)
}

// distillBigramDenyFromSeen renders the deny regex from a pre-folded bigram
// table — the form the engine uses, since ParameterProfile.BigramSeen is folded
// online over the full stream (eviction-independent). See distillBigramDeny for
// semantics.
func distillBigramDenyFromSeen(seen [model.NumCharClasses][model.NumCharClasses]bool) string {
	const K = model.NumCharClasses
	any := false
	for a := 0; a < K && !any; a++ {
		for b := 0; b < K; b++ {
			if seen[a][b] {
				any = true
				break
			}
		}
	}
	if !any {
		return ""
	}

	var pats []string
	for a := 0; a < K; a++ {
		ca := atomCharset(a)
		if ca == "" {
			continue
		}
		for b := 0; b < K; b++ {
			if seen[a][b] {
				continue
			}
			cb := atomCharset(b)
			if cb == "" {
				continue
			}
			pats = append(pats, ca+cb)
		}
	}
	if len(pats) == 0 {
		return ""
	}
	sort.Strings(pats)
	rx := "(?:" + strings.Join(pats, "|") + ")"
	// Machine-generated and matched by RE2 (linear time); allow more than the
	// 4096 the anchored whitelist regexes cap at, since a full forbidden-pair
	// table over the 16 atoms can legitimately run a few KB.
	if len(rx) > 8192 {
		return ""
	}
	return rx
}
