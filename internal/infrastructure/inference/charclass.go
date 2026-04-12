package inference

import "unicode"

// charClass is the bitmask of character categories seen in a value sample.
// Each atom is mutually disjoint, so the bit pattern uniquely encodes
// which slices of the alphabet were actually observed — `[a-f]` only and
// "saw both [a-f] and [g-z]" are now distinct masks. Earlier revisions
// OR'd `clsLowerAlpha` onto every a–f character, which made those two
// states indistinguishable and silently produced `[a-f]` regexes that
// reject legitimate lowercase values like "book".
type charClass uint16

const (
	clsDigit      charClass = 1 << iota
	clsLowerHex             // [a-f] only
	clsUpperHex             // [A-F] only
	clsLowerAlpha           // [g-z] only
	clsUpperAlpha           // [G-Z] only
	clsUnderscore
	clsDash
	clsDot
	clsSlash
	clsPlus
	clsEquals
	clsSpace
	clsPrintable
	clsOther // anything else (still printable ASCII falls in clsPrintable)
)

func classify(r rune) charClass {
	switch {
	case r >= '0' && r <= '9':
		return clsDigit
	case r >= 'a' && r <= 'f':
		return clsLowerHex
	case r >= 'A' && r <= 'F':
		return clsUpperHex
	case r >= 'g' && r <= 'z':
		return clsLowerAlpha
	case r >= 'G' && r <= 'Z':
		return clsUpperAlpha
	case r == '_':
		return clsUnderscore
	case r == '-':
		return clsDash
	case r == '.':
		return clsDot
	case r == '/':
		return clsSlash
	case r == '+':
		return clsPlus
	case r == '=':
		return clsEquals
	case r == ' ':
		return clsSpace
	case unicode.IsPrint(r) && r < 0x80:
		return clsPrintable
	default:
		return clsOther
	}
}

// classOf returns the union of categories every rune of s belongs to.
func classOf(s string) charClass {
	var c charClass
	for _, r := range s {
		c |= classify(r)
	}
	return c
}

// regexForClass picks the tightest character set covering the bitmask.
// Specific masks first; falls through to a bracket-expression builder
// when no canonical short form fits.
func regexForClass(c charClass) string {
	if c == 0 {
		return ""
	}

	// Single-atom masks.
	switch c {
	case clsDigit:
		return `\d`
	case clsLowerHex:
		return `[a-f]`
	case clsLowerAlpha:
		return `[g-z]`
	case clsUpperHex:
		return `[A-F]`
	case clsUpperAlpha:
		return `[G-Z]`
	case clsLowerHex | clsLowerAlpha:
		return `[a-z]`
	case clsUpperHex | clsUpperAlpha:
		return `[A-Z]`
	}

	// Hex (digit + same-case hex letters, no opposite-case alpha).
	if c == clsDigit|clsLowerHex {
		return `[a-f0-9]`
	}
	if c == clsDigit|clsUpperHex {
		return `[A-F0-9]`
	}
	// Full hex alphabet across both cases (no g-z / G-Z).
	if c == clsDigit|clsLowerHex|clsUpperHex {
		return `[a-fA-F0-9]`
	}

	// Anything outside the curated atoms collapses to printable ASCII.
	if c&(clsPrintable|clsOther) != 0 {
		return `[\x20-\x7e]`
	}

	// Generic bracket: widen lower / upper letter ranges based on whether
	// hex-only or full a-z / A-Z was observed.
	var set string
	switch c & (clsLowerHex | clsLowerAlpha) {
	case clsLowerHex | clsLowerAlpha:
		set += "a-z"
	case clsLowerHex:
		set += "a-f"
	case clsLowerAlpha:
		set += "g-z"
	}
	switch c & (clsUpperHex | clsUpperAlpha) {
	case clsUpperHex | clsUpperAlpha:
		set += "A-Z"
	case clsUpperHex:
		set += "A-F"
	case clsUpperAlpha:
		set += "G-Z"
	}
	if c&clsDigit != 0 {
		set += "0-9"
	}
	if c&clsUnderscore != 0 {
		set += "_"
	}
	if c&clsDash != 0 {
		set += `\-`
	}
	if c&clsDot != 0 {
		set += `\.`
	}
	if c&clsSlash != 0 {
		set += "/"
	}
	if c&clsPlus != 0 {
		set += `\+`
	}
	if c&clsEquals != 0 {
		set += "="
	}
	if c&clsSpace != 0 {
		set += " "
	}
	if set == "" {
		return `[\x20-\x7e]`
	}
	return "[" + set + "]"
}
