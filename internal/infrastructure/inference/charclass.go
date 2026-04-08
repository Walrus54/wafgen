package inference

import "unicode"

// charClass is the bitmask of character categories seen in a value sample.
// We start from the tightest class that fits every observed character and
// widen as needed — this guarantees the inferred regex is the strictest
// expression that still accepts all training data.
type charClass uint16

const (
	clsDigit charClass = 1 << iota
	clsLowerHex
	clsUpperHex
	clsLowerAlpha
	clsUpperAlpha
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
		return clsLowerHex | clsLowerAlpha
	case r >= 'A' && r <= 'F':
		return clsUpperHex | clsUpperAlpha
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
// Order of checks matters: more specific patterns precede less specific ones.
func regexForClass(c charClass) string {
	if c == 0 {
		return ""
	}
	// Tightest single-category fits.
	switch c {
	case clsDigit:
		return `\d`
	case clsLowerAlpha | clsLowerHex:
		return `[a-f]`
	case clsLowerAlpha:
		return `[g-z]` // rare; widened below if mixed with hex letters
	case clsUpperAlpha | clsUpperHex:
		return `[A-F]`
	case clsUpperAlpha:
		return `[G-Z]`
	}

	// Hex-only (digits + hex letters of a single case).
	if c|clsDigit|clsLowerHex|clsLowerAlpha == clsDigit|clsLowerHex|clsLowerAlpha && c&^(clsDigit|clsLowerHex|clsLowerAlpha) == 0 {
		if c&clsLowerAlpha != 0 && c&^(clsDigit|clsLowerHex|clsLowerAlpha) == 0 {
			return `[a-f0-9]`
		}
	}
	if c == clsDigit|clsLowerHex|clsLowerAlpha {
		return `[a-f0-9]`
	}
	if c == clsDigit|clsUpperHex|clsUpperAlpha {
		return `[A-F0-9]`
	}

	// Build a bracket expression from whatever categories are present.
	var set string
	if c&(clsLowerAlpha|clsLowerHex) != 0 {
		set += "a-z"
	}
	if c&(clsUpperAlpha|clsUpperHex) != 0 {
		set += "A-Z"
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
	if c&clsPrintable != 0 || c&clsOther != 0 {
		// Anything outside the curated set falls back to printable ASCII.
		return `[\x20-\x7e]`
	}
	if set == "" {
		return `[\x20-\x7e]`
	}
	return "[" + set + "]"
}
