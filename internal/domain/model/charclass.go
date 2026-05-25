package model

import "unicode"

// CharClass is the bitmask of character categories seen in a value. Each atom
// is mutually disjoint, so the bit pattern uniquely encodes which slices of
// the alphabet were actually observed — "[a-f] only" and "saw both [a-f] and
// [g-z]" are distinct masks. An earlier revision OR'd a single lowercase atom
// onto every a–f character, which made those two states indistinguishable and
// silently produced `[a-f]` regexes that reject legitimate values like "book".
//
// Classification lives in the domain because "which categories were observed"
// is a property of the data; rendering a regex from the mask is an
// infrastructure policy that consumes this type.
type CharClass uint16

const (
	ClassDigit      CharClass = 1 << iota
	ClassLowerHex             // [a-f] only
	ClassUpperHex             // [A-F] only
	ClassLowerAlpha           // [g-z] only
	ClassUpperAlpha           // [G-Z] only
	ClassUnderscore
	ClassDash
	ClassDot
	ClassSlash
	ClassPlus
	ClassEquals
	ClassSpace
	ClassPrintable // printable ASCII not covered by an atom above
	ClassOther     // control chars, DEL, or non-ASCII runes
)

// Classify maps a single rune to its disjoint category.
func Classify(r rune) CharClass {
	switch {
	case r >= '0' && r <= '9':
		return ClassDigit
	case r >= 'a' && r <= 'f':
		return ClassLowerHex
	case r >= 'A' && r <= 'F':
		return ClassUpperHex
	case r >= 'g' && r <= 'z':
		return ClassLowerAlpha
	case r >= 'G' && r <= 'Z':
		return ClassUpperAlpha
	case r == '_':
		return ClassUnderscore
	case r == '-':
		return ClassDash
	case r == '.':
		return ClassDot
	case r == '/':
		return ClassSlash
	case r == '+':
		return ClassPlus
	case r == '=':
		return ClassEquals
	case r == ' ':
		return ClassSpace
	case unicode.IsPrint(r) && r < 0x80:
		return ClassPrintable
	default:
		return ClassOther
	}
}

// ClassOf returns the union of categories every rune of s belongs to.
func ClassOf(s string) CharClass {
	var c CharClass
	for _, r := range s {
		c |= Classify(r)
	}
	return c
}

// IsAllDigits reports whether s is non-empty and every rune is an ASCII digit.
func IsAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// IsCanonicalUUID reports whether s is a canonical 8-4-4-4-12 hex UUID. Done
// by hand to keep the domain free of a regexp dependency in the hot path.
func IsCanonicalUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}
