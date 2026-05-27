package inference

import "github.com/walrus/wafcurs/internal/domain/model"

// The character classification itself lives in the domain (model.CharClass);
// these aliases keep regexForClass — the regex-rendering policy — readable
// without sprinkling `model.` across every atom reference.
type charClass = model.CharClass

const (
	clsDigit      = model.ClassDigit
	clsLowerHex   = model.ClassLowerHex
	clsUpperHex   = model.ClassUpperHex
	clsLowerAlpha = model.ClassLowerAlpha
	clsUpperAlpha = model.ClassUpperAlpha
	clsUnderscore = model.ClassUnderscore
	clsDash       = model.ClassDash
	clsDot        = model.ClassDot
	clsSlash      = model.ClassSlash
	clsPlus       = model.ClassPlus
	clsEquals     = model.ClassEquals
	clsSpace      = model.ClassSpace
	clsPrintable  = model.ClassPrintable
	clsControl    = model.ClassControl
	clsNonASCII   = model.ClassNonASCII
)

func classOf(s string) charClass { return model.ClassOf(s) }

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

	// Wide buckets. The model is a whitelist, so the render must still ACCEPT
	// the values that set these bits — but we keep them as tight as soundness
	// allows instead of collapsing to "any byte".
	//
	//   - clsNonASCII alone ⇒ `[^\x00-\x7f]`: accepts every multibyte rune but
	//     excludes ALL ASCII, so CRLF / NUL / '<' can never match here. This is
	//     the common i18n-field case (Cyrillic / CJK / emoji names).
	//   - clsControl present, or any wide bucket mixed with printable atoms:
	//     no tight ASCII-excluding form unions cleanly, so fall back to the
	//     bounded `[\s\S]` and rely on the length cap. This only triggers when
	//     control bytes were actually in the training data (rare) or a field
	//     genuinely mixes prose with non-ASCII.
	if c&clsControl != 0 {
		return `[\s\S]`
	}
	if c&clsNonASCII != 0 {
		if c == clsNonASCII {
			return `[^\x00-\x7f]`
		}
		return `[\s\S]`
	}
	// Printable ASCII punctuation we don't model as its own atom (':', '@',
	// ',', '%', …) collapses to the printable range — sound, just looser.
	if c&clsPrintable != 0 {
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
