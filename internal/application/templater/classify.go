package templater

import (
	"regexp"
)

var (
	allDigits = regexp.MustCompile(`^\d+$`)
	allHex    = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	uuidPat   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// ISO-8601 date or date-time. Time component optional; tz can be Z or
	// ±HH(:)MM. Fractional seconds allowed.
	isoDatePat = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$`)
	slugPat    = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)+$`)
	alnumDash  = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	alreadyVar = regexp.MustCompile(`^\{[^}]+\}$`)
)

// classifyValues inspects a slice of segment values and returns the canonical
// template variable name (e.g. "{id}") if they all share one recognised
// pattern. The second return is false if the values are heterogeneous or
// every value is identical (no need to templatise).
func classifyValues(values []string) (string, bool) {
	if len(values) == 0 {
		return "", false
	}
	if distinctCount(values) < 2 {
		return "", false
	}

	// Order matters: more specific patterns first, lest a wider class
	// (e.g. slug, key) shadow a narrower one (e.g. date, uuid).
	switch {
	case allMatch(values, uuidPat):
		return "{uuid}", true
	case allMatch(values, isoDatePat):
		return "{date}", true
	case allBase64(values):
		return "{base64}", true
	case allMatch(values, allDigits):
		return "{id}", true
	case allMatch(values, allHex) && uniformLength(values):
		return "{hash}", true
	case allMatch(values, slugPat):
		return "{slug}", true
	case allMatch(values, alnumDash):
		return "{key}", true
	}
	return "", false
}

// allBase64 accepts both standard (`+/=`) and URL-safe (`-_`) base64,
// but only if every value contains at least one distinguishing
// character (`+`, `/`, `=`, `-`, or `_`). Pure alnum strings stay as
// {key} so we don't promote unrelated identifiers to {base64} by
// accident. Length must be a multiple of 4 (padded base64); URL-safe
// payloads omitting padding fall through to {key}, which is fine —
// {key} is strictly looser, not wrong.
func allBase64(values []string) bool {
	for _, v := range values {
		if !isBase64(v) {
			return false
		}
	}
	return true
}

func isBase64(v string) bool {
	if len(v) < 8 || len(v)%4 != 0 {
		return false
	}
	distinguishing := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case c == '+', c == '/', c == '-', c == '_':
			distinguishing = true
		case c == '=':
			// Padding must be in the last one or two positions only.
			if i < len(v)-2 {
				return false
			}
			distinguishing = true
		default:
			return false
		}
	}
	return distinguishing
}

func alreadyTemplatised(values []string) bool {
	for _, v := range values {
		if alreadyVar.MatchString(v) {
			return true
		}
	}
	return false
}

func allMatch(values []string, re *regexp.Regexp) bool {
	for _, v := range values {
		if v == "" || !re.MatchString(v) {
			return false
		}
	}
	return true
}

func distinctCount(values []string) int {
	seen := map[string]struct{}{}
	for _, v := range values {
		seen[v] = struct{}{}
	}
	return len(seen)
}

func uniformLength(values []string) bool {
	if len(values) == 0 {
		return false
	}
	first := len(values[0])
	for _, v := range values[1:] {
		if len(v) != first {
			return false
		}
	}
	return true
}
