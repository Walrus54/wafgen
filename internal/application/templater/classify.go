package templater

import (
	"regexp"
)

var (
	allDigits  = regexp.MustCompile(`^\d+$`)
	allHex     = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	uuidPat    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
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

	switch {
	case allMatch(values, uuidPat):
		return "{uuid}", true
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
