package inference

import (
	"regexp"
	"strings"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

// ConstraintLeaks reports whether a single value constraint admits at least one
// canonical attack payload from AttackCorpus — i.e. its regex/enum layer is
// permissive enough to let a known bypass through. It inspects only the static
// pattern (regex or enum alternation); the distributional layer (Constraint.Dist)
// is intentionally NOT consulted here, because this measures exactly the gap the
// regex layer leaves for Layer C to cover.
//
// Constraints with no checkable pattern (a bare length bound, or an enum/regex
// that failed to render) return false, ok=false: nothing to measure.
func ConstraintLeaks(c model.Constraint) (leaks, checkable bool) {
	rx := matchableRegex(c)
	if rx == "" {
		return false, false
	}
	return !RejectsAll(rx), true
}

// matchableRegex renders the anchored regex a constraint effectively enforces on
// a value, so RejectsAll can probe it. Regex/Integer carry it verbatim; an enum
// becomes an anchored alternation of its (regex-escaped) members.
func matchableRegex(c model.Constraint) string {
	switch c.Kind {
	case model.ConstraintRegex, model.ConstraintInteger:
		return c.Regex
	case model.ConstraintEnum:
		if len(c.Enum) == 0 {
			return ""
		}
		parts := make([]string, 0, len(c.Enum))
		for _, v := range c.Enum {
			parts = append(parts, regexp.QuoteMeta(v))
		}
		return `^(?:` + strings.Join(parts, "|") + `)$`
	default:
		return ""
	}
}

// LeakReport is the aggregate corpus-leak measurement over a synthesised rule
// set: the value-level detection proxy the product previously lacked. Leaks is
// the number of checkable value constraints whose regex/enum admits a canonical
// attack payload; Checkable is how many constraints could be probed at all;
// LeaksWithDist counts the subset of leaks that DO carry a distributional model
// (Layer C), so a reader can separate "leaks and undefended" from "leaks but
// covered by Layer C in the Go matcher".
type LeakReport struct {
	Leaks         int
	Checkable     int
	LeaksWithDist int
}

// Rate returns the fraction of checkable constraints that leak, or 0 when there
// is nothing to measure.
func (r LeakReport) Rate() float64 {
	if r.Checkable == 0 {
		return 0
	}
	return float64(r.Leaks) / float64(r.Checkable)
}

// MeasureLeak walks every value constraint in every endpoint and tallies how
// many leak the attack corpus. This is the runtime analogue of the test-only
// RejectsAll oracle: it turns "does the whitelist actually reject canonical
// payloads" into a number the trainer and coverage harness can report.
func MeasureLeak(rules []*model.EndpointRules) LeakReport {
	var rep LeakReport
	for _, r := range rules {
		for _, c := range r.Constraints {
			leaks, checkable := ConstraintLeaks(c)
			if !checkable {
				continue
			}
			rep.Checkable++
			if leaks {
				rep.Leaks++
				if c.Dist != nil {
					rep.LeaksWithDist++
				}
			}
		}
	}
	return rep
}
