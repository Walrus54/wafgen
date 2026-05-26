package inference

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"unicode/utf8"

	"github.com/walrus/wafcurs/internal/domain/model"
)

// Engine is the deterministic constraint synthesiser. Given a set of observed
// parameter values it picks the tightest of: enum (small literal set), UUID,
// integer, or character-class regex with length bounds.
type Engine struct {
	MaxEnumCardinality int // values ≤ this → emit enum, else regex
	MinSamplesForRegex int // below this we fall back to printable ASCII
}

func New() *Engine {
	return &Engine{MaxEnumCardinality: 8, MinSamplesForRegex: 1}
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func (e *Engine) Infer(_ context.Context, prof *model.EndpointProfile) (*model.EndpointRules, error) {
	out := &model.EndpointRules{Key: prof.Key, MaxBodySize: prof.MaxBodySize}

	for _, pp := range prof.Parameters {
		c := e.constraintFor(pp)
		out.Constraints = append(out.Constraints, c)
	}
	// Sort constraints by (source, name) for byte-identical output.
	sort.Slice(out.Constraints, func(i, j int) bool {
		if out.Constraints[i].Source != out.Constraints[j].Source {
			return out.Constraints[i].Source < out.Constraints[j].Source
		}
		return out.Constraints[i].ParamName < out.Constraints[j].ParamName
	})

	// Allowed content-types: every value observed at least once during
	// training is permitted. Sorted for deterministic output.
	for ct := range prof.ContentTypes {
		out.AllowedContentTypes = append(out.AllowedContentTypes, ct)
	}
	sort.Strings(out.AllowedContentTypes)

	return out, nil
}

func (e *Engine) constraintFor(pp *model.ParameterProfile) model.Constraint {
	base := model.Constraint{
		ParamName: pp.Name,
		Source:    pp.Source,
		Optional:  pp.Optional,
	}

	// When Seen > 0 the profile came from a live Observe loop and carries
	// pre-computed online stats; otherwise it's a unit-test fixture that
	// populated Values directly — derive everything from the slice.
	var minLen, maxLen int
	if pp.Seen > 0 {
		minLen, maxLen = pp.MinLen, pp.MaxLen
	} else {
		minLen, maxLen = lengthBounds(pp.Values)
	}
	base.MinLen, base.MaxLen = minLen, maxLen

	// Enum: prefer the bounded distinct-set tracked online. Distinct == nil
	// means either (a) the live tracker overflowed past MaxDistinct so the
	// parameter is definitionally NOT an enum, or (b) we're in a fixture
	// with Seen == 0 and have to derive distinctness from Values.
	var uniq []string
	switch {
	case pp.Seen > 0 && pp.DistinctOverflow:
		// Cardinality known to exceed our threshold — skip enum entirely.
	case pp.Seen > 0:
		uniq = make([]string, 0, len(pp.Distinct))
		for v := range pp.Distinct {
			uniq = append(uniq, v)
		}
	default:
		uniq = distinct(pp.Values)
	}
	if len(uniq) > 0 && len(uniq) <= e.MaxEnumCardinality {
		sort.Strings(uniq)
		base.Kind = model.ConstraintEnum
		base.Enum = uniq
		return base
	}

	// Whole-stream aggregates: for live/profiled inputs (Seen > 0) read the
	// folds tracked over every value, so the result can't drift with reservoir
	// eviction or worker arrival order. Seen == 0 fixtures derive them from the
	// Values slice they populated directly.
	var allUUID, allInt bool
	var cls charClass
	if pp.Seen > 0 {
		allUUID, allInt, cls = pp.AllUUID, pp.AllInteger, pp.ClassUnion
	} else {
		allUUID = allMatch(pp.Values, uuidRe)
		allInt = allInteger(pp.Values)
		for _, v := range pp.Values {
			cls |= classOf(v)
		}
	}

	// UUID: every value matches the canonical UUID pattern.
	if allUUID {
		base.Kind = model.ConstraintRegex
		base.Regex = `^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
		return base
	}

	// Pure integer (Coraza has @validateByteRange but @rx is more portable).
	if allInt {
		base.Kind = model.ConstraintInteger
		base.Regex = `^\d` + quantifier(minLen, maxLen) + `$`
		return base
	}

	// Generic: union of character classes seen, anchored, with length bounds.
	body := regexForClass(cls)
	if body == "" {
		body = `[\x20-\x7e]`
	}
	base.Kind = model.ConstraintRegex
	base.Regex = `^` + body + quantifier(minLen, maxLen) + `$`
	return base
}

// quantifier renders an RE2 repetition: `{n}` when the bounds coincide,
// `{min,max}` otherwise.
func quantifier(minLen, maxLen int) string {
	if minLen == maxLen {
		return fmt.Sprintf(`{%d}`, minLen)
	}
	return fmt.Sprintf(`{%d,%d}`, minLen, maxLen)
}

func distinct(vals []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

func lengthBounds(vals []string) (int, int) {
	if len(vals) == 0 {
		return 0, 0
	}
	minL, maxL := utf8.RuneCountInString(vals[0]), utf8.RuneCountInString(vals[0])
	for _, v := range vals[1:] {
		l := utf8.RuneCountInString(v)
		if l < minL {
			minL = l
		}
		if l > maxL {
			maxL = l
		}
	}
	return minL, maxL
}

func allMatch(vals []string, re *regexp.Regexp) bool {
	if len(vals) == 0 {
		return false
	}
	for _, v := range vals {
		if !re.MatchString(v) {
			return false
		}
	}
	return true
}

func allInteger(vals []string) bool {
	if len(vals) == 0 {
		return false
	}
	for _, v := range vals {
		if v == "" {
			return false
		}
		for _, r := range v {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}
