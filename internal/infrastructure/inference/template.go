package inference

import (
	"regexp"
	"sort"
	"strings"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

// The token-template stage is the core of the engine: it groups observed values
// by their typed-token shape (digit / lower / upper / control / non-ASCII runs
// plus single-character punctuation literals) and renders a per-segment regex
// with length bounds, preserving positional structure (prefixes, separators,
// fixed-width segments) that a global character-class union throws away.
//
// Tokenisation and shape grouping live in the domain (model.Segmentize /
// model.ShapeGroup) so they can be folded online over the full stream during
// profiling; this file is the rendering policy that turns a folded group into
// an anchored RE2 pattern. templateFromGroups is the shared renderer used both
// by the online path (engine reads ParameterProfile.Shapes) and by the
// values-based templateRegex kept for direct unit tests.

// renderShapeGroup emits the regex body (no anchors) for one shape group.
// Letter runs are narrowed to the actual observed sub-class (an all-hex lower
// run renders [a-f], not [a-z]); control and non-ASCII runs render bounded
// classes that never admit injection bytes they didn't already contain.
func renderShapeGroup(g *model.ShapeGroup) string {
	var b strings.Builder
	for i, k := range g.Kinds {
		q := quantifier(g.Lo[i], g.Hi[i])
		switch k {
		case model.TkLit:
			b.WriteString(escapeLit(g.Lits[i]))
		case model.TkDigit:
			b.WriteString(`\d` + q)
		case model.TkLower, model.TkUpper:
			b.WriteString(regexForClass(g.Classes[i]) + q)
		case model.TkControl:
			b.WriteString(`[\x00-\x1f\x7f]` + q)
		case model.TkNonASCII:
			b.WriteString(`[^\x00-\x7f]` + q)
		}
	}
	return b.String()
}

// templateFromGroups renders the anchored template regex from folded shape
// groups. It returns ok == false (so the caller keeps the class-union fallback)
// when there are no groups, the values span more than maxShapes shapes (too
// heterogeneous to template tightly), or the rendered regex is implausibly long
// or fails to compile. It does NOT re-check the training values — every value
// that contributed to a group matches its rendered body by construction (its
// run lengths lie within the folded [lo,hi] and its runes within the folded
// class union), so the template is positive-preserving without retaining the
// stream. templateRegex adds the explicit re-check for the values-based path.
func templateFromGroups(order []string, groups map[string]*model.ShapeGroup, maxShapes int) (string, bool) {
	if len(order) == 0 || len(order) > maxShapes {
		return "", false
	}

	bodies := make([]string, 0, len(order))
	for _, key := range order {
		bodies = append(bodies, renderShapeGroup(groups[key]))
	}
	sort.Strings(bodies)
	bodies = dedupSorted(bodies)

	var rx string
	if len(bodies) == 1 {
		rx = "^" + bodies[0] + "$"
	} else {
		rx = "^(?:" + strings.Join(bodies, "|") + ")$"
	}

	if len(rx) > 4096 {
		return "", false
	}
	if _, err := regexp.Compile(rx); err != nil {
		return "", false
	}
	return rx, true
}

// templateRegex folds values into shape groups and renders a template, then —
// as a safety belt against a render bug — verifies the result matches every
// input value. The engine's production path folds groups online (see
// ParameterProfile.Shapes) and renders via templateFromGroups directly; this
// values-based form backs the unit tests and the Seen==0 test fixtures.
func templateRegex(values []string, maxShapes int) (string, bool) {
	if len(values) == 0 {
		return "", false
	}
	order := make([]string, 0)
	groups := make(map[string]*model.ShapeGroup)
	for _, v := range values {
		segs := model.Segmentize(v)
		key := model.ShapeKey(segs)
		if g, seen := groups[key]; seen {
			g.Fold(segs)
		} else {
			groups[key] = model.NewShapeGroup(segs)
			order = append(order, key)
		}
	}

	rx, ok := templateFromGroups(order, groups, maxShapes)
	if !ok {
		return "", false
	}
	re, err := regexp.Compile(rx)
	if err != nil {
		return "", false
	}
	for _, v := range values {
		if !re.MatchString(v) {
			return "", false
		}
	}
	return rx, true
}

// escapeLit renders a single punctuation rune as a regex atom matching exactly
// that rune. Only printable-ASCII punctuation reaches here (model.TkLit).
func escapeLit(r rune) string {
	switch r {
	case '\\', '^', '$', '.', '|', '?', '*', '+', '(', ')', '[', ']', '{', '}':
		return "\\" + string(r)
	}
	return string(r)
}

func dedupSorted(xs []string) []string {
	if len(xs) < 2 {
		return xs
	}
	out := xs[:1]
	for _, x := range xs[1:] {
		if x != out[len(out)-1] {
			out = append(out, x)
		}
	}
	return out
}
