package inference

import (
	"regexp"
	"sort"
	"strings"

	"github.com/walrus/wafcurs/internal/domain/model"
)

// tokKind is the category of a single token in a value's tokenisation.
// digit / lower / upper / other are maximal runs; lit is a single punctuation
// character carried verbatim so that separators ("-", ".", "/") pin structure.
type tokKind uint8

const (
	tkDigit    tokKind = iota // maximal run of [0-9]
	tkLower                   // maximal run of [a-z]
	tkUpper                   // maximal run of [A-Z]
	tkControl                 // maximal run of C0/C1 control chars + DEL
	tkNonASCII                // maximal run of runes >= 0x80
	tkLit                     // one printable-ASCII punctuation rune, verbatim
)

// segment is one token of a value after tokenisation: its kind, the literal
// rune (only meaningful for tkLit), its rune length, and — for letter/digit
// runs — the union of fine-grained character classes the run actually covered,
// so rendering can narrow e.g. an all-hex lower run to [a-f] instead of [a-z].
type segment struct {
	kind tokKind
	lit  rune
	n    int
	cls  charClass
}

// segmentize splits a value into typed tokens. Digit / lower / upper / control
// / non-ASCII characters coalesce into maximal same-kind runs; every
// printable-ASCII punctuation rune becomes its own length-1 literal token so
// the shape encodes exact separator placement.
func segmentize(s string) []segment {
	var segs []segment
	for _, r := range s {
		k := runeKind(r)
		if k == tkLit {
			segs = append(segs, segment{kind: tkLit, lit: r, n: 1})
			continue
		}
		rc := model.Classify(r)
		if n := len(segs); n > 0 && segs[n-1].kind == k {
			segs[n-1].n++
			segs[n-1].cls |= rc
			continue
		}
		segs = append(segs, segment{kind: k, n: 1, cls: rc})
	}
	return segs
}

func runeKind(r rune) tokKind {
	switch {
	case r >= '0' && r <= '9':
		return tkDigit
	case r >= 'a' && r <= 'z':
		return tkLower
	case r >= 'A' && r <= 'Z':
		return tkUpper
	case r >= 0x20 && r <= 0x7e:
		return tkLit
	case r < 0x80:
		return tkControl // ASCII but not printable: C0 control or DEL
	default:
		return tkNonASCII
	}
}

// shapeKey canonicalises a token sequence into a string that is equal for two
// values iff they share the same structure (same kinds in the same order, same
// literal punctuation in the same positions). Run lengths are deliberately
// excluded — they become the {min,max} bounds within a shape group.
func shapeKey(segs []segment) string {
	var b strings.Builder
	for _, s := range segs {
		switch s.kind {
		case tkDigit:
			b.WriteByte('D')
		case tkLower:
			b.WriteByte('l')
		case tkUpper:
			b.WriteByte('U')
		case tkControl:
			b.WriteByte('C')
		case tkNonASCII:
			b.WriteByte('N')
		case tkLit:
			b.WriteByte('=')
			b.WriteRune(s.lit)
		}
		b.WriteByte('\x00')
	}
	return b.String()
}

// templateRegex tokenises every value, groups by shape, and renders an anchored
// regex covering all observed shapes. It returns ok == false (so the caller
// falls back to the class-union constraint) when:
//   - there are no values, or
//   - the values span more than maxShapes distinct shapes (too heterogeneous
//     to template tightly), or
//   - the rendered regex is implausibly long, fails to compile, or — as a
//     safety belt — fails to match one of its own training values.
//
// The match-all check is the analogue of a state-merging learner's
// positive-preservation invariant: a template that rejects training data is a
// bug, and we degrade to the (looser but sound) class-union constraint rather
// than emit it.
func templateRegex(values []string, maxShapes int) (string, bool) {
	if len(values) == 0 {
		return "", false
	}

	// Group values by shape, folding per-position length [min,max] over every
	// member of the group as we go.
	order := make([]string, 0)
	groups := make(map[string]*shapeGroup)
	for _, v := range values {
		segs := segmentize(v)
		key := shapeKey(segs)
		g, seen := groups[key]
		if !seen {
			g = newShapeGroup(segs)
			groups[key] = g
			order = append(order, key)
			continue
		}
		g.fold(segs)
	}
	if len(order) > maxShapes {
		return "", false
	}

	bodies := make([]string, 0, len(order))
	for _, key := range order {
		bodies = append(bodies, groups[key].render())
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

// shapeGroup accumulates the per-position length bounds of every value that
// shares one shape. kinds/lits are constant across the group (that is what the
// shape key guarantees); only lo/hi vary.
type shapeGroup struct {
	kinds   []tokKind
	lits    []rune
	lo      []int
	hi      []int
	classes []charClass // union of fine-grained classes per letter/digit run
}

func newShapeGroup(segs []segment) *shapeGroup {
	g := &shapeGroup{
		kinds:   make([]tokKind, len(segs)),
		lits:    make([]rune, len(segs)),
		lo:      make([]int, len(segs)),
		hi:      make([]int, len(segs)),
		classes: make([]charClass, len(segs)),
	}
	for i, s := range segs {
		g.kinds[i] = s.kind
		g.lits[i] = s.lit
		g.lo[i], g.hi[i] = s.n, s.n
		g.classes[i] = s.cls
	}
	return g
}

// fold widens the group's length bounds and per-run class union with another
// member of the same shape.
func (g *shapeGroup) fold(segs []segment) {
	for i, s := range segs {
		if s.n < g.lo[i] {
			g.lo[i] = s.n
		}
		if s.n > g.hi[i] {
			g.hi[i] = s.n
		}
		g.classes[i] |= s.cls
	}
}

// render emits the regex body (no anchors) for the group. Letter runs are
// narrowed to the actual observed sub-class (e.g. an all-hex lower run renders
// [a-f], not [a-z]); control and non-ASCII runs render bounded classes that
// never admit injection bytes they didn't already contain.
func (g *shapeGroup) render() string {
	var b strings.Builder
	for i, k := range g.kinds {
		q := quantifier(g.lo[i], g.hi[i])
		switch k {
		case tkLit:
			b.WriteString(escapeLit(g.lits[i]))
		case tkDigit:
			b.WriteString(`\d` + q)
		case tkLower, tkUpper:
			b.WriteString(regexForClass(g.classes[i]) + q)
		case tkControl:
			b.WriteString(`[\x00-\x1f\x7f]` + q)
		case tkNonASCII:
			b.WriteString(`[^\x00-\x7f]` + q)
		}
	}
	return b.String()
}

// escapeLit renders a single punctuation rune as a regex atom matching exactly
// that rune. Only printable-ASCII punctuation reaches here (runeKind == tkLit).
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
