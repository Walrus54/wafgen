package model

import "strings"

// TokKind is the category of a single token in a value's tokenisation.
// Digit / lower / upper / control / non-ASCII are maximal same-kind runs; Lit is
// a single punctuation character carried verbatim so separators ("-", ".", "/")
// pin structure. Tokenisation lives in the domain because "what is the
// typed-token shape of this value" is a property of the data — the same reason
// CharClass does; the inference layer renders a regex from it, online folding in
// ParameterProfile accumulates it over the stream.
type TokKind uint8

const (
	TkDigit    TokKind = iota // maximal run of [0-9]
	TkLower                   // maximal run of [a-z]
	TkUpper                   // maximal run of [A-Z]
	TkControl                 // maximal run of C0/C1 control chars + DEL
	TkNonASCII                // maximal run of runes >= 0x80
	TkLit                     // one printable-ASCII punctuation rune, verbatim
)

// Segment is one token of a value after tokenisation: its kind, the literal rune
// (only meaningful for TkLit), its rune length, and — for letter/digit runs —
// the union of fine-grained character classes the run covered, so rendering can
// narrow e.g. an all-hex lower run to [a-f] instead of [a-z].
type Segment struct {
	Kind TokKind
	Lit  rune
	N    int
	Cls  CharClass
}

// Segmentize splits a value into typed tokens. Digit / lower / upper / control /
// non-ASCII characters coalesce into maximal same-kind runs; every printable-
// ASCII punctuation rune becomes its own length-1 literal token so the shape
// encodes exact separator placement.
func Segmentize(s string) []Segment {
	var segs []Segment
	for _, r := range s {
		k := runeKind(r)
		if k == TkLit {
			segs = append(segs, Segment{Kind: TkLit, Lit: r, N: 1})
			continue
		}
		rc := Classify(r)
		if n := len(segs); n > 0 && segs[n-1].Kind == k {
			segs[n-1].N++
			segs[n-1].Cls |= rc
			continue
		}
		segs = append(segs, Segment{Kind: k, N: 1, Cls: rc})
	}
	return segs
}

func runeKind(r rune) TokKind {
	switch {
	case r >= '0' && r <= '9':
		return TkDigit
	case r >= 'a' && r <= 'z':
		return TkLower
	case r >= 'A' && r <= 'Z':
		return TkUpper
	case r >= 0x20 && r <= 0x7e:
		return TkLit
	case r < 0x80:
		return TkControl // ASCII but not printable: C0 control or DEL
	default:
		return TkNonASCII
	}
}

// ShapeKey canonicalises a token sequence into a string equal for two values iff
// they share the same structure (same kinds in the same order, same literal
// punctuation in the same positions). Run lengths are deliberately excluded —
// they become the {min,max} bounds within a shape group.
func ShapeKey(segs []Segment) string {
	var b strings.Builder
	for _, s := range segs {
		switch s.Kind {
		case TkDigit:
			b.WriteByte('D')
		case TkLower:
			b.WriteByte('l')
		case TkUpper:
			b.WriteByte('U')
		case TkControl:
			b.WriteByte('C')
		case TkNonASCII:
			b.WriteByte('N')
		case TkLit:
			b.WriteByte('=')
			b.WriteRune(s.Lit)
		}
		b.WriteByte('\x00')
	}
	return b.String()
}

// ShapeGroup accumulates the per-position length bounds of every value sharing
// one shape. Kinds/Lits are constant across the group (the shape key guarantees
// it); only Lo/Hi and the per-run class union vary.
type ShapeGroup struct {
	Kinds   []TokKind
	Lits    []rune
	Lo      []int
	Hi      []int
	Classes []CharClass // union of fine-grained classes per letter/digit run
}

// NewShapeGroup seeds a group from the first value of a shape.
func NewShapeGroup(segs []Segment) *ShapeGroup {
	g := &ShapeGroup{
		Kinds:   make([]TokKind, len(segs)),
		Lits:    make([]rune, len(segs)),
		Lo:      make([]int, len(segs)),
		Hi:      make([]int, len(segs)),
		Classes: make([]CharClass, len(segs)),
	}
	for i, s := range segs {
		g.Kinds[i] = s.Kind
		g.Lits[i] = s.Lit
		g.Lo[i], g.Hi[i] = s.N, s.N
		g.Classes[i] = s.Cls
	}
	return g
}

// Fold widens the group's length bounds and per-run class union with another
// member of the same shape.
func (g *ShapeGroup) Fold(segs []Segment) {
	for i, s := range segs {
		if s.N < g.Lo[i] {
			g.Lo[i] = s.N
		}
		if s.N > g.Hi[i] {
			g.Hi[i] = s.N
		}
		g.Classes[i] |= s.Cls
	}
}

// SkelTok is one token of a structural skeleton (the closed-world fingerprint of
// the distributional layer's exportable shadow): either a benign placeholder (a
// collapsed maximal run of non-ClassInjPunct characters) or a single injection-
// relevant punctuation rune carried verbatim.
type SkelTok struct {
	Benign bool
	R      rune // structural rune, meaningful only when !Benign
}

// SkeletonOf folds a value into its structural skeleton: maximal runs of benign
// (non-ClassInjPunct) characters coalesce into one placeholder; each injection-
// relevant punctuation rune becomes its own token, with consecutive identical
// runs collapsed (so `”` and `”'` share a skeleton — count is not a structural
// distinction, position is).
func SkeletonOf(s string) []SkelTok {
	var toks []SkelTok
	inBenign := false
	for _, r := range s {
		if Classify(r) == ClassInjPunct {
			if n := len(toks); n > 0 && !toks[n-1].Benign && toks[n-1].R == r {
				continue // collapse a run of the same structural rune
			}
			toks = append(toks, SkelTok{R: r})
			inBenign = false
			continue
		}
		if !inBenign {
			toks = append(toks, SkelTok{Benign: true})
			inBenign = true
		}
	}
	return toks
}

// SkeletonKey canonicalises a token sequence so two values share a key iff they
// share a skeleton (same benign/structural pattern, same structural runes in the
// same positions). Benign run lengths are excluded — they float inside the
// rendered benign class.
func SkeletonKey(toks []SkelTok) string {
	var b strings.Builder
	for _, t := range toks {
		if t.Benign {
			b.WriteByte('T')
			continue
		}
		b.WriteByte('=')
		b.WriteRune(t.R)
	}
	return b.String()
}
