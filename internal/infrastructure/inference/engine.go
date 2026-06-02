package inference

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"unicode/utf8"

	"github.com/walrus/wafcurs/internal/domain/model"
)

// Engine is the deterministic format-inference synthesiser. For each observed
// parameter it picks the tightest constraint it can justify from the data:
//
//	enum        — distinct value count ≤ MaxEnumCardinality
//	UUID        — every value is a canonical 8-4-4-4-12 hex UUID
//	integer     — every value is pure digits
//	template    — every value shares one of ≤ MaxShapes typed-token shapes,
//	              e.g. `^[A-Z]{2}\d{4}$` for values like "AB1234"
//	class+length— heterogeneous values fall back to the union of character
//	              classes observed, bounded by length
//
// The template stage is the core of the engine: it tokenises each value into
// maximal runs of one character category (digit / lower / upper / other) plus
// single-character punctuation literals, groups values by the resulting shape,
// and renders a per-segment regex with length bounds. This preserves positional
// structure that a global character-class union throws away.
//
// Every branch is deterministic — identical input yields byte-identical output —
// and the fallback is always length-bounded, never the permissive `.*` that a
// state-merging learner degenerates to when it cannot generalise.
type Engine struct {
	MaxEnumCardinality int // distinct values ≤ this → emit enum
	MaxShapes          int // distinct token-shapes ≤ this → emit a template/alternation

	// EmitSchema enables the structural layer (allowed parameter-name set +
	// HPP guards). SchemaMinHits is the per-endpoint request count below which
	// the closed-world set is considered untrustworthy and suppressed.
	EmitSchema    bool
	SchemaMinHits uint64

	// EmitDist attaches the distributional layer (Layer C): a char-class Markov
	// anomaly model on permissive free-text fallbacks, enforced by the Go
	// matcher (holdout/adversarial eval), not the Coraza export. DistMargin
	// widens the model's threshold above the training maximum (the
	// false-positive/recall knob); MinSamplesForDist is the sample-size floor
	// below which a distribution can't be trusted. Off by default.
	EmitDist          bool
	DistMargin        float64
	MinSamplesForDist int
}

func New() *Engine {
	// MaxShapes is deliberately small: token-templating only pays off when a
	// field has a handful of fixed formats. Many shapes signal a free-form or
	// alphabet-homogeneous field (hex ids, mixed alnum tokens) where the
	// class-union fallback is both tighter (it narrows [a-f0-9]) and cleaner
	// than a sprawling shape alternation — so we hand those to the fallback.
	return &Engine{
		MaxEnumCardinality: 8,
		MaxShapes:          4,
		EmitSchema:         true,
		SchemaMinHits:      20,
		DistMargin:         0.5,
		MinSamplesForDist:  30,
	}
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

const canonicalUUIDRegex = `^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`

func (e *Engine) Infer(_ context.Context, prof *model.EndpointProfile) (*model.EndpointRules, error) {
	out := &model.EndpointRules{Key: prof.Key, MaxBodySize: prof.MaxBodySize}

	for _, pp := range prof.Parameters {
		out.Constraints = append(out.Constraints, e.constraintFor(pp))
	}
	// Sort constraints by (source, name) for byte-identical output.
	sort.Slice(out.Constraints, func(i, j int) bool {
		if out.Constraints[i].Source != out.Constraints[j].Source {
			return out.Constraints[i].Source < out.Constraints[j].Source
		}
		return out.Constraints[i].ParamName < out.Constraints[j].ParamName
	})

	for ct := range prof.ContentTypes {
		out.AllowedContentTypes = append(out.AllowedContentTypes, ct)
	}
	sort.Strings(out.AllowedContentTypes)

	if e.EmitSchema {
		out.Schema = inferSchema(prof, e.SchemaMinHits)
	}

	return out, nil
}

// sampleComplete reports whether pp.Values holds every value the parameter ever
// saw — i.e. the reservoir never evicted. Seen == 0 marks a unit-test fixture
// that populated Values directly (the slice is the population by construction);
// otherwise the reservoir appends every value until full, so eviction has
// happened exactly when more values were seen than are retained.
func sampleComplete(pp *model.ParameterProfile) bool {
	return pp.Seen <= uint64(len(pp.Values))
}

func (e *Engine) constraintFor(pp *model.ParameterProfile) model.Constraint {
	base := model.Constraint{
		ParamName: pp.Name,
		Source:    pp.Source,
		Optional:  pp.Optional,
	}

	minLen, maxLen, uniq, allUUID, allInt, cls := e.stats(pp)
	base.MinLen, base.MaxLen = minLen, maxLen

	// Enum: a small, bounded distinct set is the tightest possible constraint.
	if len(uniq) > 0 && len(uniq) <= e.MaxEnumCardinality {
		sort.Strings(uniq)
		base.Kind = model.ConstraintEnum
		base.Enum = uniq
		return base
	}

	// UUID: canonical hex shape; a named base type rendered verbatim.
	if allUUID {
		base.Kind = model.ConstraintRegex
		base.Regex = canonicalUUIDRegex
		return base
	}

	// Pure integer: a degenerate single-shape template kept as its own kind so
	// the exporter and reports can recognise numeric fields.
	if allInt {
		base.Kind = model.ConstraintInteger
		base.Regex = `^\d` + quantifier(minLen, maxLen) + `$`
		return base
	}

	// Typed-token template over the sampled values. Preserves internal
	// structure (prefixes, separators, fixed-width segments) that the
	// class-union fallback would flatten away.
	//
	// The template derives per-segment {min,max} length bounds from pp.Values,
	// the reservoir sample — unlike every other branch, which reads stream-wide
	// online folds. That is only stream-sound when the sample is the whole
	// population: once the reservoir has evicted (Seen exceeds the retained
	// count), a held-out value may carry a run length outside the sampled range,
	// and a template built from the tighter sample bounds would reject it at
	// runtime — a false positive on legitimate traffic. So when the sample is
	// incomplete we decline the tight template and fall through to the
	// class-union constraint, whose bounds come from the (eviction-independent)
	// online MinLen/MaxLen folds.
	if sampleComplete(pp) {
		if rx, ok := templateRegex(pp.Values, e.MaxShapes); ok {
			base.Kind = model.ConstraintRegex
			base.Regex = rx
			return base
		}
	}

	// Fallback: union of character classes observed, anchored, length-bounded.
	// Always finite — the length bound caps even the widest class — so the
	// engine never emits an unbounded permissive whitelist.
	body := regexForClass(cls)
	if body == "" {
		body = `[\x20-\x7e]`
	}
	base.Kind = model.ConstraintRegex
	base.Regex = `^` + body + quantifier(minLen, maxLen) + `$`

	// Layer C: this fallback is the permissive case — a free-text field whose
	// regex admits any in-class byte string of the right length, so it leaks
	// structurally-different payloads. Attach a distributional model when the
	// sample is complete (no eviction, same soundness rule as the template) and
	// large enough to trust. It is enforced by the Go matcher, never exported.
	if e.EmitDist && sampleComplete(pp) && len(pp.Values) >= e.MinSamplesForDist {
		base.Dist = model.NewCharMarkov(pp.Values, e.DistMargin)
	}
	return base
}

// stats resolves the aggregates the constraint synthesiser needs, preferring
// the online folds tracked over every observed value (Seen > 0) so the result
// can't drift with reservoir eviction or worker arrival order. Seen == 0 marks
// a unit-test fixture that populated Values directly, so everything is derived
// from the slice.
func (e *Engine) stats(pp *model.ParameterProfile) (minLen, maxLen int, uniq []string, allUUID, allInt bool, cls charClass) {
	if pp.Seen > 0 {
		minLen, maxLen = pp.MinLen, pp.MaxLen
		allUUID, allInt, cls = pp.AllUUID, pp.AllInteger, pp.ClassUnion
		switch {
		case pp.DistinctOverflow:
			// Cardinality known to exceed the tracker cap — definitionally not
			// an enum, leave uniq nil.
		default:
			uniq = make([]string, 0, len(pp.Distinct))
			for v := range pp.Distinct {
				uniq = append(uniq, v)
			}
		}
		return minLen, maxLen, uniq, allUUID, allInt, cls
	}

	minLen, maxLen = lengthBounds(pp.Values)
	uniq = distinct(pp.Values)
	allUUID = allMatch(pp.Values, uuidRe)
	allInt = allInteger(pp.Values)
	for _, v := range pp.Values {
		cls |= classOf(v)
	}
	return minLen, maxLen, uniq, allUUID, allInt, cls
}

// quantifier renders an RE2 repetition suffix: empty for a single mandatory
// char, `{n}` when the bounds coincide, `{min,max}` otherwise. Shared by the
// template renderer and the class-union fallback.
func quantifier(minLen, maxLen int) string {
	if minLen == maxLen {
		if minLen == 1 {
			return ""
		}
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
		if !model.IsAllDigits(v) {
			return false
		}
	}
	return true
}
