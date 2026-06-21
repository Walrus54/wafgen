package inference

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"unicode/utf8"

	"github.com/Walrus54/wafgen/internal/domain/model"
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
	DistOrder         int // Markov order for Layer C (0/1 = order-1, the default)

	// EmitSkeleton enables the structural-fingerprint layer (skeleton.go): on a
	// permissive free-text fallback whose values carried injection punctuation,
	// it replaces the class-union with the closed-world set of structural
	// skeletons observed in legit traffic — strictly tighter, sound, and
	// exported verbatim as @rx. MaxFingerprints caps the distinct-skeleton count
	// above which the closed-world set is judged too varied to generalise (it
	// would reject held-out legit values), and the layer abstains. Like the
	// template and distributional layers it only engages when the reservoir
	// sample is complete and holds at least SkeletonMinSamples values.
	EmitSkeleton       bool
	MaxFingerprints    int
	SkeletonMinSamples int

	// EmitDistRegex attaches the EXPORTABLE distillation of Layer C: a deny-on-
	// match regex over character-class bigrams never seen in legit traffic
	// (distill.go). Unlike the Markov Dist model it ships in the Coraza .conf, so
	// a portable whitelist gets free-text distributional defence. Gated like Dist
	// (complete sample, ≥ MinSamplesForDist values). On by default.
	EmitDistRegex bool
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
		DistOrder:          3, // sample-gated down per effectiveDistOrder
		EmitSkeleton:       true,
		MaxFingerprints:    16,
		SkeletonMinSamples: 30,
		EmitDistRegex:      true,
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

	// Typed-token template. Preserves internal structure (prefixes, separators,
	// fixed-width segments) that the class-union fallback would flatten away.
	//
	// The shape groups and their per-segment {min,max} bounds are folded online
	// over the full stream (ParameterProfile.Shapes), so — unlike the old
	// reservoir-sample template — the bounds stay sound under eviction: a
	// high-traffic structured field keeps its tight template instead of decaying
	// to the class-union once the sample is no longer the whole population.
	// Seen==0 marks a unit-test fixture that set Values directly, so fold those.
	if rx, ok := e.inferTemplate(pp); ok {
		base.Kind = model.ConstraintRegex
		base.Regex = rx
		return base
	}

	// Structural-fingerprint layer: on the permissive free-text case — a field
	// whose legit values actually used injection punctuation, so a class-union
	// would admit `' " ( ) ; < >` anywhere — replace the union with the
	// closed-world set of structural skeletons observed in training. It pins
	// where metacharacters may appear instead of allowing them free, is strictly
	// tighter, and exports as @rx like any regex. The skeleton set is folded
	// online (ParameterProfile.Skeletons), so — like the template — it stays
	// active under reservoir eviction; abstains when too varied to generalise.
	var rx string
	if e.EmitSkeleton && cls&clsInjPunct != 0 {
		if benign := regexForClass(cls &^ clsInjPunct); benign != "" {
			if sk, ok := e.inferSkeleton(pp, benign, maxLen); ok {
				rx = sk
			}
		}
	}

	// Fallback: union of character classes observed, anchored, length-bounded.
	// Always finite — the length bound caps even the widest class — so the
	// engine never emits an unbounded permissive whitelist.
	if rx == "" {
		body := regexForClass(cls)
		if body == "" {
			body = `[\x20-\x7e]`
		}
		rx = `^` + body + quantifier(minLen, maxLen) + `$`
	}
	base.Kind = model.ConstraintRegex
	base.Regex = rx

	// Exportable Layer C: distil the legit class-bigram structure into a
	// deny-on-match regex that ships in the Coraza .conf (engine.go's Dist model
	// below is Go-matcher-only). Built from the online-folded BigramSeen table,
	// so — unlike the reservoir-bound Dist/template/skeleton — it stays active on
	// high-traffic endpoints where the sample evicted. Seen==0 marks a unit-test
	// fixture that set Values directly, so fold from the slice there.
	if e.EmitDistRegex {
		if pp.Seen > 0 {
			if pp.Seen >= uint64(e.MinSamplesForDist) {
				base.DistRegex = distillBigramDenyFromSeen(pp.BigramSeen)
			}
		} else if len(pp.Values) >= e.MinSamplesForDist {
			base.DistRegex = distillBigramDeny(pp.Values)
		}
	}

	// Layer C: this fallback is the permissive case — a free-text field whose
	// regex admits any in-class byte string of the right length, so it leaks
	// structurally-different payloads. Attach a distributional model when the
	// sample is complete (no eviction, same soundness rule as the template) and
	// large enough to trust. It is enforced by the Go matcher, never exported.
	if e.EmitDist && sampleComplete(pp) && len(pp.Values) >= e.MinSamplesForDist {
		ord := effectiveDistOrder(len(pp.Values), e.DistOrder)
		base.Dist = model.NewCharMarkovOrder(pp.Values, e.DistMargin, ord)
	}
	return base
}

// inferTemplate renders the token-template constraint, preferring the online-
// folded shape groups (ParameterProfile.Shapes, eviction-independent) when the
// profile was driven by Observe (Seen > 0). For Seen==0 unit-test fixtures that
// populated Values directly it folds those instead. Returns ok == false when
// the shapes overflowed, were too few, or too many to template.
func (e *Engine) inferTemplate(pp *model.ParameterProfile) (string, bool) {
	if pp.Seen > 0 {
		if pp.ShapeOverflow {
			return "", false
		}
		return templateFromGroups(pp.ShapeOrder, pp.Shapes, e.MaxShapes)
	}
	return templateRegex(pp.Values, e.MaxShapes)
}

// inferSkeleton renders the structural-fingerprint constraint, preferring the
// online-folded skeleton set (ParameterProfile.Skeletons, eviction-independent)
// when the profile was driven by Observe (Seen > 0); for Seen==0 fixtures it
// folds Values. Returns ok == false when the set overflowed, held too few
// samples, or spans too many skeletons to form a closed-world whitelist.
func (e *Engine) inferSkeleton(pp *model.ParameterProfile, benign string, maxRun int) (string, bool) {
	if pp.Seen > 0 {
		if pp.SkeletonOverflow || pp.Seen < uint64(e.SkeletonMinSamples) {
			return "", false
		}
		return skeletonFromSet(pp.SkeletonOrder, pp.Skeletons, benign, e.MaxFingerprints, maxRun)
	}
	if len(pp.Values) < e.SkeletonMinSamples {
		return "", false
	}
	return skeletonRegex(pp.Values, benign, e.MaxFingerprints, maxRun)
}

// effectiveDistOrder caps the configured Markov order by what the sample can
// actually populate. A higher order conditions on more preceding classes — far
// more contexts ((K+1)^order) — so on a small sample most contexts stay unseen,
// the threshold (training max) overfits, and held-out values trip novel
// contexts as false positives. The field-level harness shows order-3 costing
// ~2.7% FP at ~200 samples but only ~0.2% at ~4000, so we step the order up with
// the sample size: never richer grammar than the data justifies. target ≤ 1
// (or unset) pins order 1, preserving the original behaviour.
func effectiveDistOrder(n, target int) int {
	if target < 1 {
		target = 1
	}
	ord := 1
	if n >= 256 {
		ord = 2
	}
	if n >= 1024 {
		ord = 3
	}
	if ord > target {
		ord = target
	}
	return ord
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
