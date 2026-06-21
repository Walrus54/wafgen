package inference

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

// The structural-fingerprint layer (closed-world skeleton) is the answer to the
// inherent weakness of the class-union fallback: on a free-text field whose
// legitimate values already contain injection-relevant punctuation (a comment
// with apostrophes and parentheses, a search box with quotes), the union
// `^[..."'()...]{m,n}$` admits those metacharacters *anywhere*, so a SQLi or XSS
// payload built from the very same character set passes. The discriminator
// between legit prose and an injection is not the alphabet — both draw on
// `' " ( ) ; < >` — but the *structure*: where those metacharacters sit
// relative to the surrounding text.
//
// This layer models exactly that. Each value is folded to a skeleton: maximal
// runs of benign characters collapse to a single placeholder, while every
// injection-relevant punctuation rune (model.ClassInjPunct) is pinned in place.
// The whitelist is the closed set of skeletons observed in legitimate traffic —
// the same closed-world principle as the schema layer, lifted from parameter
// names to intra-value structure. A held-out value is admitted iff its skeleton
// was seen; an injection introduces a metacharacter arrangement (a quote
// followed by an operator, a `<tag>` shape) that natural text never produced,
// so it is rejected.
//
// Crucially the skeleton renders to an ordinary anchored regex — benign
// placeholders become the field's benign character class, structural runes
// their escaped literals — so it exports verbatim as a Coraza `@rx` like every
// other constraint, with no new operator. It is strictly tighter than the
// class-union it replaces (same benign alphabet, but metacharacters confined to
// observed positions instead of free everywhere).

// The skeleton primitives (model.SkeletonOf / model.SkeletonKey / model.SkelTok)
// live in the domain so the skeleton SET can be folded online over the full
// stream during profiling (ParameterProfile.Skeletons), the same eviction-free
// treatment Shapes gives the template. This file renders a folded set into a
// regex.

// renderSkeleton emits the anchorless regex body for one skeleton: benign
// placeholders become the field's benign class, structural runes their escaped
// literals. Every run — benign or structural — is bounded by maxRun (the
// field's longest observed value), so the skeleton inherits the class-union's
// length cap instead of degenerating to an unbounded `*`. Without this the
// skeleton would admit arbitrarily long values the class-union rejected, making
// it *looser* than the fallback it replaces rather than strictly tighter.
func renderSkeleton(toks []model.SkelTok, benignBody string, maxRun int) string {
	var b strings.Builder
	for _, t := range toks {
		if t.Benign {
			b.WriteString(benignBody + fmt.Sprintf("{0,%d}", maxRun))
			continue
		}
		b.WriteString(escapeLit(t.R) + fmt.Sprintf("{1,%d}", maxRun))
	}
	return b.String()
}

// skeletonFromSet renders the closed-world structural-fingerprint regex from a
// folded skeleton set. benignBody is the field's benign character class (its
// class-union with the injection-punctuation atom removed); the caller
// guarantees the field actually used injection punctuation, so this layer has
// something to constrain. Returns ok == false — so the caller keeps the looser
// class-union fallback — when the set is empty, spans more than maxFingerprints
// skeletons (too varied to generalise), or the rendered regex is too long or
// fails to compile. Every contributing value matches its rendered body by
// construction (benign runs ≤ maxRun, structural runs collapsed and ≤ maxRun),
// so no per-value re-check is needed on this path.
func skeletonFromSet(order []string, set map[string][]model.SkelTok, benignBody string, maxFingerprints, maxRun int) (string, bool) {
	if len(order) == 0 || benignBody == "" || maxRun < 1 || len(order) > maxFingerprints {
		return "", false
	}

	bodies := make([]string, 0, len(order))
	for _, key := range order {
		bodies = append(bodies, renderSkeleton(set[key], benignBody, maxRun))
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

// skeletonRegex folds values into a skeleton set and renders it, then verifies
// the result matches every input value (positive-preservation belt). The engine
// folds the set online (ParameterProfile.Skeletons) and renders via
// skeletonFromSet directly; this values-based form backs the unit tests and the
// Seen==0 test fixtures.
func skeletonRegex(values []string, benignBody string, maxFingerprints, maxRun int) (string, bool) {
	if len(values) == 0 {
		return "", false
	}
	order := make([]string, 0)
	set := make(map[string][]model.SkelTok)
	for _, v := range values {
		toks := model.SkeletonOf(v)
		key := model.SkeletonKey(toks)
		if _, ok := set[key]; !ok {
			set[key] = toks
			order = append(order, key)
		}
	}

	rx, ok := skeletonFromSet(order, set, benignBody, maxFingerprints, maxRun)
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
