// Package rpni implements a positive-only regular-language inference
// engine based on k-tails state merging over a Prefix Tree Acceptor.
// Compared to the default lattice engine it produces tighter constraints
// for parameters with internal structure (formatted IDs, prefixed tokens)
// at the cost of higher inference time and larger output regexes.
package rpni

import (
	"context"
	"sort"

	"github.com/walrus/wafcurs/internal/domain/model"
)

// Engine is a port.InferenceEngine that synthesises constraints by
// learning a DFA per parameter and serialising it to a regex.
type Engine struct {
	K          int // k-tails merge depth; 2..4 is the useful range
	MaxSamples int // hard cap on training values fed to RPNI; protects O(n²)
}

func New() *Engine {
	return &Engine{K: 2, MaxSamples: 256}
}

func (e *Engine) Infer(_ context.Context, prof *model.EndpointProfile) (*model.EndpointRules, error) {
	out := &model.EndpointRules{Key: prof.Key, MaxBodySize: prof.MaxBodySize}

	for _, pp := range prof.Parameters {
		out.Constraints = append(out.Constraints, e.constraintFor(pp))
	}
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
	return out, nil
}

func (e *Engine) constraintFor(pp *model.ParameterProfile) model.Constraint {
	base := model.Constraint{
		ParamName: pp.Name,
		Source:    pp.Source,
		Optional:  pp.Optional,
		Kind:      model.ConstraintRegex,
	}
	if pp.Seen > 0 {
		base.MinLen, base.MaxLen = pp.MinLen, pp.MaxLen
	}

	samples := pp.Values
	if len(samples) == 0 {
		base.Regex = `^$`
		return base
	}
	// Cap sample count — RPNI / k-tails are quadratic-ish and we already
	// run after the reservoir sampler.
	if e.MaxSamples > 0 && len(samples) > e.MaxSamples {
		// Take a deterministic prefix; the reservoir is already a random
		// subset of the corpus, so truncating it doesn't bias the result
		// any further.
		samples = samples[:e.MaxSamples]
	}

	d := buildPTA(samples)
	d = ktailsMerge(d, e.K)
	base.Regex = dfaToRegex(d)
	return base
}
