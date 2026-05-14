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
//
// Two merge strategies are available:
//
//   - k-tails (default, positive-only): merges any pair of states whose
//     k-deep local subgraph is identical. Sound but over-generalises when
//     the positive sample is sparse.
//
//   - classical RPNI (when Negatives or AutoNegatives is set): on top of
//     k-tails, every candidate merge is also vetted against a set of
//     negative samples; merges that would cause the DFA to accept any
//     negative are rolled back. Strictly tighter than k-tails on the same
//     positives; falls back to positive-only behaviour when Negatives is
//     empty so callers can pass a pcap-only workload through unchanged.
type Engine struct {
	K          int // k-tails merge depth; 2..4 is the useful range
	MaxSamples int // hard cap on training values fed to RPNI; protects O(n²)

	// Negatives are per-Engine adversarial samples vetted against every
	// candidate merge. When empty, the engine behaves as positive-only
	// k-tails. Tests and the CLI populate this via SynthesiseNegatives or
	// from a user-supplied file.
	Negatives []string

	// AutoNegatives, when set, instructs constraintFor to synthesise
	// negatives from each parameter's own positive sample before running
	// RPNI. Composes additively with the static Negatives field.
	AutoNegatives int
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

	negatives := e.negativesFor(samples)
	if len(negatives) > 0 {
		// Classical RPNI on the raw PTA. The merge schedule already does
		// what k-tails would do (every locally-equivalent pair attempts a
		// merge) but vetoes through the negative-sample check, producing
		// a strictly tighter DFA. Running k-tails first would commit
		// over-generalising merges that RPNI cannot un-do.
		d = rpniMerge(d, samples, negatives)
	} else {
		d = ktailsMerge(d, e.K)
	}

	base.Regex = dfaToRegex(d)
	return base
}

// negativesFor merges the engine's static Negatives list with freshly
// synthesised mutations of the parameter's own positive sample, when
// AutoNegatives is non-zero. The result is the negative-sample set
// vetted against every RPNI merge for this parameter.
func (e *Engine) negativesFor(positives []string) []string {
	if e.AutoNegatives <= 0 && len(e.Negatives) == 0 {
		return nil
	}
	var out []string
	out = append(out, e.Negatives...)
	if e.AutoNegatives > 0 {
		out = append(out, SynthesiseNegatives(positives, e.AutoNegatives)...)
	}
	return out
}
