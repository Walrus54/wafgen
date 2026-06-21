package inference

import (
	"sort"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

// inferSchema derives the structural (request-shape) layer from an endpoint
// profile: the closed-world set of parameter names per source, plus the names
// that stayed scalar (so a repeat occurrence is HPP). It is a pure read over
// data the profiler already collected — no learning beyond a confidence gate.
//
// Returns nil when the endpoint saw fewer than minHits requests: a closed-world
// allowlist built from too little traffic would reject legitimate-but-rare
// parameters (CSRF tokens, analytics keys), so we abstain rather than guess.
func inferSchema(prof *model.EndpointProfile, minHits uint64) *model.SchemaRules {
	if prof.Hits < minHits || len(prof.Parameters) == 0 {
		return nil
	}

	known := map[model.ParamSource][]string{}
	var scalar []model.ParamKey
	for _, pp := range prof.Parameters {
		known[pp.Source] = append(known[pp.Source], pp.Name)
		// HPP guards only for query/form: those are the collections an attacker
		// pollutes with `id=1&id=2`. JSON arrays legitimately repeat via [*] and
		// header/cookie multiplicity is handled by the protocol layer.
		if pp.MaxOccurrences <= 1 && (pp.Source == model.ParamQuery || pp.Source == model.ParamForm) {
			scalar = append(scalar, model.ParamKey{Source: pp.Source, Name: pp.Name})
		}
	}
	for src := range known {
		sort.Strings(known[src])
	}
	sort.Slice(scalar, func(i, j int) bool {
		if scalar[i].Source != scalar[j].Source {
			return scalar[i].Source < scalar[j].Source
		}
		return scalar[i].Name < scalar[j].Name
	})
	return &model.SchemaRules{KnownNames: known, ScalarNames: scalar}
}
