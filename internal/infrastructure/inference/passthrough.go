package inference

import (
	"context"

	"github.com/walrus/wafcurs/internal/domain/model"
)

// Passthrough is a placeholder InferenceEngine: it emits one Constraint per
// observed parameter with empty Regex. The real DFA / character-class engine
// replaces this in a later commit.
type Passthrough struct{}

func New() *Passthrough { return &Passthrough{} }

func (p *Passthrough) Infer(_ context.Context, prof *model.EndpointProfile) (*model.EndpointRules, error) {
	out := &model.EndpointRules{Key: prof.Key}
	for _, pp := range prof.Parameters {
		out.Constraints = append(out.Constraints, model.Constraint{
			Kind:      model.ConstraintRegex,
			ParamName: pp.Name,
			Source:    pp.Source,
			Optional:  pp.Optional,
		})
	}
	return out, nil
}
