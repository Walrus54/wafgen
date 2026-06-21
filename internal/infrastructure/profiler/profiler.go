package profiler

import (
	"context"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

// InMemory aggregates every ParsedRequest in a single map, then flushes one
// *model.EndpointProfile per key once the input closes. Memory is bounded by
// the number of distinct endpoints × the SamplerConfig caps — not by total
// request volume.
type InMemory struct {
	Sampler model.SamplerConfig
}

func New() *InMemory { return &InMemory{} }

func NewWithSampler(s model.SamplerConfig) *InMemory { return &InMemory{Sampler: s} }

func (p *InMemory) Profile(ctx context.Context, in <-chan *model.ParsedRequest) (<-chan *model.EndpointProfile, error) {
	out := make(chan *model.EndpointProfile, 64)
	go func() {
		defer close(out)
		buckets := map[model.EndpointKey]*model.EndpointProfile{}
		for {
			select {
			case <-ctx.Done():
				return
			case req, ok := <-in:
				if !ok {
					for _, prof := range buckets {
						select {
						case <-ctx.Done():
							return
						case out <- prof:
						}
					}
					return
				}
				key := model.EndpointKey{Method: req.Method, Endpoint: req.Endpoint}
				prof, exists := buckets[key]
				if !exists {
					prof = model.NewEndpointProfileWithSampler(key, p.Sampler)
					buckets[key] = prof
				}
				prof.Observe(req)
			}
		}
	}()
	return out, nil
}
