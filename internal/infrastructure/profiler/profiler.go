package profiler

import (
	"context"

	"github.com/walrus/wafcurs/internal/domain/model"
)

// InMemory aggregates every ParsedRequest in a single map, then flushes one
// *model.EndpointProfile per key once the input closes. Memory is bounded by
// the number of distinct endpoints, not by total request volume.
type InMemory struct{}

func New() *InMemory { return &InMemory{} }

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
					prof = model.NewEndpointProfile(key)
					buckets[key] = prof
				}
				prof.Observe(req)
			}
		}
	}()
	return out, nil
}
