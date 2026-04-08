package templater

import (
	"context"
	"strings"

	"github.com/walrus/wafcurs/internal/domain/model"
)

// Templater merges EndpointProfiles whose paths differ only in segments that
// look like parameters (high cardinality + uniform char-class). The simple
// regex normaliser in httpparse handles obvious cases like /users/123 →
// /users/{id}; this pass catches slug-style and hash-style IDs that the
// streaming normaliser can't see without the full corpus.
//
// Streaming-safe because input is the channel of already-aggregated
// EndpointProfiles — its size is bounded by the count of distinct endpoints,
// not by total request volume.
type Templater struct {
	// MinGroupSize is the minimum number of sibling profiles that must share
	// a candidate template before we collapse them. Lower → more aggressive
	// templating, higher false-positive risk of merging real distinct routes.
	MinGroupSize int
}

func New() *Templater { return &Templater{MinGroupSize: 3} }

// Template buffers the entire input channel, applies merge passes, then
// emits the (smaller) set of templated profiles. Closes `out` when done.
func (t *Templater) Template(ctx context.Context, in <-chan *model.EndpointProfile) (<-chan *model.EndpointProfile, error) {
	out := make(chan *model.EndpointProfile, 64)
	go func() {
		defer close(out)
		var buf []*model.EndpointProfile
		for {
			select {
			case <-ctx.Done():
				return
			case p, ok := <-in:
				if !ok {
					merged := t.mergeAll(buf)
					for _, m := range merged {
						select {
						case <-ctx.Done():
							return
						case out <- m:
						}
					}
					return
				}
				buf = append(buf, p)
			}
		}
	}()
	return out, nil
}

// mergeAll iteratively applies single-segment templatisation until no group
// of MinGroupSize profiles can be merged any further.
func (t *Templater) mergeAll(profiles []*model.EndpointProfile) []*model.EndpointProfile {
	if t.MinGroupSize <= 0 {
		t.MinGroupSize = 3
	}
	for {
		merged, changed := t.onePass(profiles)
		if !changed {
			return merged
		}
		profiles = merged
	}
}

// onePass groups by (Method, SegCount), finds the best segment to templatise
// per group, applies the merge, and returns the new profile set.
func (t *Templater) onePass(profiles []*model.EndpointProfile) ([]*model.EndpointProfile, bool) {
	type bucketKey struct {
		Method   string
		SegCount int
	}
	buckets := map[bucketKey][]*model.EndpointProfile{}
	for _, p := range profiles {
		segs := splitPath(p.Key.Endpoint)
		k := bucketKey{Method: p.Key.Method, SegCount: len(segs)}
		buckets[k] = append(buckets[k], p)
	}

	var out []*model.EndpointProfile
	changed := false
	for _, group := range buckets {
		if len(group) < t.MinGroupSize {
			out = append(out, group...)
			continue
		}
		merged, ok := t.mergeGroup(group)
		if ok {
			changed = true
			out = append(out, merged...)
		} else {
			out = append(out, group...)
		}
	}
	return out, changed
}

// mergeGroup finds the segment column that yields the largest valid merge
// (≥ MinGroupSize, all values matching a single char-class) and folds the
// matching profiles together. Returns the new profile slice and whether a
// merge actually happened.
func (t *Templater) mergeGroup(group []*model.EndpointProfile) ([]*model.EndpointProfile, bool) {
	segs := splitPath(group[0].Key.Endpoint)
	bestCol := -1
	bestKey := ""
	bestVar := ""
	bestMembers := []*model.EndpointProfile(nil)

	for col := 0; col < len(segs); col++ {
		// Group by signature where col is wild-carded.
		sigGroups := map[string][]*model.EndpointProfile{}
		for _, p := range group {
			s := splitPath(p.Key.Endpoint)
			s[col] = "*"
			sigGroups[strings.Join(s, "/")] = append(sigGroups[strings.Join(s, "/")], p)
		}
		for sig, members := range sigGroups {
			if len(members) < t.MinGroupSize {
				continue
			}
			// Inspect actual values at this column across members. All values
			// must share one char-class for a valid template.
			values := make([]string, 0, len(members))
			for _, m := range members {
				values = append(values, splitPath(m.Key.Endpoint)[col])
			}
			if alreadyTemplatised(values) {
				continue // segment is already {id}, {uuid}, … — skip
			}
			variable, ok := classifyValues(values)
			if !ok {
				continue
			}
			if len(members) > len(bestMembers) {
				bestCol = col
				bestKey = sig
				bestVar = variable
				bestMembers = members
			}
		}
	}

	if bestCol < 0 {
		return nil, false
	}

	// Build the new template path and merge member profiles.
	templateSegs := strings.Split(bestKey, "/")
	templateSegs[bestCol] = bestVar
	newKey := model.EndpointKey{
		Method:   group[0].Key.Method,
		Endpoint: strings.Join(templateSegs, "/"),
	}
	merged := mergeProfiles(newKey, bestMembers)

	// Carry forward profiles that weren't part of the merge.
	out := []*model.EndpointProfile{merged}
	skip := map[*model.EndpointProfile]bool{}
	for _, m := range bestMembers {
		skip[m] = true
	}
	for _, p := range group {
		if !skip[p] {
			out = append(out, p)
		}
	}
	return out, true
}

func mergeProfiles(key model.EndpointKey, members []*model.EndpointProfile) *model.EndpointProfile {
	merged := model.NewEndpointProfileWithSampler(key, members[0].Sampler)
	maxDistinct := merged.Sampler.MaxDistinct
	if maxDistinct <= 0 {
		maxDistinct = model.DefaultMaxDistinct
	}
	for _, m := range members {
		merged.Hits += m.Hits
		for ct, n := range m.ContentTypes {
			merged.ContentTypes[ct] += n
		}
		for id, pp := range m.Parameters {
			existing, ok := merged.Parameters[id]
			if !ok {
				clone := *pp
				clone.Values = append([]string(nil), pp.Values...)
				if pp.Distinct != nil {
					clone.Distinct = make(map[string]struct{}, len(pp.Distinct))
					for k := range pp.Distinct {
						clone.Distinct[k] = struct{}{}
					}
				}
				merged.Parameters[id] = &clone
				continue
			}
			existing.Values = append(existing.Values, pp.Values...)
			existing.Optional = existing.Optional || pp.Optional
			existing.Seen += pp.Seen
			if pp.Seen > 0 {
				if existing.MinLen == 0 || pp.MinLen < existing.MinLen {
					existing.MinLen = pp.MinLen
				}
				if pp.MaxLen > existing.MaxLen {
					existing.MaxLen = pp.MaxLen
				}
			}
			// Distinct: union, propagate overflow eagerly so an over-budget
			// merge correctly disqualifies enum inference downstream.
			if existing.DistinctOverflow || pp.DistinctOverflow {
				existing.DistinctOverflow = true
				existing.Distinct = nil
			} else if pp.Distinct != nil {
				for k := range pp.Distinct {
					existing.Distinct[k] = struct{}{}
				}
				if len(existing.Distinct) > maxDistinct {
					existing.DistinctOverflow = true
					existing.Distinct = nil
				}
			}
		}
	}
	// Cap each parameter's reservoir to the sampler size; deterministic
	// truncation (first N) is fine post-merge since sample order within each
	// member was already random per Vitter-R.
	size := merged.Sampler.ReservoirSize
	if size <= 0 {
		size = model.DefaultReservoirSize
	}
	for _, pp := range merged.Parameters {
		if len(pp.Values) > size {
			pp.Values = pp.Values[:size]
		}
	}
	return merged
}

func splitPath(p string) []string {
	if p == "" || p == "/" {
		return []string{""}
	}
	return strings.Split(p, "/")
}
