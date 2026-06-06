package model

import (
	"hash/fnv"
	"math/rand"
	"unicode/utf8"
)

// SamplerConfig bounds the memory footprint of a profile. ReservoirSize caps
// how many distinct value samples each parameter retains for char-class /
// regex inference; MaxDistinct caps the exact-distinct-value set used for
// enum detection. Both default to sensible values when the zero struct is
// passed.
type SamplerConfig struct {
	ReservoirSize int // 0 → DefaultReservoirSize
	MaxDistinct   int // 0 → DefaultMaxDistinct
}

const (
	DefaultReservoirSize = 1024
	DefaultMaxDistinct   = 16
	// ShapeObserveCap bounds the distinct token shapes a parameter retains for
	// online template folding. It must be ≥ any engine MaxShapes (default 4): a
	// field with more shapes than the engine would template is dropped to the
	// class-union anyway, so retaining a few extra is enough to recognise that.
	ShapeObserveCap = 8
	// SkeletonObserveCap bounds the distinct structural skeletons retained for
	// online folding. It must be ≥ any engine MaxFingerprints (default 16): more
	// skeletons than that and the closed-world set wouldn't generalise, so the
	// layer abstains regardless.
	SkeletonObserveCap = 32
)

func (c SamplerConfig) reservoirSize() int {
	if c.ReservoirSize <= 0 {
		return DefaultReservoirSize
	}
	return c.ReservoirSize
}

func (c SamplerConfig) maxDistinct() int {
	if c.MaxDistinct <= 0 {
		return DefaultMaxDistinct
	}
	return c.MaxDistinct
}

// EndpointKey identifies a profile bucket. Equality must be value-based so
// the profiler can use it as a map key directly.
type EndpointKey struct {
	Method   string
	Endpoint string
}

// ParameterProfile is the bounded-memory summary of every value observed
// for a single (endpoint, source, name) triple. The inference engine reads
// Values + the side metadata (Seen / MinLen / MaxLen / Distinct) to choose
// between enum, character class, or numeric constraints.
//
// Values is a Vitter-R reservoir of size ≤ SamplerConfig.ReservoirSize.
// Distinct tracks the *exact* set of values seen as long as that set hasn't
// exceeded SamplerConfig.MaxDistinct; once it does, DistinctOverflow is set
// and Distinct itself is discarded — the inference engine treats overflow
// as "cardinality too high for enum."
type ParameterProfile struct {
	Name             string
	Source           ParamSource
	Values           []string
	Seen             uint64
	MinLen           int
	MaxLen           int
	Distinct         map[string]struct{}
	DistinctOverflow bool
	Optional         bool

	// Aggregates folded over EVERY observed value (not just the Values
	// reservoir), so the lattice inference engine is independent of both the
	// non-deterministic arrival order and reservoir eviction. ClassUnion is the
	// union of character categories; AllInteger / AllUUID stay true only while
	// every value seen so far matched. MinLen / MaxLen are rune counts to line
	// up with RE2 `{m,n}` quantifier semantics.
	ClassUnion CharClass
	AllInteger bool
	AllUUID    bool

	// BigramSeen folds every adjacent character-class transition over the FULL
	// stream (not the bounded Values reservoir): BigramSeen[a][b] is true once a
	// class-a rune was immediately followed by a class-b rune in any observed
	// value. The exportable distributional layer (distill) is built from this so
	// it learns independently of reservoir eviction and stays active on
	// high-traffic endpoints where Values has been sampled down. Bounded: 16×16.
	BigramSeen [NumCharClasses][NumCharClasses]bool

	// Shapes folds the token-template grouping over the FULL stream too: one
	// ShapeGroup per distinct token shape, accumulating per-segment {min,max}
	// length and class union. Like BigramSeen this frees the template layer from
	// the reservoir, so a high-traffic structured field keeps its tight per-value
	// template instead of degrading to the class-union once the sample evicts.
	// ShapeOverflow is set (and Shapes dropped) once more than ShapeObserveCap
	// distinct shapes appear — definitively too heterogeneous to template.
	Shapes        map[string]*ShapeGroup
	ShapeOrder    []string
	ShapeOverflow bool

	// Skeletons folds the structural-fingerprint set over the FULL stream, the
	// same eviction-free treatment for the skeleton layer that Shapes gives the
	// template: one distinct skeleton (token sequence) per key, capped at
	// SkeletonObserveCap. SkeletonOverflow is set (and the map dropped) past the
	// cap — too many structural shapes to form a closed-world whitelist.
	Skeletons        map[string][]SkelTok
	SkeletonOrder    []string
	SkeletonOverflow bool

	// MaxOccurrences is the most times this parameter name appeared within a
	// SINGLE request. 1 means it was always scalar; > 1 means it legitimately
	// repeats (multi-valued select, tag list). The schema inferer emits an HPP
	// guard (`&ARGS:x @gt 1`) only for names that stayed scalar throughout.
	MaxOccurrences int

	rng *rand.Rand
}

// EndpointProfile aggregates every ParsedRequest sharing an EndpointKey.
type EndpointProfile struct {
	Key          EndpointKey
	Hits         uint64
	Parameters   map[paramID]*ParameterProfile
	ContentTypes map[string]uint64 // observed content-types → hit count

	// Body-size bounds tracked across every Observe. MaxBodySize is later
	// emitted as a REQUEST_BODY_LENGTH @gt guard so outsized payloads
	// (zip-bombs, smuggled blobs) are dropped without ever touching the
	// parameter rules.
	MaxBodySize uint64

	Sampler SamplerConfig
}

type paramID struct {
	Source ParamSource
	Name   string
}

func NewEndpointProfile(k EndpointKey) *EndpointProfile {
	return NewEndpointProfileWithSampler(k, SamplerConfig{})
}

func NewEndpointProfileWithSampler(k EndpointKey, s SamplerConfig) *EndpointProfile {
	return &EndpointProfile{
		Key:          k,
		Parameters:   map[paramID]*ParameterProfile{},
		ContentTypes: map[string]uint64{},
		Sampler:      s,
	}
}

func (p *EndpointProfile) Observe(req *ParsedRequest) {
	p.Hits++
	if req.ContentType != "" {
		p.ContentTypes[req.ContentType]++
	}
	if req.BodyLen > 0 && uint64(req.BodyLen) > p.MaxBodySize {
		p.MaxBodySize = uint64(req.BodyLen)
	}
	counts := make(map[paramID]int, len(req.Parameters))
	for _, param := range req.Parameters {
		id := paramID{Source: param.Source, Name: param.Name}
		counts[id]++
		pp, ok := p.Parameters[id]
		if !ok {
			pp = newParameterProfile(param.Name, param.Source)
			p.Parameters[id] = pp
		}
		pp.observe(param.Value, p.Sampler)
	}
	// Fold this request's per-name multiplicity into the running max, and mark
	// any known parameter absent from this request as optional.
	for id, pp := range p.Parameters {
		n, present := counts[id]
		if !present {
			pp.Optional = true
			continue
		}
		if n > pp.MaxOccurrences {
			pp.MaxOccurrences = n
		}
	}
}

func newParameterProfile(name string, src ParamSource) *ParameterProfile {
	h := fnv.New64a()
	h.Write([]byte(name))
	h.Write([]byte{byte(src)})
	return &ParameterProfile{
		Name:      name,
		Source:    src,
		Distinct:  map[string]struct{}{},
		Shapes:    map[string]*ShapeGroup{},
		Skeletons: map[string][]SkelTok{},
		rng:       rand.New(rand.NewSource(int64(h.Sum64()))),
	}
}

func (pp *ParameterProfile) observe(value string, cfg SamplerConfig) {
	pp.Seen++
	l := utf8.RuneCountInString(value)
	if pp.Seen == 1 || l < pp.MinLen {
		pp.MinLen = l
	}
	if l > pp.MaxLen {
		pp.MaxLen = l
	}

	// Fold classification over the full stream. On the first value seed the
	// AllInteger / AllUUID flags; afterwards they can only be cleared.
	pp.ClassUnion |= ClassOf(value)
	prevClass := -1
	for _, r := range value {
		cur := classIndex(Classify(r))
		if prevClass >= 0 {
			pp.BigramSeen[prevClass][cur] = true
		}
		prevClass = cur
	}

	// Fold the token-template shape over the full stream (eviction-independent).
	if !pp.ShapeOverflow {
		segs := Segmentize(value)
		key := ShapeKey(segs)
		if g, ok := pp.Shapes[key]; ok {
			g.Fold(segs)
		} else if len(pp.Shapes) >= ShapeObserveCap {
			pp.ShapeOverflow = true
			pp.Shapes = nil
			pp.ShapeOrder = nil
		} else {
			pp.Shapes[key] = NewShapeGroup(segs)
			pp.ShapeOrder = append(pp.ShapeOrder, key)
		}
	}

	// Fold the structural skeleton over the full stream (eviction-independent).
	if !pp.SkeletonOverflow {
		toks := SkeletonOf(value)
		key := SkeletonKey(toks)
		if _, ok := pp.Skeletons[key]; !ok {
			if len(pp.Skeletons) >= SkeletonObserveCap {
				pp.SkeletonOverflow = true
				pp.Skeletons = nil
				pp.SkeletonOrder = nil
			} else {
				pp.Skeletons[key] = toks
				pp.SkeletonOrder = append(pp.SkeletonOrder, key)
			}
		}
	}

	if pp.Seen == 1 {
		pp.AllInteger = IsAllDigits(value)
		pp.AllUUID = IsCanonicalUUID(value)
	} else {
		pp.AllInteger = pp.AllInteger && IsAllDigits(value)
		pp.AllUUID = pp.AllUUID && IsCanonicalUUID(value)
	}

	if !pp.DistinctOverflow {
		if _, ok := pp.Distinct[value]; !ok {
			if len(pp.Distinct) >= cfg.maxDistinct() {
				pp.DistinctOverflow = true
				pp.Distinct = nil
			} else {
				pp.Distinct[value] = struct{}{}
			}
		}
	}

	size := cfg.reservoirSize()
	if len(pp.Values) < size {
		pp.Values = append(pp.Values, value)
		return
	}
	// Vitter-R: replace a uniformly random slot with probability size/Seen.
	if pp.rng == nil {
		pp.rng = rand.New(rand.NewSource(1))
	}
	j := pp.rng.Int63n(int64(pp.Seen))
	if j < int64(size) {
		pp.Values[j] = value
	}
}
