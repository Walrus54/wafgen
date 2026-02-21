package model

// EndpointKey identifies a profile bucket. Equality must be value-based so
// the profiler can use it as a map key directly.
type EndpointKey struct {
	Method   string
	Endpoint string
}

// ParameterProfile is the union of every observed value for a single
// (endpoint, source, name) triple. The inference engine consumes Values and
// the cardinality hints to choose between enum, character class, or DFA.
type ParameterProfile struct {
	Name     string
	Source   ParamSource
	Values   []string
	Optional bool // false once Values count == request count for the endpoint
}

// EndpointProfile aggregates every ParsedRequest sharing an EndpointKey.
type EndpointProfile struct {
	Key          EndpointKey
	Hits         uint64
	Parameters   map[paramID]*ParameterProfile
	ContentTypes map[string]uint64 // observed content-types → hit count
}

type paramID struct {
	Source ParamSource
	Name   string
}

func NewEndpointProfile(k EndpointKey) *EndpointProfile {
	return &EndpointProfile{
		Key:          k,
		Parameters:   map[paramID]*ParameterProfile{},
		ContentTypes: map[string]uint64{},
	}
}

func (p *EndpointProfile) Observe(req *ParsedRequest) {
	p.Hits++
	if req.ContentType != "" {
		p.ContentTypes[req.ContentType]++
	}
	seen := make(map[paramID]struct{}, len(req.Parameters))
	for _, param := range req.Parameters {
		id := paramID{Source: param.Source, Name: param.Name}
		seen[id] = struct{}{}
		pp, ok := p.Parameters[id]
		if !ok {
			pp = &ParameterProfile{Name: param.Name, Source: param.Source}
			p.Parameters[id] = pp
		}
		pp.Values = append(pp.Values, param.Value)
	}
	for id, pp := range p.Parameters {
		if _, ok := seen[id]; !ok {
			pp.Optional = true
		}
	}
}
