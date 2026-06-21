package port

import (
	"context"
	"io"

	"github.com/google/gopacket"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

// PacketSource yields raw packets — typically from a pcap file, but the
// interface is deliberately generic so live-capture or fuzz sources can drop
// in without touching downstream code.
type PacketSource interface {
	Packets(ctx context.Context) (<-chan gopacket.Packet, error)
}

// StreamAssembler reassembles TCP segments into HTTP requests.
type StreamAssembler interface {
	Assemble(ctx context.Context, in <-chan gopacket.Packet) (<-chan *model.HTTPRequest, error)
}

// RequestExtractor lifts query / form / JSON parameters out of an HTTP
// request and normalises the path so the profiler can bucket on it.
type RequestExtractor interface {
	Extract(ctx context.Context, in <-chan *model.HTTPRequest) (<-chan *model.ParsedRequest, error)
}

// Profiler aggregates ParsedRequests by EndpointKey and emits one
// EndpointProfile per key once the input channel closes.
type Profiler interface {
	Profile(ctx context.Context, in <-chan *model.ParsedRequest) (<-chan *model.EndpointProfile, error)
}

// PathTemplater merges EndpointProfiles whose paths differ only in segments
// that look like parameters, producing a smaller set of templated profiles.
// Optional stage — pipelines that don't need it can pass a no-op impl.
type PathTemplater interface {
	Template(ctx context.Context, in <-chan *model.EndpointProfile) (<-chan *model.EndpointProfile, error)
}

// InferenceEngine synthesises Constraints from observed parameter values.
// Implementations must be deterministic — identical input must yield byte-
// identical output, because the thesis depends on reproducibility.
type InferenceEngine interface {
	Infer(ctx context.Context, profile *model.EndpointProfile) (*model.EndpointRules, error)
}

// Exporter writes EndpointRules to a sink in some serialisation format
// (Coraza SecRule today, JSON / OpenAPI conceivable later).
type Exporter interface {
	Export(ctx context.Context, in <-chan *model.EndpointRules, dst io.Writer) error
}
