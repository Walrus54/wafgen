package model

// ConstraintKind is the shape the inference engine chose for a parameter.
// Exporters branch on this to emit @rx, @within, or @validateByteRange.
type ConstraintKind uint8

const (
	ConstraintRegex ConstraintKind = iota
	ConstraintEnum
	ConstraintInteger
	ConstraintLength
)

type Constraint struct {
	Kind      ConstraintKind
	Regex     string   // populated when Kind == ConstraintRegex
	Enum      []string // populated when Kind == ConstraintEnum
	MinLen    int
	MaxLen    int
	Optional  bool
	ParamName string
	Source    ParamSource

	// Dist is the optional distributional layer (Layer C): a char-class Markov
	// anomaly model attached only to permissive free-text fallbacks. It is
	// enforced by the Go matcher (holdout coverage, adversarial eval), not the
	// Coraza export, which has no operator for a per-request log-likelihood.
	Dist *CharMarkov

	// DistRegex is the EXPORTABLE distillation of the distributional layer: an
	// unanchored regex that matches a value iff it contains an adjacent
	// character-class pair (bigram) never observed in legitimate training. The
	// exporter emits it as a deny-on-match `@rx` rule alongside the positive
	// `!@rx`, so a portable Coraza .conf gets free-text distributional defence
	// the per-request-log-likelihood Dist model cannot express. Empty when the
	// field had no learnable bigram structure. It is a closed-world order-1
	// approximation of Dist; Dist itself (higher order) remains the Go-matcher
	// ceiling.
	DistRegex string
}

// ParamKey identifies a parameter by where it was lifted from and its name.
type ParamKey struct {
	Source ParamSource
	Name   string
}

// SchemaRules is the structural (request-shape) layer of the whitelist,
// orthogonal to the per-value Constraints. It models which parameters may
// appear at all and which must stay scalar — catching parameter-set attacks
// (mass assignment, HTTP parameter pollution, NoSQL-operator / prototype
// injection) that no per-value regex can see because each individual value is
// well-formed.
//
// Nil EndpointRules.Schema means the structural layer was not emitted (e.g. the
// endpoint had too little traffic to trust a closed-world parameter set).
type SchemaRules struct {
	// KnownNames is the allowlisted set of parameter names per source, sorted.
	// Any name outside its source's set is rejected.
	KnownNames map[ParamSource][]string
	// ScalarNames are parameters never seen more than once in a single request,
	// so a repeat occurrence is treated as HPP.
	ScalarNames []ParamKey
}

// EndpointRules is what the exporter writes out: one block per endpoint.
type EndpointRules struct {
	Key                 EndpointKey
	Constraints         []Constraint
	AllowedContentTypes []string     // empty → no content-type guard emitted
	MaxBodySize         uint64       // 0 → no body-size guard emitted
	Schema              *SchemaRules // nil → no structural guards emitted
}
