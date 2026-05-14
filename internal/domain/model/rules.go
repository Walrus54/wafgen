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
}

// EndpointRules is what the exporter writes out: one block per endpoint.
type EndpointRules struct {
	Key                 EndpointKey
	Constraints         []Constraint
	AllowedContentTypes []string // empty → no content-type guard emitted
	MaxBodySize         uint64   // 0 → no body-size guard emitted
}
