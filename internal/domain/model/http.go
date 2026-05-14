package model

import (
	"net/http"
	"net/url"
	"time"
)

// HTTPRequest is a reassembled request as it left tcpassembly: body already
// drained into memory so downstream stages don't share the stream reader.
type HTTPRequest struct {
	Method    string
	URL       *url.URL
	Proto     string
	Header    http.Header
	Body      []byte
	Host      string
	Timestamp time.Time
	FlowID    string // net+transport flow, used for debugging only
}

// ParamSource tags where a parameter was lifted from. The inference engine
// treats query / form / json values identically but emits distinct SecRules.
type ParamSource uint8

const (
	ParamQuery ParamSource = iota
	ParamForm
	ParamJSON
	ParamHeader
	ParamCookie
)

func (s ParamSource) String() string {
	switch s {
	case ParamQuery:
		return "query"
	case ParamForm:
		return "form"
	case ParamJSON:
		return "json"
	case ParamHeader:
		return "header"
	case ParamCookie:
		return "cookie"
	default:
		return "unknown"
	}
}

// ParsedRequest is the post-extraction view: structural fields the profiler
// keys on (Method+Endpoint) plus the flat parameter list it aggregates.
type ParsedRequest struct {
	Method      string
	Endpoint    string // path with numeric / uuid segments collapsed
	RawPath     string
	ContentType string // canonical media type, lowercased, no parameters
	BodyLen     int    // raw body byte length as reassembled — 0 if no body
	SessionID   string // anonymous session correlator (cookie value) — "" if no session cookie
	Parameters  []Parameter
}

type Parameter struct {
	Name   string
	Value  string
	Source ParamSource
}
