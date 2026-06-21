package httpparse

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

// Extractor turns *model.HTTPRequest into *model.ParsedRequest. It runs N
// workers reading from the input channel so parameter extraction (which is
// CPU-bound on large JSON bodies) doesn't bottleneck the upstream assembler.
type Extractor struct {
	Workers  int
	BufferSz int

	// HeaderAllowlist names headers to profile (case-insensitive). Empty
	// disables header extraction entirely. Defaults to a small set of
	// security-relevant headers.
	HeaderAllowlist []string
	// XPrefixHeaders captures every X-* header in addition to the allowlist.
	XPrefixHeaders bool
	// CaptureCookies profiles every cookie observed on the request.
	CaptureCookies bool

	// allowSet is the canonicalised HeaderAllowlist, built once per Extract run
	// (before workers spawn) so the hot path doesn't rebuild it per request.
	allowSet map[string]struct{}
}

// DefaultHeaderAllowlist is the conservative set captured by NewExtractor.
// Production deployments often want User-Agent / Accept-Language enforcement
// (anti-bot, regional bucketing); Authorization is included as a presence
// signal — the inference engine will derive its own value regex from samples.
var DefaultHeaderAllowlist = []string{
	"User-Agent", "Accept", "Accept-Language", "Accept-Encoding",
	"Content-Type", "Authorization", "Referer", "Origin",
}

func NewExtractor() *Extractor {
	e := &Extractor{
		Workers:         runtime.GOMAXPROCS(0),
		BufferSz:        256,
		HeaderAllowlist: DefaultHeaderAllowlist,
		XPrefixHeaders:  true,
		CaptureCookies:  true,
	}
	e.buildAllowSet()
	return e
}

// buildAllowSet canonicalises HeaderAllowlist into the lookup set. Called from
// NewExtractor and again at the top of Extract so a caller-mutated allowlist is
// honoured; both run before any worker reads the map, so it stays race-free.
func (e *Extractor) buildAllowSet() {
	e.allowSet = make(map[string]struct{}, len(e.HeaderAllowlist))
	for _, h := range e.HeaderAllowlist {
		e.allowSet[http.CanonicalHeaderKey(h)] = struct{}{}
	}
}

func (e *Extractor) Extract(ctx context.Context, in <-chan *model.HTTPRequest) (<-chan *model.ParsedRequest, error) {
	e.buildAllowSet()
	out := make(chan *model.ParsedRequest, e.BufferSz)
	var wg sync.WaitGroup
	for i := 0; i < e.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case req, ok := <-in:
					if !ok {
						return
					}
					parsed := e.parse(req)
					if parsed == nil {
						continue
					}
					select {
					case <-ctx.Done():
						return
					case out <- parsed:
					}
				}
			}
		}()
	}
	go func() { wg.Wait(); close(out) }()
	return out, nil
}

// Stream-normaliser segment patterns. Order is significant — uuidSeg first
// (most specific), then md5/sha hex of fixed lengths, then plain digits.
// Plain hex without a fixed-length anchor would over-match common slugs and
// is left to the offline templater.
var (
	numericSeg = regexp.MustCompile(`^\d+$`)
	uuidSeg    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexSeg     = regexp.MustCompile(`^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$`) // md5 / sha1 / sha256
)

func normalisePath(p string) string {
	if p == "" {
		return "/"
	}
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		switch {
		case uuidSeg.MatchString(seg):
			parts[i] = "{uuid}"
		case hexSeg.MatchString(seg):
			parts[i] = "{hash}"
		case numericSeg.MatchString(seg):
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

func (e *Extractor) parse(req *model.HTTPRequest) *model.ParsedRequest {
	if req == nil || req.URL == nil {
		return nil
	}
	ct := canonicalContentType(req.Header.Get("Content-Type"))
	out := &model.ParsedRequest{
		Method:      req.Method,
		Endpoint:    normalisePath(req.URL.Path),
		RawPath:     req.URL.Path,
		ContentType: ct,
		BodyLen:     len(req.Body),
		SessionID:   sessionID(req),
	}
	for k, vs := range req.URL.Query() {
		for _, v := range vs {
			out.Parameters = append(out.Parameters, model.Parameter{Name: k, Value: v, Source: model.ParamQuery})
		}
	}
	switch {
	case ct == "application/x-www-form-urlencoded":
		if vals, err := url.ParseQuery(string(req.Body)); err == nil {
			for k, vs := range vals {
				for _, v := range vs {
					out.Parameters = append(out.Parameters, model.Parameter{Name: k, Value: v, Source: model.ParamForm})
				}
			}
		}
	case ct == "application/json":
		flattenJSON(bytes.NewReader(req.Body), "", &out.Parameters)
	}

	e.extractHeaders(req, out)
	e.extractCookies(req, out)
	return out
}

func (e *Extractor) extractHeaders(req *model.HTTPRequest, out *model.ParsedRequest) {
	if len(e.HeaderAllowlist) == 0 && !e.XPrefixHeaders {
		return
	}
	for name, values := range req.Header {
		canon := http.CanonicalHeaderKey(name)
		// Cookies are extracted separately so they bucket cleanly into
		// REQUEST_COOKIES targets rather than a single REQUEST_HEADERS:Cookie.
		if canon == "Cookie" {
			continue
		}
		_, ok := e.allowSet[canon]
		if !ok && !(e.XPrefixHeaders && strings.HasPrefix(canon, "X-")) {
			continue
		}
		for _, v := range values {
			out.Parameters = append(out.Parameters, model.Parameter{
				Name:   canon,
				Value:  v,
				Source: model.ParamHeader,
			})
		}
	}
}

func (e *Extractor) extractCookies(req *model.HTTPRequest, out *model.ParsedRequest) {
	if !e.CaptureCookies {
		return
	}
	// http.Request needs the Header field to be set on a real Request to use
	// Cookies(); we synthesise a minimal one here.
	stub := &http.Request{Header: req.Header}
	for _, c := range stub.Cookies() {
		out.Parameters = append(out.Parameters, model.Parameter{
			Name:   c.Name,
			Value:  c.Value,
			Source: model.ParamCookie,
		})
	}
}

// sessionID returns an anonymous correlator for grouping requests into
// sessions: the value of the first session-shaped cookie found
// (PHPSESSID, JSESSIONID, sessionid, session, SID, connect.sid). Returns
// "" if no such cookie exists — those requests are anonymous and the
// sequence-tracker treats each as an independent zero-history session.
func sessionID(req *model.HTTPRequest) string {
	if req == nil {
		return ""
	}
	stub := &http.Request{Header: req.Header}
	for _, c := range stub.Cookies() {
		switch strings.ToLower(c.Name) {
		case "phpsessid", "jsessionid", "sessionid", "session", "sid", "connect.sid":
			return c.Value
		}
	}
	return ""
}

// canonicalContentType strips parameters and lowercases the media type so
// "Application/JSON; charset=utf-8" and "application/json" share a profile.
func canonicalContentType(raw string) string {
	if raw == "" {
		return ""
	}
	if i := strings.IndexByte(raw, ';'); i >= 0 {
		raw = raw[:i]
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

func flattenJSON(r *bytes.Reader, prefix string, dst *[]model.Parameter) {
	var v any
	if err := json.NewDecoder(r).Decode(&v); err != nil {
		return
	}
	walk(prefix, v, dst)
}

func walk(prefix string, v any, dst *[]model.Parameter) {
	switch t := v.(type) {
	case map[string]any:
		for k, vv := range t {
			key := k
			if prefix != "" {
				key = prefix + "." + k
			}
			walk(key, vv, dst)
		}
	case []any:
		// Coraza-style array wildcard — every element shares one constraint.
		for _, vv := range t {
			walk(prefix+"[*]", vv, dst)
		}
	default:
		*dst = append(*dst, model.Parameter{Name: prefix, Value: stringify(t), Source: model.ParamJSON})
	}
}

func stringify(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return ""
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}
