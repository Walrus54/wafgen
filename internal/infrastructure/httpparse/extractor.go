package httpparse

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"regexp"
	"runtime"
	"strings"
	"sync"

	"github.com/walrus/wafcurs/internal/domain/model"
)

// Extractor turns *model.HTTPRequest into *model.ParsedRequest. It runs N
// workers reading from the input channel so parameter extraction (which is
// CPU-bound on large JSON bodies) doesn't bottleneck the upstream assembler.
type Extractor struct {
	Workers  int
	BufferSz int
}

func NewExtractor() *Extractor {
	return &Extractor{Workers: runtime.GOMAXPROCS(0), BufferSz: 256}
}

func (e *Extractor) Extract(ctx context.Context, in <-chan *model.HTTPRequest) (<-chan *model.ParsedRequest, error) {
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
					parsed := parse(req)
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

// numericSeg and uuidSeg collapse high-cardinality path segments so the
// profiler buckets `/users/1`, `/users/2`, … under a single endpoint.
var (
	numericSeg = regexp.MustCompile(`^\d+$`)
	uuidSeg    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

func normalisePath(p string) string {
	if p == "" {
		return "/"
	}
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		switch {
		case numericSeg.MatchString(seg):
			parts[i] = "{id}"
		case uuidSeg.MatchString(seg):
			parts[i] = "{uuid}"
		}
	}
	return strings.Join(parts, "/")
}

func parse(req *model.HTTPRequest) *model.ParsedRequest {
	if req == nil || req.URL == nil {
		return nil
	}
	ct := canonicalContentType(req.Header.Get("Content-Type"))
	out := &model.ParsedRequest{
		Method:      req.Method,
		Endpoint:    normalisePath(req.URL.Path),
		RawPath:     req.URL.Path,
		ContentType: ct,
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
	return out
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
