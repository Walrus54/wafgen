package httpparse

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

func TestCanonicalContentType(t *testing.T) {
	cases := map[string]string{
		"application/json":                  "application/json",
		"Application/JSON; charset=utf-8":   "application/json",
		"  text/HTML ; q=0.9":               "text/html",
		"":                                  "",
		"application/x-www-form-urlencoded": "application/x-www-form-urlencoded",
	}
	for in, want := range cases {
		if got := canonicalContentType(in); got != want {
			t.Errorf("canonicalContentType(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseJSONFlattenArray(t *testing.T) {
	u, _ := url.Parse("/api/items")
	req := &model.HTTPRequest{
		Method: "POST",
		URL:    u,
		Header: http.Header{"Content-Type": []string{"application/json"}},
		Body:   []byte(`{"tags": ["red", "blue"], "user": {"id": 42}}`),
	}
	p := NewExtractor().parse(req)
	if p == nil {
		t.Fatal("parse returned nil")
	}
	if p.ContentType != "application/json" {
		t.Errorf("ContentType = %q", p.ContentType)
	}

	seen := map[string]string{}
	for _, par := range p.Parameters {
		seen[par.Name] = par.Value
	}
	if seen["user.id"] != "42" {
		t.Errorf("user.id = %q, want 42", seen["user.id"])
	}
	if _, ok := seen["tags[*]"]; !ok {
		t.Errorf("expected tags[*] in params, got %v", seen)
	}
}

func TestParseHeadersAndCookies(t *testing.T) {
	u, _ := url.Parse("/api")
	req := &model.HTTPRequest{
		Method: "GET",
		URL:    u,
		Header: http.Header{
			"User-Agent":     []string{"curl/8.0"},
			"X-Request-Id":   []string{"req-42"},
			"X-Internal-Foo": []string{"yes"},
			"Cookie":         []string{"session=abc123; theme=dark"},
			"Boring-Header":  []string{"ignored"},
		},
	}
	p := NewExtractor().parse(req)

	got := map[model.ParamSource]map[string]string{
		model.ParamHeader: {},
		model.ParamCookie: {},
	}
	for _, par := range p.Parameters {
		if got[par.Source] != nil {
			got[par.Source][par.Name] = par.Value
		}
	}
	if got[model.ParamHeader]["User-Agent"] != "curl/8.0" {
		t.Errorf("User-Agent not captured: %v", got[model.ParamHeader])
	}
	if got[model.ParamHeader]["X-Request-Id"] != "req-42" {
		t.Errorf("X-Request-Id not captured: %v", got[model.ParamHeader])
	}
	if _, present := got[model.ParamHeader]["Boring-Header"]; present {
		t.Errorf("Boring-Header should be filtered out, got %v", got[model.ParamHeader])
	}
	if got[model.ParamCookie]["session"] != "abc123" {
		t.Errorf("session cookie not captured: %v", got[model.ParamCookie])
	}
	if got[model.ParamCookie]["theme"] != "dark" {
		t.Errorf("theme cookie not captured: %v", got[model.ParamCookie])
	}
}

func TestNormalisePath(t *testing.T) {
	cases := map[string]string{
		"/users/123": "/users/{id}",
		"/items/550e8400-e29b-41d4-a716-446655440000/edit": "/items/{uuid}/edit",
		"/static/file.css": "/static/file.css",
	}
	for in, want := range cases {
		if got := normalisePath(in); got != want {
			t.Errorf("normalisePath(%q) = %q, want %q", in, got, want)
		}
	}
}
