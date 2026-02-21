package httpparse

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/walrus/wafcurs/internal/domain/model"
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
	p := parse(req)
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
