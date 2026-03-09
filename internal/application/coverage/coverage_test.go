package coverage

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/walrus/wafcurs/internal/domain/model"
)

func TestMatcherTemplatePath(t *testing.T) {
	rules := []*model.EndpointRules{
		{Key: model.EndpointKey{Method: "GET", Endpoint: "/users/{id}/posts"}},
	}
	set, err := compileAll(rules)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"/users/42/posts", "/users/alice/posts"} {
		_, _, ok := set.find(&model.ParsedRequest{Method: "GET", RawPath: raw})
		if !ok {
			t.Errorf("template should match %q", raw)
		}
	}
	if _, _, ok := set.find(&model.ParsedRequest{Method: "GET", RawPath: "/users/42/comments"}); ok {
		t.Errorf("template should NOT match /users/42/comments")
	}
}

func TestMatcherCheckEnum(t *testing.T) {
	rule := &model.EndpointRules{
		Key: model.EndpointKey{Method: "GET", Endpoint: "/list"},
		Constraints: []model.Constraint{
			{Kind: model.ConstraintEnum, ParamName: "order", Source: model.ParamQuery, Enum: []string{"asc", "desc"}},
		},
	}
	m, err := compile(rule)
	if err != nil {
		t.Fatal(err)
	}
	pass := &model.ParsedRequest{Method: "GET", RawPath: "/list", Parameters: []model.Parameter{{Name: "order", Value: "asc", Source: model.ParamQuery}}}
	if cause := m.check(pass); cause != "" {
		t.Errorf("expected pass, got %q", cause)
	}
	fail := &model.ParsedRequest{Method: "GET", RawPath: "/list", Parameters: []model.Parameter{{Name: "order", Value: "random", Source: model.ParamQuery}}}
	if cause := m.check(fail); !strings.Contains(cause, "enum miss") {
		t.Errorf("expected enum miss, got %q", cause)
	}
}

func TestMatcherCheckContentType(t *testing.T) {
	rule := &model.EndpointRules{
		Key:                 model.EndpointKey{Method: "POST", Endpoint: "/api"},
		AllowedContentTypes: []string{"application/json"},
	}
	m, _ := compile(rule)
	bad := &model.ParsedRequest{Method: "POST", RawPath: "/api", ContentType: "text/xml"}
	if cause := m.check(bad); !strings.Contains(cause, "content-type") {
		t.Errorf("expected content-type rejection, got %q", cause)
	}
}

func TestRunnerEndToEnd(t *testing.T) {
	// Feed a tiny pipeline by hand: parsed requests in, rules in, then Validate.
	parsed := make(chan *model.ParsedRequest, 4)
	parsed <- &model.ParsedRequest{Method: "GET", RawPath: "/x", Endpoint: "/x"}
	parsed <- &model.ParsedRequest{Method: "GET", RawPath: "/x", Endpoint: "/x"}
	close(parsed)

	buf := &bytes.Buffer{}
	r := New(Config{HoldoutFraction: 0.5, Report: buf})
	out := r.SplitChannel(context.Background(), parsed)
	for range out {
		// drain the train half
	}

	rules := make(chan *model.EndpointRules, 1)
	rules <- &model.EndpointRules{Key: model.EndpointKey{Method: "GET", Endpoint: "/x"}}
	close(rules)
	for range r.CollectRules(context.Background(), rules) {
	}

	if err := r.Validate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "wafcurs coverage report") {
		t.Errorf("expected report header, got %q", buf.String())
	}
}
