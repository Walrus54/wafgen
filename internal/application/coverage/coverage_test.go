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

func TestMatcherSchemaUnknownName(t *testing.T) {
	rule := &model.EndpointRules{
		Key: model.EndpointKey{Method: "GET", Endpoint: "/s"},
		Constraints: []model.Constraint{
			{Kind: model.ConstraintInteger, ParamName: "id", Source: model.ParamQuery, Regex: `^\d{1,4}$`, Optional: true},
		},
		Schema: &model.SchemaRules{
			KnownNames: map[model.ParamSource][]string{model.ParamQuery: {"id"}},
		},
	}
	m, err := compile(rule)
	if err != nil {
		t.Fatal(err)
	}
	ok := &model.ParsedRequest{Method: "GET", RawPath: "/s", Parameters: []model.Parameter{{Name: "id", Value: "1", Source: model.ParamQuery}}}
	if cause := m.check(ok); cause != "" {
		t.Errorf("known name should pass, got %q", cause)
	}
	// A name outside the allowlist (mass-assignment / hidden-field attack) must
	// now be counted as a failure — previously invisible to the matcher.
	bad := &model.ParsedRequest{Method: "GET", RawPath: "/s", Parameters: []model.Parameter{{Name: "is_admin", Value: "1", Source: model.ParamQuery}}}
	if cause := m.check(bad); !strings.Contains(cause, "unknown parameter") {
		t.Errorf("expected unknown-parameter rejection, got %q", cause)
	}
}

func TestMatcherSchemaHPP(t *testing.T) {
	rule := &model.EndpointRules{
		Key: model.EndpointKey{Method: "GET", Endpoint: "/s"},
		Constraints: []model.Constraint{
			{Kind: model.ConstraintInteger, ParamName: "id", Source: model.ParamQuery, Regex: `^\d{1,4}$`, Optional: true},
			{Kind: model.ConstraintRegex, ParamName: "tag", Source: model.ParamQuery, Regex: `^[a-z]$`, Optional: true},
		},
		Schema: &model.SchemaRules{
			KnownNames:  map[model.ParamSource][]string{model.ParamQuery: {"id", "tag"}},
			ScalarNames: []model.ParamKey{{Source: model.ParamQuery, Name: "id"}},
		},
	}
	m, err := compile(rule)
	if err != nil {
		t.Fatal(err)
	}
	// "id" stayed scalar in training, so a repeat is parameter pollution.
	poll := &model.ParsedRequest{Method: "GET", RawPath: "/s", Parameters: []model.Parameter{
		{Name: "id", Value: "1", Source: model.ParamQuery},
		{Name: "id", Value: "2", Source: model.ParamQuery},
	}}
	if cause := m.check(poll); !strings.Contains(cause, "parameter pollution") {
		t.Errorf("expected HPP rejection, got %q", cause)
	}
	// "tag" was never marked scalar, so repeating it is legitimate multi-value.
	multi := &model.ParsedRequest{Method: "GET", RawPath: "/s", Parameters: []model.Parameter{
		{Name: "tag", Value: "a", Source: model.ParamQuery},
		{Name: "tag", Value: "b", Source: model.ParamQuery},
	}}
	if cause := m.check(multi); cause != "" {
		t.Errorf("non-scalar repeat should pass, got %q", cause)
	}
}

func TestMatcherNoSchemaUnchanged(t *testing.T) {
	// With no schema block the structural layer is inert: an unmodelled param is
	// still only caught by the pre-existing constraint closed-world, exactly as
	// before, so low-traffic endpoints replay identically.
	rule := &model.EndpointRules{Key: model.EndpointKey{Method: "GET", Endpoint: "/s"}}
	m, err := compile(rule)
	if err != nil {
		t.Fatal(err)
	}
	if m.hasSchema {
		t.Fatal("hasSchema must be false without a SchemaRules block")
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
