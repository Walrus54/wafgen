package exporter

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

func exportOne(t *testing.T, r *model.EndpointRules) string {
	t.Helper()
	in := make(chan *model.EndpointRules, 1)
	in <- r
	close(in)
	var buf bytes.Buffer
	if err := New(1000).Export(context.Background(), in, &buf); err != nil {
		t.Fatalf("Export: %v", err)
	}
	return buf.String()
}

func TestExportSchemaAllowlistAndHPP(t *testing.T) {
	r := &model.EndpointRules{
		Key: model.EndpointKey{Method: "POST", Endpoint: "/users"},
		Schema: &model.SchemaRules{
			KnownNames: map[model.ParamSource][]string{
				model.ParamForm: {"email", "name"},
				model.ParamJSON: {"profile.age", "tags[*]"},
			},
			ScalarNames: []model.ParamKey{{Source: model.ParamForm, Name: "name"}},
		},
	}
	out := exportOne(t, r)

	for _, want := range []string{
		`SecRule ARGS_NAMES "!@rx ^(?:`, // allowlist present
		`name`,                          // form names survive
		`email`,
		`json\.profile\.age`,            // json dotted name → coraza form
		`json\.tags\.\d+`,               // json array → numeric index
		`SecRule &ARGS:name "@gt 1"`,    // HPP guard for the scalar param
		`ctl:requestBodyProcessor=JSON`, // json processor selected for json args
	} {
		if !strings.Contains(out, want) {
			t.Errorf("export missing %q\n---\n%s", want, out)
		}
	}
}

func TestExportNilSchemaEmitsNoStructuralRules(t *testing.T) {
	r := &model.EndpointRules{
		Key:    model.EndpointKey{Method: "GET", Endpoint: "/health"},
		Schema: nil,
	}
	out := exportOne(t, r)
	if strings.Contains(out, "ARGS_NAMES") || strings.Contains(out, "@gt 1") {
		t.Errorf("nil schema emitted structural rules:\n%s", out)
	}
}
