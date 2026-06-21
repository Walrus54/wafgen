package corazaconf

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Walrus54/wafgen/internal/domain/model"
	"github.com/Walrus54/wafgen/internal/infrastructure/exporter"
)

// TestCorazaLoadsQuoteBearingRegex guards a real parse hazard: a free-text
// field's whitelist regex and its distilled deny regex both embed the
// injection-punctuation class, which contains a literal double quote. Emitted
// raw inside a double-quoted SecRule argument that would close the argument and
// corrupt the rule; the exporter must escape it as \" (and leave \d / \[ alone).
// This test exports such a constraint and confirms Coraza actually loads the
// resulting .conf.
func TestCorazaLoadsQuoteBearingRegex(t *testing.T) {
	rules := []*model.EndpointRules{{
		Key: model.EndpointKey{Method: "POST", Endpoint: "/c"},
		Constraints: []model.Constraint{{
			Kind:      model.ConstraintRegex,
			ParamName: "comment",
			Source:    model.ParamForm,
			// Anchored whitelist over a free-text alphabet that includes the
			// injection-punctuation class (note the literal " and \d).
			Regex: `^[a-z 0-9"'()<>;]{0,40}$`,
			// Distilled deny: forbid a couple of class transitions, one of whose
			// classes is the quote-bearing injection-punctuation set.
			DistRegex: `(?:[0-9][a-f]|["$%&'()*;<>\[\\\]` + "`" + `{|}][g-z])`,
		}},
	}}

	var buf bytes.Buffer
	in := make(chan *model.EndpointRules, 1)
	in <- rules[0]
	close(in)
	if err := exporter.New(1000000).Export(context.Background(), in, &buf); err != nil {
		t.Fatalf("export: %v", err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "whitelist.conf")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Build("wafgen", path); err != nil {
		t.Fatalf("Coraza failed to load quote-bearing whitelist: %v\n--- conf ---\n%s", err, buf.String())
	}
}
