package sequence

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

func TestLearnerLinearWorkflow(t *testing.T) {
	l := New()
	in := make(chan *model.ParsedRequest, 8)
	for _, ep := range []string{"/login", "/dashboard", "/upload"} {
		in <- &model.ParsedRequest{Method: "GET", Endpoint: ep, SessionID: "sess-1"}
	}
	close(in)
	out := l.SplitChannel(context.Background(), in)
	for range out {
	}

	g := l.Snapshot(1)
	must := func(succ, predEP string) {
		t.Helper()
		preds, ok := g.Allowed[EndpointKey{Method: "GET", Endpoint: succ}]
		if !ok {
			t.Fatalf("%s missing from graph", succ)
		}
		found := false
		for _, p := range preds {
			if p.Endpoint == predEP {
				found = true
			}
		}
		if !found {
			t.Errorf("%s should follow %s; got predecessors %+v", succ, predEP, preds)
		}
	}
	must("/login", "<start>")
	must("/dashboard", "/login")
	must("/upload", "/dashboard")
}

func TestLearnerAnonymousRequestsIgnored(t *testing.T) {
	l := New()
	in := make(chan *model.ParsedRequest, 4)
	in <- &model.ParsedRequest{Method: "GET", Endpoint: "/anon", SessionID: ""}
	in <- &model.ParsedRequest{Method: "GET", Endpoint: "/anon2", SessionID: ""}
	close(in)
	out := l.SplitChannel(context.Background(), in)
	for range out {
	}
	if g := l.Snapshot(1); len(g.Allowed) != 0 {
		t.Errorf("anonymous requests should not contribute edges; got %d", len(g.Allowed))
	}
}

func TestLearnerNoiseFloor(t *testing.T) {
	l := New()
	// 10 sessions of /login → /dashboard, 1 session of /login → /admin.
	for i := 0; i < 10; i++ {
		l.observe(&model.ParsedRequest{Method: "GET", Endpoint: "/login", SessionID: "n" + string(rune(i))})
		l.observe(&model.ParsedRequest{Method: "GET", Endpoint: "/dashboard", SessionID: "n" + string(rune(i))})
	}
	l.observe(&model.ParsedRequest{Method: "GET", Endpoint: "/login", SessionID: "rare"})
	l.observe(&model.ParsedRequest{Method: "GET", Endpoint: "/admin", SessionID: "rare"})

	g := l.Snapshot(3) // drop edges seen < 3 times
	if _, ok := g.Allowed[EndpointKey{Method: "GET", Endpoint: "/admin"}]; ok {
		t.Errorf("/admin should be filtered by noise floor")
	}
	if _, ok := g.Allowed[EndpointKey{Method: "GET", Endpoint: "/dashboard"}]; !ok {
		t.Errorf("/dashboard (10 obs) should survive noise floor")
	}
}

func TestSnapshotDeterministic(t *testing.T) {
	build := func() []byte {
		l := New()
		for _, sid := range []string{"a", "b", "c", "d"} {
			l.observe(&model.ParsedRequest{Method: "POST", Endpoint: "/login", SessionID: sid})
			l.observe(&model.ParsedRequest{Method: "GET", Endpoint: "/dashboard", SessionID: sid})
			l.observe(&model.ParsedRequest{Method: "POST", Endpoint: "/upload", SessionID: sid})
		}
		var buf bytes.Buffer
		_ = l.Snapshot(1).WriteJSON(&buf)
		return buf.Bytes()
	}
	a, b := build(), build()
	if string(a) != string(b) {
		t.Errorf("snapshot not deterministic")
	}
}

func TestMatcherEnforcesSequence(t *testing.T) {
	l := New()
	for _, sid := range []string{"s1", "s2", "s3"} {
		l.observe(&model.ParsedRequest{Method: "POST", Endpoint: "/login", SessionID: sid})
		l.observe(&model.ParsedRequest{Method: "POST", Endpoint: "/upload", SessionID: sid})
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "graph.json")
	if err := l.WriteFile(path, 1); err != nil {
		t.Fatal(err)
	}
	m, err := NewMatcher(path)
	if err != nil {
		t.Fatal(err)
	}

	if ok, _ := m.Allow("alice", "POST", "/login"); !ok {
		t.Error("/login must be allowed as session start")
	}
	if ok, _ := m.Allow("alice", "POST", "/upload"); !ok {
		t.Error("/upload after /login must be allowed")
	}

	// Fresh session jumping straight to /upload — no /login predecessor.
	if ok, reason := m.Allow("bob", "POST", "/upload"); ok {
		t.Errorf("/upload without /login should be rejected; got reason=%q", reason)
	}

	// Unknown endpoint passes through (deferred to Coraza rules).
	if ok, _ := m.Allow("carol", "GET", "/never-seen"); !ok {
		t.Error("unknown endpoints should be allowed (deferred to other layers)")
	}
}

func TestEdgeCapHoldsLine(t *testing.T) {
	l := New()
	l.maxEdges = 4
	// Send 10 distinct predecessors to one endpoint.
	for i := 0; i < 10; i++ {
		sid := "s" + string(rune('a'+i))
		l.observe(&model.ParsedRequest{Method: "GET", Endpoint: "/p" + string(rune('a'+i)), SessionID: sid})
		l.observe(&model.ParsedRequest{Method: "GET", Endpoint: "/sink", SessionID: sid})
	}
	g := l.Snapshot(1)
	if got := len(g.Allowed[EndpointKey{Method: "GET", Endpoint: "/sink"}]); got > 4 {
		t.Errorf("edge cap breached: got %d predecessors, want ≤4", got)
	}
}

// Quick sanity that WriteJSON contains expected structure.
func TestWriteJSONShape(t *testing.T) {
	l := New()
	l.observe(&model.ParsedRequest{Method: "POST", Endpoint: "/login", SessionID: "x"})
	l.observe(&model.ParsedRequest{Method: "GET", Endpoint: "/me", SessionID: "x"})
	tmp, _ := os.CreateTemp(t.TempDir(), "seq-*.json")
	defer tmp.Close()
	if err := l.Snapshot(1).WriteJSON(tmp); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(tmp.Name())
	// json.Encoder HTML-escapes `<` and `>` by default → <start>
	for _, want := range []string{`"endpoint"`, `"allowed_predecessors"`, `start`, `/me`, `/login`} {
		if !bytes.Contains(data, []byte(want)) {
			t.Errorf("output missing %q\nactual JSON:\n%s", want, data)
		}
	}
}
