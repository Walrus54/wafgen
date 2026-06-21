// Package sequence learns the allowed (predecessor → successor) graph of
// endpoint transitions per session. The resulting graph captures
// application-level workflow constraints that Coraza's per-request rules
// cannot express: e.g. `action=upload` must follow `action=login`, or
// `GET /admin/*` is only legitimate after the admin login flow.
//
// Memory is bounded by the number of distinct sessions times the
// per-session edge cap. Sessions are correlated by a session-cookie value
// extracted upstream; requests without a recognised session cookie are
// not tracked (they cannot violate a sequence constraint anyway).
//
// The learner exposes a Hook compatible with pipeline.OnParsedRequests:
// it passes every request through untouched while accumulating
// transitions, and writes the graph to disk when the input channel
// closes.
package sequence

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"sort"
	"sync"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

// EndpointKey identifies a node in the transition graph. Mirrors
// model.EndpointKey but is JSON-stable for serialisation.
type EndpointKey struct {
	Method   string `json:"method"`
	Endpoint string `json:"endpoint"`
}

func fromModel(k model.EndpointKey) EndpointKey {
	return EndpointKey{Method: k.Method, Endpoint: k.Endpoint}
}

// Graph is the serialisable representation. For each endpoint, the set
// of (predecessor) endpoints observed immediately before it in any
// session. The special key {Method: "", Endpoint: "<start>"} marks the
// session start — endpoints that appeared first in their session list
// it as a predecessor.
type Graph struct {
	Allowed map[EndpointKey][]EndpointKey `json:"allowed"`
}

// SessionStart is the synthetic predecessor used to mark "session
// began with this endpoint". Endpoints whose Allowed list contains
// SessionStart can legitimately be the first request in a session.
var SessionStart = EndpointKey{Endpoint: "<start>"}

// Learner runs alongside the main pipeline. Thread-safe: SplitChannel
// may be wrapped around a fan-out point and Snapshot called concurrently.
type Learner struct {
	mu       sync.Mutex
	sessions map[string]EndpointKey                 // session-id → last endpoint
	edges    map[EndpointKey]map[EndpointKey]uint64 // succ → predecessors → count
	maxEdges int                                    // cap per endpoint to bound memory
}

// New returns a Learner with sensible defaults. maxEdges = 32 means
// each endpoint remembers at most 32 distinct predecessors; further
// uniques are dropped to keep the graph bounded under adversarial
// sessions that try to inflate it.
func New() *Learner {
	return &Learner{
		sessions: map[string]EndpointKey{},
		edges:    map[EndpointKey]map[EndpointKey]uint64{},
		maxEdges: 32,
	}
}

// SplitChannel is the pipeline hook: passes every request through
// while observing the (predecessor → current) transition. Anonymous
// requests (empty SessionID) are forwarded but not recorded — they
// have no session to correlate against.
func (l *Learner) SplitChannel(ctx context.Context, in <-chan *model.ParsedRequest) <-chan *model.ParsedRequest {
	out := make(chan *model.ParsedRequest, cap(in))
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case req, ok := <-in:
				if !ok {
					return
				}
				l.observe(req)
				select {
				case <-ctx.Done():
					return
				case out <- req:
				}
			}
		}
	}()
	return out
}

func (l *Learner) observe(req *model.ParsedRequest) {
	if req == nil || req.SessionID == "" {
		return
	}
	cur := EndpointKey{Method: req.Method, Endpoint: req.Endpoint}
	l.mu.Lock()
	defer l.mu.Unlock()
	prev, seen := l.sessions[req.SessionID]
	if !seen {
		prev = SessionStart
	}
	l.recordEdge(prev, cur)
	l.sessions[req.SessionID] = cur
}

func (l *Learner) recordEdge(prev, cur EndpointKey) {
	row, ok := l.edges[cur]
	if !ok {
		row = map[EndpointKey]uint64{}
		l.edges[cur] = row
	}
	if _, dup := row[prev]; dup {
		row[prev]++
		return
	}
	if len(row) >= l.maxEdges {
		// Cap: silently drop additional uniques rather than evicting an
		// existing one — eviction would let an attacker flood the graph
		// to displace a real edge. The cap is high enough (32) that
		// legitimate apps don't approach it.
		return
	}
	row[prev] = 1
}

// Snapshot returns the current graph in a stable, sorted form so
// repeated calls on the same Learner state produce byte-identical
// JSON. Threshold drops edges seen fewer than `minCount` times — this
// is the "noise floor" that keeps one-off probe sequences out of the
// final whitelist.
func (l *Learner) Snapshot(minCount uint64) *Graph {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := &Graph{Allowed: map[EndpointKey][]EndpointKey{}}
	for cur, preds := range l.edges {
		kept := make([]EndpointKey, 0, len(preds))
		for p, n := range preds {
			if n >= minCount {
				kept = append(kept, p)
			}
		}
		if len(kept) == 0 {
			continue
		}
		sort.Slice(kept, func(i, j int) bool {
			if kept[i].Endpoint != kept[j].Endpoint {
				return kept[i].Endpoint < kept[j].Endpoint
			}
			return kept[i].Method < kept[j].Method
		})
		out.Allowed[cur] = kept
	}
	return out
}

// WriteJSON serialises a snapshot. Stable key ordering keeps the
// output diff-friendly across runs.
func (g *Graph) WriteJSON(w io.Writer) error {
	// Build a stable key list so map iteration order doesn't leak.
	keys := make([]EndpointKey, 0, len(g.Allowed))
	for k := range g.Allowed {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Endpoint != keys[j].Endpoint {
			return keys[i].Endpoint < keys[j].Endpoint
		}
		return keys[i].Method < keys[j].Method
	})

	type entry struct {
		Endpoint EndpointKey   `json:"endpoint"`
		Allowed  []EndpointKey `json:"allowed_predecessors"`
	}
	entries := make([]entry, 0, len(keys))
	for _, k := range keys {
		entries = append(entries, entry{Endpoint: k, Allowed: g.Allowed[k]})
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(entries)
}

// WriteFile dumps the snapshot to a path. Convenience wrapper for the
// CLI; callers wanting more control should use Snapshot+WriteJSON.
func (l *Learner) WriteFile(path string, minCount uint64) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return l.Snapshot(minCount).WriteJSON(f)
}

// Matcher is the runtime side: takes a learned graph and answers
// "is this transition allowed in this session?" for incoming requests.
// Used by the WAF middleware.
type Matcher struct {
	g       *Graph
	mu      sync.Mutex
	current map[string]EndpointKey // session-id → last seen endpoint
}

// NewMatcher reads a JSON graph file and returns a Matcher ready to
// answer per-request queries.
func NewMatcher(path string) (*Matcher, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	type entry struct {
		Endpoint EndpointKey   `json:"endpoint"`
		Allowed  []EndpointKey `json:"allowed_predecessors"`
	}
	var entries []entry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, err
	}
	g := &Graph{Allowed: map[EndpointKey][]EndpointKey{}}
	for _, e := range entries {
		g.Allowed[e.Endpoint] = e.Allowed
	}
	return &Matcher{g: g, current: map[string]EndpointKey{}}, nil
}

// Allow checks the (session, method, endpoint) tuple and updates the
// session pointer. Returns (allowed, reason). Endpoints not in the
// learned graph at all are allowed-by-default (the per-endpoint
// Coraza rules already filter unknown routes); only KNOWN endpoints
// reached via a non-whitelisted predecessor are rejected.
func (m *Matcher) Allow(sessionID, method, endpoint string) (bool, string) {
	cur := EndpointKey{Method: method, Endpoint: endpoint}
	allowed, known := m.g.Allowed[cur]
	if !known {
		// Unknown endpoint: defer to the Coraza whitelist. Don't update
		// the session pointer either — an unknown route shouldn't poison
		// the next legitimate transition.
		return true, ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	prev, seen := m.current[sessionID]
	if !seen {
		prev = SessionStart
	}
	for _, p := range allowed {
		if p == prev {
			m.current[sessionID] = cur
			return true, ""
		}
	}
	return false, "sequence violation: " + method + " " + endpoint + " not allowed after " + prev.Method + " " + prev.Endpoint
}

// Compile-time check: Learner satisfies the OnParsedRequests hook
// signature defined in application/pipeline.Pipeline.
var _ func(context.Context, <-chan *model.ParsedRequest) <-chan *model.ParsedRequest = (*Learner)(nil).SplitChannel

// fromModel is exported only to keep callers from constructing Graphs
// against an internal type. Public so the WAF and other tools can
// translate between the model.EndpointKey used elsewhere in wafgen
// and the JSON-stable variant used here.
func FromModel(k model.EndpointKey) EndpointKey { return fromModel(k) }
