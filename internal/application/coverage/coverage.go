package coverage

import (
	"context"
	"fmt"
	"hash/fnv"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/walrus/wafcurs/internal/domain/model"
)

// Config tunes the train / validate split and the report sink. Holdout
// fraction of 0 disables the entire stage; values are clamped to [0, 0.5].
type Config struct {
	HoldoutFraction float64
	Report          io.Writer
}

// Runner buffers holdout ParsedRequests and a copy of every EndpointRules
// flowing past the exporter, then replays the buffer against the rules to
// compute coverage. It's safe for the splitter and rule-collector to run
// concurrently with the rest of the pipeline.
type Runner struct {
	cfg     Config
	mu      sync.Mutex
	holdout []*model.ParsedRequest
	rules   []*model.EndpointRules
}

func New(cfg Config) *Runner {
	if cfg.HoldoutFraction < 0 {
		cfg.HoldoutFraction = 0
	}
	if cfg.HoldoutFraction > 0.5 {
		cfg.HoldoutFraction = 0.5
	}
	return &Runner{cfg: cfg}
}

// SplitChannel wraps a ParsedRequest channel. Deterministic FNV hash of the
// flow + path decides which bucket each request lands in, so reruns over the
// same pcap produce identical splits without an explicit seed.
func (r *Runner) SplitChannel(ctx context.Context, in <-chan *model.ParsedRequest) <-chan *model.ParsedRequest {
	if r.cfg.HoldoutFraction == 0 {
		return in
	}
	cutoff := uint64(r.cfg.HoldoutFraction * float64(^uint64(0)))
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
				if r.hashOf(req) < cutoff {
					r.mu.Lock()
					r.holdout = append(r.holdout, req)
					r.mu.Unlock()
					continue
				}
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

// CollectRules forwards every EndpointRules to its downstream consumer while
// retaining an internal copy for later validation.
func (r *Runner) CollectRules(ctx context.Context, in <-chan *model.EndpointRules) <-chan *model.EndpointRules {
	out := make(chan *model.EndpointRules, cap(in))
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case rules, ok := <-in:
				if !ok {
					return
				}
				r.mu.Lock()
				r.rules = append(r.rules, rules)
				r.mu.Unlock()
				select {
				case <-ctx.Done():
					return
				case out <- rules:
				}
			}
		}
	}()
	return out
}

func (r *Runner) hashOf(req *model.ParsedRequest) uint64 {
	h := fnv.New64a()
	io.WriteString(h, req.Method)
	io.WriteString(h, "|")
	io.WriteString(h, req.RawPath)
	io.WriteString(h, "|")
	for _, p := range req.Parameters {
		io.WriteString(h, p.Name)
		io.WriteString(h, "=")
		io.WriteString(h, p.Value)
		io.WriteString(h, "&")
	}
	return h.Sum64()
}

// Validate compiles the collected rules into matchers and replays the
// holdout buffer, writing a coverage report to cfg.Report. Returns an error
// only on I/O failure — coverage gaps are reported, not fatal.
func (r *Runner) Validate(ctx context.Context) error {
	if r.cfg.HoldoutFraction == 0 || r.cfg.Report == nil {
		return nil
	}
	matchers, err := compileAll(r.rules)
	if err != nil {
		return fmt.Errorf("compile rules: %w", err)
	}

	stats := map[model.EndpointKey]*epStat{}

	totalPass, totalFail := 0, 0
	for _, req := range r.holdout {
		if err := ctx.Err(); err != nil {
			return err
		}
		m, key, ok := matchers.find(req)
		if !ok {
			totalFail++
			recordFail(stats, model.EndpointKey{Method: req.Method, Endpoint: req.Endpoint}, "no matching route")
			continue
		}
		if cause := m.check(req); cause != "" {
			totalFail++
			recordFail(stats, key, cause)
			continue
		}
		totalPass++
		if _, ok := stats[key]; !ok {
			stats[key] = &epStat{key: key, causes: map[string]int{}}
		}
		stats[key].passed++
	}

	return writeReport(r.cfg.Report, totalPass, totalFail, stats)
}

func recordFail(stats map[model.EndpointKey]*epStat, key model.EndpointKey, cause string) {
	s, ok := stats[key]
	if !ok {
		s = &epStat{key: key, causes: map[string]int{}}
		stats[key] = s
	}
	s.failed++
	s.causes[cause]++
}

type epStat struct {
	key    model.EndpointKey
	passed int
	failed int
	causes map[string]int
}

type compiledMatcher struct {
	key      model.EndpointKey
	pathRe   *regexp.Regexp
	allowCT  map[string]struct{}
	params   map[paramKey]*paramMatcher
	required map[paramKey]struct{}

	// Structural (schema) layer, populated only when the rule carried a
	// SchemaRules block — mirrors the exporter's ARGS_NAMES allowlist and
	// &ARGS:x @gt 1 HPP guards so holdout replay measures structural false
	// positives, not just per-value ones.
	hasSchema bool
	// nameAllowlistActive is true when the exporter would emit a closed-world
	// ARGS_NAMES allowlist (i.e. at least one query/form/json name is known).
	nameAllowlistActive bool
	// schemaArgs is the allowed bare-name set across query∪form, because Coraza
	// merges both into ARGS and cannot tell them apart. schemaJSON holds allowed
	// json paths (matched against the json.<path> ARGS naming).
	schemaArgs map[string]struct{}
	schemaJSON map[string]struct{}
	// hppScalar is the sorted query/form names that stayed scalar in training; a
	// repeat within one request is parameter pollution. Sorted so a request with
	// several polluted names reports a deterministic cause.
	hppScalar []string
}

type paramKey struct {
	Source model.ParamSource
	Name   string
}

type paramMatcher struct {
	kind  model.ConstraintKind
	regex *regexp.Regexp
	enum  map[string]struct{}
	// dist is the optional Layer-C distributional model for a permissive
	// free-text field; non-nil only when inference attached one. Checked after
	// the regex passes, so it catches in-class payloads the regex leaks.
	dist *model.CharMarkov
	// distRegex is the EXPORTABLE distillation of dist: a deny-on-match regex
	// over unseen class bigrams. It mirrors what the Coraza .conf enforces, so
	// the coverage matcher's verdict matches the shipped whitelist's.
	distRegex *regexp.Regexp
}

type matcherSet struct {
	byMethod map[string][]*compiledMatcher
}

// Matchers is a pre-compiled bundle of EndpointRules ready for offline
// replay — useful for adversarial harnesses, fuzzers, or any tool that
// needs to ask "would this request pass the synthesised whitelist?"
// without spinning up Coraza.
type Matchers struct{ set *matcherSet }

// Compile builds Matchers from a slice of EndpointRules. Returns an error
// only on regex compilation failure; the synthesised rules are well-formed
// in practice but the engine's 4KiB fallback in the RPNI path is one
// known case where this can trigger.
func Compile(rules []*model.EndpointRules) (*Matchers, error) {
	s, err := compileAll(rules)
	if err != nil {
		return nil, err
	}
	return &Matchers{set: s}, nil
}

// Match returns ok=true and an empty cause if `req` passes the whitelist,
// or ok=false with a human-readable cause string (unknown route,
// content-type miss, regex miss, etc.). Mirrors the Runner.Validate
// matching semantics exactly.
func (m *Matchers) Match(req *model.ParsedRequest) (ok bool, cause string) {
	cm, _, found := m.set.find(req)
	if !found {
		return false, "no matching route"
	}
	if c := cm.check(req); c != "" {
		return false, c
	}
	return true, ""
}

func compileAll(rules []*model.EndpointRules) (*matcherSet, error) {
	set := &matcherSet{byMethod: map[string][]*compiledMatcher{}}
	for _, r := range rules {
		m, err := compile(r)
		if err != nil {
			return nil, err
		}
		set.byMethod[r.Key.Method] = append(set.byMethod[r.Key.Method], m)
	}
	return set, nil
}

func (s *matcherSet) find(req *model.ParsedRequest) (*compiledMatcher, model.EndpointKey, bool) {
	for _, m := range s.byMethod[req.Method] {
		if m.pathRe.MatchString(req.RawPath) {
			return m, m.key, true
		}
	}
	return nil, model.EndpointKey{}, false
}

var templateVar = regexp.MustCompile(`\{[^/}]+\}`)

func compile(r *model.EndpointRules) (*compiledMatcher, error) {
	// Convert /users/{id}/posts/{uuid} → ^/users/[^/]+/posts/[^/]+$
	escaped := regexp.QuoteMeta(r.Key.Endpoint)
	// QuoteMeta escapes the {} braces — undo that for our placeholder slots.
	escaped = strings.ReplaceAll(escaped, `\{`, `{`)
	escaped = strings.ReplaceAll(escaped, `\}`, `}`)
	pattern := "^" + templateVar.ReplaceAllString(escaped, `[^/]+`) + "$"
	pathRe, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("compile path %q: %w", r.Key.Endpoint, err)
	}

	m := &compiledMatcher{
		key:      r.Key,
		pathRe:   pathRe,
		params:   map[paramKey]*paramMatcher{},
		required: map[paramKey]struct{}{},
	}
	if len(r.AllowedContentTypes) > 0 {
		m.allowCT = make(map[string]struct{}, len(r.AllowedContentTypes))
		for _, ct := range r.AllowedContentTypes {
			m.allowCT[ct] = struct{}{}
		}
	}
	for _, c := range r.Constraints {
		k := paramKey{Source: c.Source, Name: c.ParamName}
		pm := &paramMatcher{kind: c.Kind}
		switch c.Kind {
		case model.ConstraintEnum:
			pm.enum = make(map[string]struct{}, len(c.Enum))
			for _, v := range c.Enum {
				pm.enum[v] = struct{}{}
			}
		case model.ConstraintRegex, model.ConstraintInteger:
			if c.Regex != "" {
				re, err := regexp.Compile(c.Regex)
				if err != nil {
					return nil, fmt.Errorf("compile regex %q for %s: %w", c.Regex, c.ParamName, err)
				}
				pm.regex = re
			}
		}
		pm.dist = c.Dist
		if c.DistRegex != "" {
			re, err := regexp.Compile(c.DistRegex)
			if err != nil {
				return nil, fmt.Errorf("compile dist-regex %q for %s: %w", c.DistRegex, c.ParamName, err)
			}
			pm.distRegex = re
		}
		m.params[k] = pm
		if !c.Optional {
			m.required[k] = struct{}{}
		}
	}
	compileSchema(m, r.Schema)
	return m, nil
}

// compileSchema folds the structural layer into the matcher, mirroring the
// exporter: query and form known-names collapse into one ARGS set (Coraza can't
// distinguish them), json names stay separate under their json.<path> naming,
// and only query/form scalars get an HPP guard (the &ARGS:name counter the
// exporter emits doesn't reach json.<path> args).
func compileSchema(m *compiledMatcher, sc *model.SchemaRules) {
	if sc == nil {
		return
	}
	m.hasSchema = true
	m.schemaArgs = map[string]struct{}{}
	for _, n := range sc.KnownNames[model.ParamQuery] {
		m.schemaArgs[n] = struct{}{}
	}
	for _, n := range sc.KnownNames[model.ParamForm] {
		m.schemaArgs[n] = struct{}{}
	}
	m.schemaJSON = map[string]struct{}{}
	for _, n := range sc.KnownNames[model.ParamJSON] {
		m.schemaJSON[n] = struct{}{}
	}
	m.nameAllowlistActive = len(m.schemaArgs)+len(m.schemaJSON) > 0

	scal := map[string]struct{}{}
	for _, pk := range sc.ScalarNames {
		if pk.Source == model.ParamQuery || pk.Source == model.ParamForm {
			scal[pk.Name] = struct{}{}
		}
	}
	m.hppScalar = make([]string, 0, len(scal))
	for n := range scal {
		m.hppScalar = append(m.hppScalar, n)
	}
	sort.Strings(m.hppScalar)
}

func (m *compiledMatcher) check(req *model.ParsedRequest) string {
	if m.allowCT != nil && req.ContentType != "" {
		if _, ok := m.allowCT[req.ContentType]; !ok {
			return "content-type not allowed: " + req.ContentType
		}
	}
	// Structural layer first — the exporter emits the ARGS_NAMES allowlist and
	// HPP guards ahead of the per-value constraints, so an unknown or polluted
	// parameter is denied before its value is ever inspected.
	if cause := m.checkSchema(req); cause != "" {
		return cause
	}
	seen := map[paramKey]struct{}{}
	for _, p := range req.Parameters {
		k := paramKey{Source: p.Source, Name: p.Name}
		seen[k] = struct{}{}
		pm, ok := m.params[k]
		if !ok {
			return fmt.Sprintf("unknown %s param %q", p.Source, p.Name)
		}
		switch pm.kind {
		case model.ConstraintEnum:
			if _, ok := pm.enum[p.Value]; !ok {
				return fmt.Sprintf("enum miss on %s:%s (value=%q)", p.Source, p.Name, p.Value)
			}
		case model.ConstraintRegex, model.ConstraintInteger:
			if pm.regex != nil && !pm.regex.MatchString(p.Value) {
				return fmt.Sprintf("regex miss on %s:%s", p.Source, p.Name)
			}
		}
		if pm.distRegex != nil && pm.distRegex.MatchString(p.Value) {
			return fmt.Sprintf("class-bigram anomaly on %s:%s", p.Source, p.Name)
		}
		if pm.dist != nil && pm.dist.Anomalous(p.Value) {
			return fmt.Sprintf("distribution anomaly on %s:%s", p.Source, p.Name)
		}
	}
	for k := range m.required {
		if _, ok := seen[k]; !ok {
			return fmt.Sprintf("missing required %s:%s", k.Source, k.Name)
		}
	}
	return ""
}

// checkSchema enforces the structural layer the exporter emits: a closed-world
// ARGS_NAMES allowlist (query∪form bare names plus json.<path> names) and the
// per-scalar HPP guard. It returns "" when the rule had no schema block, so
// endpoints below the exporter's traffic threshold replay exactly as before.
func (m *compiledMatcher) checkSchema(req *model.ParsedRequest) string {
	if !m.hasSchema {
		return ""
	}
	if m.nameAllowlistActive {
		for _, p := range req.Parameters {
			switch p.Source {
			case model.ParamQuery, model.ParamForm:
				if _, ok := m.schemaArgs[p.Name]; !ok {
					return fmt.Sprintf("unknown parameter %q (schema)", p.Name)
				}
			case model.ParamJSON:
				if _, ok := m.schemaJSON[p.Name]; !ok {
					return fmt.Sprintf("unknown json parameter %q (schema)", p.Name)
				}
			}
		}
	}
	if len(m.hppScalar) > 0 {
		counts := map[string]int{}
		for _, p := range req.Parameters {
			if p.Source == model.ParamQuery || p.Source == model.ParamForm {
				counts[p.Name]++
			}
		}
		for _, name := range m.hppScalar {
			if counts[name] > 1 {
				return fmt.Sprintf("parameter pollution on %q (schema)", name)
			}
		}
	}
	return ""
}

func writeReport(w io.Writer, totalPass, totalFail int, stats map[model.EndpointKey]*epStat) error {
	rows := make([]*epStat, 0, len(stats))
	for _, v := range stats {
		rows = append(rows, v)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].key.Endpoint != rows[j].key.Endpoint {
			return rows[i].key.Endpoint < rows[j].key.Endpoint
		}
		return rows[i].key.Method < rows[j].key.Method
	})

	total := totalPass + totalFail
	pct := 0.0
	if total > 0 {
		pct = 100 * float64(totalPass) / float64(total)
	}
	fmt.Fprintf(w, "wafcurs coverage report\n")
	fmt.Fprintf(w, "=======================\n")
	fmt.Fprintf(w, "holdout requests: %d\n", total)
	fmt.Fprintf(w, "accepted:        %d  (%.2f%%)\n", totalPass, pct)
	fmt.Fprintf(w, "rejected:        %d\n\n", totalFail)
	for _, r := range rows {
		ep := r.key.Method + " " + r.key.Endpoint
		fmt.Fprintf(w, "%-50s pass=%-5d fail=%-5d\n", ep, r.passed, r.failed)
		for cause, n := range r.causes {
			fmt.Fprintf(w, "    %3d  %s\n", n, cause)
		}
	}
	return nil
}
