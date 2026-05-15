// Minimal reverse-proxy WAF: wraps an HTTP backend with Coraza enforcing a
// wafcurs-generated whitelist plus a per-IP bruteforce detector for
// templated paths (the inherent blind-spot of positive-only WAFs).
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/corazawaf/coraza/v3"
	corazahttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/fsnotify/fsnotify"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/walrus/wafcurs/internal/application/sequence"
	"github.com/walrus/wafcurs/internal/logging"
)

var (
	metricRequests = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "wafcurs_requests_total", Help: "HTTP requests handled."},
		[]string{"method", "outcome"},
	)
	metricDenials = prometheus.NewCounterVec(
		prometheus.CounterOpts{Name: "wafcurs_denials_total", Help: "Requests denied by some enforcement layer."},
		[]string{"layer", "shadow"},
	)
	metricReloads = prometheus.NewCounter(
		prometheus.CounterOpts{Name: "wafcurs_reloads_total", Help: "Successful hot reloads."},
	)
	metricReloadErrors = prometheus.NewCounter(
		prometheus.CounterOpts{Name: "wafcurs_reload_errors_total", Help: "Failed reload attempts (kept old state)."},
	)
)

func init() {
	prometheus.MustRegister(metricRequests, metricDenials, metricReloads, metricReloadErrors)
}

func main() {
	listen := flag.String("listen", ":8080", "listen address")
	backend := flag.String("backend", "http://172.17.0.1:9090", "backend URL")
	rules := flag.String("rules", "whitelist.conf", "Coraza SecRule file(s); comma-separated")
	logFile := flag.String("audit", "audit.log", "audit log file (denials)")
	bfThreshold := flag.Int("bruteforce-threshold", 8, "max distinct values under one templated prefix per window")
	bfWindow := flag.Duration("bruteforce-window", 10*time.Second, "sliding window for bruteforce detection")
	seqGraph := flag.String("sequence-graph", "", "JSON file with the learned endpoint transition graph (from wafcurs -sequence-graph); empty disables session-aware enforcement")
	shadow := flag.Bool("shadow", false, "shadow mode: log denials but forward the request to the backend anyway (CI / staging)")
	metricsAddr := flag.String("metrics", "", "Prometheus /metrics listen address, e.g. :9091; empty disables")
	logLevel := flag.String("log-level", "info", "slog level: debug | info | warn | error")
	logFormat := flag.String("log-format", "text", "slog format: text (human) | json (machine)")
	flag.Parse()
	logging.Setup(*logLevel, *logFormat)

	auditW, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		slog.Error("open audit log", "err", err)
		os.Exit(1)
	}
	defer auditW.Close()

	backendURL, err := url.Parse(*backend)
	if err != nil {
		slog.Error("parse backend URL", "err", err)
		os.Exit(1)
	}
	proxy := httputil.NewSingleHostReverseProxy(backendURL)
	origDirector := proxy.Director
	proxy.Director = func(r *http.Request) {
		origDirector(r)
		r.Host = backendURL.Host
	}

	state, err := loadState(*rules, *seqGraph, *bfThreshold, *bfWindow, proxy, *shadow)
	if err != nil {
		slog.Error("initial state load", "err", err)
		os.Exit(1)
	}
	var stateP atomic.Pointer[wafState]
	stateP.Store(state)

	// Hot reload: watch the rules + graph files; on any change, attempt
	// a fresh load, swap atomically if it succeeds. A bad reload leaves
	// the old state in place — operator gets a metric bump + log entry
	// instead of a broken WAF.
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		slog.Error("fsnotify init", "err", err)
		os.Exit(1)
	}
	defer watcher.Close()
	for _, p := range append(strings.Split(*rules, ","), *seqGraph) {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if err := watcher.Add(p); err != nil {
			slog.Warn("fsnotify add failed", "path", p, "err", err)
		}
	}
	go func() {
		var debounce <-chan time.Time
		for {
			select {
			case ev, ok := <-watcher.Events:
				if !ok {
					return
				}
				if ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) == 0 {
					continue
				}
				// Editors often atomically rewrite files (write to
				// temp, rename). Debounce to coalesce the resulting
				// burst into a single reload.
				debounce = time.After(200 * time.Millisecond)
			case <-debounce:
				debounce = nil
				ns, err := loadState(*rules, *seqGraph, *bfThreshold, *bfWindow, proxy, *shadow)
				if err != nil {
					slog.Error("reload failed; keeping previous state", "err", err)
					metricReloadErrors.Inc()
					continue
				}
				stateP.Store(ns)
				metricReloads.Inc()
				slog.Info("reload: new state loaded",
					"templated_families", len(ns.prefixes),
					"sequence_enabled", ns.seqMatcher != nil)
			}
		}
	}()

	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := stateP.Load()
		serve(st, *shadow, auditW, w, r)
	})

	if *metricsAddr != "" {
		go func() {
			mux := http.NewServeMux()
			mux.Handle("/metrics", promhttp.Handler())
			slog.Info("metrics server starting", "addr", *metricsAddr)
			if err := http.ListenAndServe(*metricsAddr, mux); err != nil {
				slog.Error("metrics server", "err", err)
			}
		}()
	}

	mode := "enforce"
	if *shadow {
		mode = "shadow"
	}
	slog.Info("waf starting", "addr", *listen, "mode", mode, "backend", *backend, "rules", *rules)
	srv := &http.Server{Addr: *listen, Handler: wrapped}
	go func() {
		<-context.Background().Done()
		srv.Shutdown(context.Background())
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		slog.Error("listen", "err", err)
		os.Exit(1)
	}
}

// wafState is the snapshot of WAF rules + bruteforce + sequence
// matchers that gets swapped in atomically on hot reload. The Coraza
// handler is bound to a stable proxy.ServeHTTP — no need to rebuild it,
// only the underlying WAF instance changes.
type wafState struct {
	corazaHandler http.Handler
	bf            *bruteforceDetector
	seqMatcher    *sequence.Matcher
	prefixes      []templatePrefix
}

func loadState(rules, graph string, bfThreshold int, bfWindow time.Duration, proxy *httputil.ReverseProxy, shadow bool) (*wafState, error) {
	// DetectionOnly tells Coraza to evaluate rules and call our error
	// callback as usual, but never to interrupt — perfect for shadow
	// mode: the request reaches the backend, the denial gets logged +
	// counted, no user impact.
	engineMode := "On"
	if shadow {
		engineMode = "DetectionOnly"
	}
	cfg := coraza.NewWAFConfig().
		WithDirectives(`
SecRuleEngine ` + engineMode + `
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecResponseBodyAccess Off
`).WithErrorCallback(func(err types.MatchedRule) {
		log.Printf("[deny] rule=%d msg=%q matched=%q",
			err.Rule().ID(), err.Message(), firstMatch(err.MatchedDatas()))
	})

	var prefixes []templatePrefix
	for _, r := range strings.Split(rules, ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		cfg = cfg.WithDirectivesFromFile(r)
		ps, err := parseTemplatedPrefixes(r)
		if err != nil {
			return nil, fmt.Errorf("parse prefixes from %s: %w", r, err)
		}
		prefixes = append(prefixes, ps...)
	}

	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, fmt.Errorf("coraza init: %w", err)
	}

	corazaHandler := corazahttp.WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy.ServeHTTP(w, r)
	}))

	bf := &bruteforceDetector{
		prefixes:  prefixes,
		threshold: bfThreshold,
		window:    bfWindow,
		state:     map[string]*ipState{},
	}

	var seqMatcher *sequence.Matcher
	if graph != "" {
		m, err := sequence.NewMatcher(graph)
		if err != nil {
			return nil, fmt.Errorf("load sequence graph: %w", err)
		}
		seqMatcher = m
	}
	return &wafState{corazaHandler: corazaHandler, bf: bf, seqMatcher: seqMatcher, prefixes: prefixes}, nil
}

// serve runs one request through the three enforcement layers. In
// shadow mode, denials are logged and counted but the request still
// reaches the backend — useful for CI rollouts (verify a new whitelist
// would not break anything) and incident response (find out what would
// be blocked before flipping the switch).
func serve(st *wafState, shadow bool, auditW *os.File, w http.ResponseWriter, r *http.Request) {
	shadowLabel := "false"
	if shadow {
		shadowLabel = "true"
	}
	if family, count, ok := st.bf.check(r); ok {
		slog.Info("bruteforce deny", "ip", clientIP(r), "family", family, "distinct", count, "shadow", shadow)
		fmt.Fprintf(auditW, "%s %s%s -> 429 (bruteforce family=%s)\n",
			r.Method, r.URL.Path, queryString(r), family)
		metricDenials.WithLabelValues("bruteforce", shadowLabel).Inc()
		if !shadow {
			metricRequests.WithLabelValues(r.Method, "denied").Inc()
			http.Error(w, "rate limit", http.StatusTooManyRequests)
			return
		}
	}
	if st.seqMatcher != nil {
		if sid := extractSession(r); sid != "" {
			if ok, reason := st.seqMatcher.Allow(sid, r.Method, normalisePath(r.URL.Path)); !ok {
				slog.Info("sequence deny", "sid", sid, "reason", reason, "shadow", shadow)
				fmt.Fprintf(auditW, "%s %s%s -> 403 (%s)\n",
					r.Method, r.URL.Path, queryString(r), reason)
				metricDenials.WithLabelValues("sequence", shadowLabel).Inc()
				if !shadow {
					metricRequests.WithLabelValues(r.Method, "denied").Inc()
					http.Error(w, "sequence: "+reason, http.StatusForbidden)
					return
				}
			}
		}
	}
	rec := &statusRec{ResponseWriter: w, code: 200}
	st.corazaHandler.ServeHTTP(rec, r)
	if rec.code >= 400 {
		fmt.Fprintf(auditW, "%s %s%s -> %d\n", r.Method, r.URL.Path, queryString(r), rec.code)
		metricDenials.WithLabelValues("coraza", shadowLabel).Inc()
		metricRequests.WithLabelValues(r.Method, "denied").Inc()
		return
	}
	metricRequests.WithLabelValues(r.Method, "allowed").Inc()
}

type statusRec struct {
	http.ResponseWriter
	code int
}

func (r *statusRec) WriteHeader(c int) {
	r.code = c
	r.ResponseWriter.WriteHeader(c)
}

func firstMatch(m []types.MatchData) string {
	if len(m) == 0 {
		return ""
	}
	return fmt.Sprintf("variable=%v key=%s value=%s", m[0].Variable(), m[0].Key(), m[0].Value())
}

func queryString(r *http.Request) string {
	if r.URL.RawQuery == "" {
		return ""
	}
	return "?" + r.URL.RawQuery
}

// extractSession mirrors httpparse.sessionID — looks for the first
// session-shaped cookie. Returns "" when no session cookie is present,
// in which case the sequence matcher is bypassed (anonymous traffic).
func extractSession(r *http.Request) string {
	for _, c := range r.Cookies() {
		switch strings.ToLower(c.Name) {
		case "phpsessid", "jsessionid", "sessionid", "session", "sid", "connect.sid":
			return c.Value
		}
	}
	return ""
}

// normalisePath collapses the same high-cardinality segments that the
// wafcurs stream-normaliser handles (numeric ids, UUIDs, hex hashes),
// so the session-graph keys match endpoint keys produced offline.
var (
	numericSegRe = regexp.MustCompile(`^\d+$`)
	uuidSegRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexSegRe     = regexp.MustCompile(`^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$`)
)

func normalisePath(p string) string {
	if p == "" {
		return "/"
	}
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		switch {
		case uuidSegRe.MatchString(seg):
			parts[i] = "{uuid}"
		case hexSegRe.MatchString(seg):
			parts[i] = "{hash}"
		case numericSegRe.MatchString(seg):
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

// templatePrefix is a path family extracted from the whitelist: the
// fixed prefix (everything before the first templated segment) plus the
// regex of the full templated path used to confirm a match.
type templatePrefix struct {
	family string         // e.g. "/uploads"  — also the dedup key in detector state
	re     *regexp.Regexp // ^/uploads/[^/]+/[^/]+$  — full match for the family
}

var (
	endpointBlockRe = regexp.MustCompile(`^# === [A-Z]+ (\S+) ===`)
	templateVarRe   = regexp.MustCompile(`\{[^/}]+\}`)
)

// parseTemplatedPrefixes walks a wafcurs whitelist.conf for endpoint
// headers like `# === GET /uploads/{hash}/{key} ===` and returns the
// fixed-prefix + full-path-regex pair for each. Endpoints without any
// `{var}` segment aren't bruteforce-prone and are skipped.
func parseTemplatedPrefixes(path string) ([]templatePrefix, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	seen := map[string]bool{}
	var out []templatePrefix
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		m := endpointBlockRe.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		ep := m[1]
		if !strings.Contains(ep, "{") {
			continue
		}
		// Family = path up to the first templated segment, dropping the
		// trailing slash. For /uploads/{hash}/{key} that's `/uploads`.
		idx := strings.Index(ep, "/{")
		if idx <= 0 {
			continue
		}
		family := ep[:idx]
		if seen[family] {
			continue
		}
		seen[family] = true
		// QuoteMeta each literal chunk between `{var}` placeholders, then
		// glue back with [^/]+ for each placeholder. Doing it in two passes
		// (QuoteMeta first then substitute) doesn't work — QuoteMeta escapes
		// the braces themselves, so the placeholder match runs over the
		// backslashes and corrupts adjacent literal chars.
		idxes := templateVarRe.FindAllStringIndex(ep, -1)
		var b strings.Builder
		b.WriteByte('^')
		cur := 0
		for _, ix := range idxes {
			b.WriteString(regexp.QuoteMeta(ep[cur:ix[0]]))
			b.WriteString(`[^/]+`)
			cur = ix[1]
		}
		b.WriteString(regexp.QuoteMeta(ep[cur:]))
		b.WriteByte('$')
		re, err := regexp.Compile(b.String())
		if err != nil {
			return nil, fmt.Errorf("compile prefix regex %q: %w", ep, err)
		}
		out = append(out, templatePrefix{family: family, re: re})
	}
	return out, sc.Err()
}

// bruteforceDetector keeps a small per-(IP, family) ring of recently-seen
// distinct paths. Sliding window is enforced lazily on every check, so
// memory stays bounded by `threshold` entries per active (IP, family) and
// stale state expires without a background sweeper.
type bruteforceDetector struct {
	prefixes  []templatePrefix
	threshold int
	window    time.Duration
	mu        sync.Mutex
	state     map[string]*ipState
}

type ipState struct {
	families map[string]*ringBuf
}

type ringBuf struct {
	entries []ringEntry
}

type ringEntry struct {
	path string
	at   time.Time
}

func (d *bruteforceDetector) check(r *http.Request) (family string, distinct int, blocked bool) {
	var matched *templatePrefix
	for i := range d.prefixes {
		if d.prefixes[i].re.MatchString(r.URL.Path) {
			matched = &d.prefixes[i]
			break
		}
	}
	if matched == nil {
		return "", 0, false
	}
	ip := clientIP(r)
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	st, ok := d.state[ip]
	if !ok {
		st = &ipState{families: map[string]*ringBuf{}}
		d.state[ip] = st
	}
	rb, ok := st.families[matched.family]
	if !ok {
		rb = &ringBuf{}
		st.families[matched.family] = rb
	}
	// Drop entries outside the window.
	cutoff := now.Add(-d.window)
	keep := rb.entries[:0]
	uniq := map[string]struct{}{}
	for _, e := range rb.entries {
		if e.at.Before(cutoff) {
			continue
		}
		keep = append(keep, e)
		uniq[e.path] = struct{}{}
	}
	rb.entries = keep
	// Only count NEW distinct paths.
	if _, dup := uniq[r.URL.Path]; !dup {
		uniq[r.URL.Path] = struct{}{}
	}
	rb.entries = append(rb.entries, ringEntry{path: r.URL.Path, at: now})
	if len(uniq) > d.threshold {
		return matched.family, len(uniq), true
	}
	return matched.family, len(uniq), false
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.IndexByte(xff, ','); i >= 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
