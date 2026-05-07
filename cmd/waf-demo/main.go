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
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/corazawaf/coraza/v3"
	corazahttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/walrus/wafcurs/internal/application/sequence"
)

func main() {
	listen := flag.String("listen", ":8080", "listen address")
	backend := flag.String("backend", "http://172.17.0.1:9090", "backend URL")
	rules := flag.String("rules", "whitelist.conf", "Coraza SecRule file(s); comma-separated")
	logFile := flag.String("audit", "audit.log", "audit log file (denials)")
	bfThreshold := flag.Int("bruteforce-threshold", 8, "max distinct values under one templated prefix per window")
	bfWindow := flag.Duration("bruteforce-window", 10*time.Second, "sliding window for bruteforce detection")
	seqGraph := flag.String("sequence-graph", "", "JSON file with the learned endpoint transition graph (from wafcurs -sequence-graph); empty disables session-aware enforcement")
	flag.Parse()

	cfg := coraza.NewWAFConfig().
		WithDirectives(`
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecResponseBodyAccess Off
`).WithErrorCallback(func(err types.MatchedRule) {
		log.Printf("[deny] rule=%d msg=%q matched=%q",
			err.Rule().ID(), err.Message(), firstMatch(err.MatchedDatas()))
	})

	prefixes := []templatePrefix{}
	for _, r := range strings.Split(*rules, ",") {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		cfg = cfg.WithDirectivesFromFile(r)
		ps, err := parseTemplatedPrefixes(r)
		if err != nil {
			log.Fatalf("parse prefixes from %s: %v", r, err)
		}
		prefixes = append(prefixes, ps...)
	}
	log.Printf("bruteforce: %d templated path families loaded (threshold=%d/%s)",
		len(prefixes), *bfThreshold, *bfWindow)

	waf, err := coraza.NewWAF(cfg)
	if err != nil {
		log.Fatalf("coraza init: %v", err)
	}

	auditW, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		log.Fatalf("audit log: %v", err)
	}
	defer auditW.Close()

	backendURL, err := url.Parse(*backend)
	if err != nil {
		log.Fatalf("backend url: %v", err)
	}
	proxy := httputil.NewSingleHostReverseProxy(backendURL)
	origDirector := proxy.Director
	proxy.Director = func(r *http.Request) {
		origDirector(r)
		r.Host = backendURL.Host
	}

	bf := &bruteforceDetector{
		prefixes:  prefixes,
		threshold: *bfThreshold,
		window:    *bfWindow,
		state:     map[string]*ipState{},
	}

	var seqMatcher *sequence.Matcher
	if *seqGraph != "" {
		m, err := sequence.NewMatcher(*seqGraph)
		if err != nil {
			log.Fatalf("load sequence graph: %v", err)
		}
		seqMatcher = m
		log.Printf("sequence: graph loaded from %s", *seqGraph)
	}

	corazaHandler := corazahttp.WrapHandler(waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy.ServeHTTP(w, r)
	}))

	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Bruteforce check runs BEFORE Coraza — if it trips, we return 429
		// without hitting either the WAF rules or the backend.
		if family, count, ok := bf.check(r); ok {
			log.Printf("[bf-deny] ip=%s family=%s distinct=%d in %s",
				clientIP(r), family, count, *bfWindow)
			fmt.Fprintf(auditW, "%s %s%s -> 429 (bruteforce family=%s)\n",
				r.Method, r.URL.Path, queryString(r), family)
			http.Error(w, "rate limit: too many distinct resources under "+family, http.StatusTooManyRequests)
			return
		}
		// Sequence check: per-session predecessor enforcement. Anonymous
		// requests (no recognised session cookie) bypass this layer —
		// they belong to the per-request whitelist below.
		if seqMatcher != nil {
			if sid := extractSession(r); sid != "" {
				if ok, reason := seqMatcher.Allow(sid, r.Method, normalisePath(r.URL.Path)); !ok {
					log.Printf("[seq-deny] sid=%s reason=%q", sid, reason)
					fmt.Fprintf(auditW, "%s %s%s -> 403 (%s)\n", r.Method, r.URL.Path, queryString(r), reason)
					http.Error(w, "sequence: "+reason, http.StatusForbidden)
					return
				}
			}
		}
		rec := &statusRec{ResponseWriter: w, code: 200}
		corazaHandler.ServeHTTP(rec, r)
		if rec.code >= 400 {
			fmt.Fprintf(auditW, "%s %s%s -> %d\n", r.Method, r.URL.Path, queryString(r), rec.code)
		}
	})

	log.Printf("waf: listening on %s, backend=%s, rules=%s", *listen, *backend, *rules)
	srv := &http.Server{Addr: *listen, Handler: wrapped}
	go func() {
		<-context.Background().Done()
		srv.Shutdown(context.Background())
	}()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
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
