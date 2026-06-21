// wafeval-surface measures the FAIR, value-level metric the raw block-rate
// comparison hides: Surface Value Detection Rate (SVDR). It takes a pcap of
// genuinely legitimate requests as templates, then for every real parameter of
// every trained endpoint it injects each canonical attack payload into ONLY
// that parameter's value — leaving the path, method, headers (User-Agent,
// Referer), cookies and every other field exactly as the legitimate template
// had them. So an attack request differs from a legitimate one by a single
// parameter value: anything that blocks it blocks the PAYLOAD, not an off-surface
// path (which a real app would 404 anyway) nor a mismatched environment header.
//
// This is the apples-to-apples way to compare a positive WAF against a negative
// one: both see well-formed, on-surface requests and must catch the payload in
// the value. Raw "attack block" over a broad scanner corpus conflates this with
// trivial default-deny of non-existent paths.
//
//	wafeval-surface -rules whitelist.conf -legit holdout.pcap
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"sort"
	"strings"

	corazahttp "github.com/corazawaf/coraza/v3/http"

	"github.com/Walrus54/wafgen/internal/domain/model"
	"github.com/Walrus54/wafgen/internal/infrastructure/corazaconf"
	"github.com/Walrus54/wafgen/internal/infrastructure/inference"
	"github.com/Walrus54/wafgen/internal/infrastructure/pcap"
)

// attack is one on-surface injection: a clone of a legit template with a single
// parameter's value replaced by a payload. placement records where the payload
// landed so SVDR can be broken down (query / json / form). degenerate marks an
// injection into a parameter whose legitimate traffic carried ≤1 distinct value
// (or only empty): such a field blocks ANY payload trivially — not by detecting
// it, but because its learned value set is degenerate (a training-coverage
// artefact, e.g. an empty search box or a frozen single e-mail). SVDR is reported
// both including and excluding these so the honest, non-artefact number is
// visible.
type attack struct {
	req        *model.HTTPRequest
	placement  string
	degenerate bool
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	var (
		rules     = flag.String("rules", "", "wafgen whitelist.conf (trained on the matching surface)")
		legitPcap = flag.String("legit", "", "pcap of legitimate requests, used as on-surface templates")
		bpf       = flag.String("bpf", "tcp", "BPF filter applied to the pcap")
		host      = flag.String("host", "", "override Host header (empty keeps the captured one)")
		skipPaths = flag.String("skip-paths", "", "drop template requests whose path matches this regex (e.g. static assets)")
		debug     = flag.Bool("debug", false, "list every injectable parameter, its distinct legit value count, and degenerate flag, then exit")
	)
	flag.Parse()
	if *rules == "" || *legitPcap == "" {
		return fmt.Errorf("both -rules and -legit are required")
	}

	var skip *regexp.Regexp
	if *skipPaths != "" {
		var err error
		if skip, err = regexp.Compile(*skipPaths); err != nil {
			return fmt.Errorf("skip-paths: %w", err)
		}
	}

	templates, err := loadPcap(*legitPcap, *bpf)
	if err != nil {
		return fmt.Errorf("load legit: %w", err)
	}
	templates = filterPaths(templates, skip)

	if *debug {
		dumpInventory(templates)
		return nil
	}

	legit, attacks := build(templates)
	if len(attacks) == 0 {
		return fmt.Errorf("no injectable parameters found in templates — nothing to measure")
	}

	byPlacement := map[string]int{}
	nonDegen := 0
	for _, a := range attacks {
		byPlacement[a.placement]++
		if !a.degenerate {
			nonDegen++
		}
	}
	fmt.Printf("on-surface templates: %d valid   injected attacks: %d (", len(legit), len(attacks))
	fmt.Print(placementSummary(byPlacement))
	fmt.Printf(")\n")
	fmt.Printf("degenerate-field injections excluded from honest SVDR: %d   non-degenerate: %d\n\n", len(attacks)-nonDegen, nonDegen)
	fmt.Printf("%-10s  %-15s  %-15s  %-18s  %s\n", "config", "legit accept", "SVDR all", "SVDR non-degen", "by placement (all)")
	fmt.Println(strings.Repeat("-", 86))

	for _, cfg := range corazaconf.Configs {
		waf, err := corazaconf.Build(cfg, *rules)
		if err != nil {
			return fmt.Errorf("build %s: %w", cfg, err)
		}
		backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
		})
		srv := httptest.NewServer(corazahttp.WrapHandler(waf, backend))

		accepted := 0
		for _, r := range legit {
			if replayOne(srv.URL, *host, r) < 400 {
				accepted++
			}
		}
		blocked, blockedNonDegen := 0, 0
		perPlaceBlocked := map[string]int{}
		for _, a := range attacks {
			if replayOne(srv.URL, *host, a.req) >= 400 {
				blocked++
				perPlaceBlocked[a.placement]++
				if !a.degenerate {
					blockedNonDegen++
				}
			}
		}
		srv.Close()

		fmt.Printf("%-10s  %5d/%-4d %5.1f%%  %5d/%-4d %5.1f%%  %5d/%-4d %6.1f%%      %s\n",
			cfg,
			accepted, len(legit), pct(accepted, len(legit)),
			blocked, len(attacks), pct(blocked, len(attacks)),
			blockedNonDegen, nonDegen, pct(blockedNonDegen, nonDegen),
			placementRates(perPlaceBlocked, byPlacement),
		)
	}
	return nil
}

type pkey struct{ method, path, src, name string }

// build derives the on-surface corpus: the legit template set (deduped to one
// request per endpoint) and one attack per (endpoint, parameter, payload). A
// parameter is injected from the first template of its endpoint that carries it,
// so every distinct trained parameter is exercised exactly once per payload.
// Each parameter is first classified degenerate or not from the DISTINCT
// legitimate values it carried across the whole template set.
func build(templates []*model.HTTPRequest) (legit []*model.HTTPRequest, attacks []*attack) {
	degenerate := classifyDegenerate(templates)
	seenParam := map[pkey]struct{}{}
	seenEndpoint := map[string]struct{}{}

	inject := func(k pkey, placement string, mk func(payload string) *model.HTTPRequest) {
		if _, ok := seenParam[k]; ok {
			return
		}
		seenParam[k] = struct{}{}
		for _, p := range inference.AttackCorpus {
			if r := mk(p); r != nil {
				attacks = append(attacks, &attack{req: r, placement: placement, degenerate: degenerate[k]})
			}
		}
	}

	for _, t := range templates {
		if t.URL == nil {
			continue
		}
		ep := t.Method + " " + t.URL.Path
		if _, ok := seenEndpoint[ep]; !ok {
			seenEndpoint[ep] = struct{}{}
			legit = append(legit, t)
		}

		for name := range t.URL.Query() {
			t := t
			name := name
			inject(pkey{t.Method, t.URL.Path, "query", name}, "query",
				func(p string) *model.HTTPRequest { return injectQuery(t, name, p) })
		}

		ct := contentType(t)
		switch {
		case strings.HasPrefix(ct, "application/json"):
			for name := range jsonStringKeys(t.Body) {
				t := t
				name := name
				inject(pkey{t.Method, t.URL.Path, "json", name}, "json",
					func(p string) *model.HTTPRequest { return injectJSON(t, name, p) })
			}
		case strings.HasPrefix(ct, "application/x-www-form-urlencoded"):
			form, _ := url.ParseQuery(string(t.Body))
			for name := range form {
				t := t
				name := name
				inject(pkey{t.Method, t.URL.Path, "form", name}, "form",
					func(p string) *model.HTTPRequest { return injectForm(t, name, p) })
			}
		}
	}
	return legit, attacks
}

// classifyDegenerate marks a parameter degenerate when the legitimate traffic
// gave it ≤1 distinct non-trivial value — a field whose learned constraint
// blocks any payload by coincidence of poor coverage (empty search box, frozen
// single e-mail), not by detecting the payload. Such SVDR "wins" are excluded
// from the honest number.
func classifyDegenerate(templates []*model.HTTPRequest) map[pkey]bool {
	out := map[pkey]bool{}
	for k, set := range collectValues(templates) {
		out[k] = nonEmptyCount(set) <= 1
	}
	return out
}

// collectValues gathers the distinct legitimate values each injectable parameter
// carried across the template set.
func collectValues(templates []*model.HTTPRequest) map[pkey]map[string]struct{} {
	values := map[pkey]map[string]struct{}{}
	add := func(k pkey, v string) {
		if values[k] == nil {
			values[k] = map[string]struct{}{}
		}
		values[k][v] = struct{}{}
	}
	for _, t := range templates {
		if t.URL == nil {
			continue
		}
		for name, vs := range t.URL.Query() {
			for _, v := range vs {
				add(pkey{t.Method, t.URL.Path, "query", name}, v)
			}
		}
		ct := contentType(t)
		switch {
		case strings.HasPrefix(ct, "application/json"):
			var obj map[string]any
			if json.Unmarshal(t.Body, &obj) == nil {
				for name, v := range obj {
					if s, ok := v.(string); ok {
						add(pkey{t.Method, t.URL.Path, "json", name}, s)
					}
				}
			}
		case strings.HasPrefix(ct, "application/x-www-form-urlencoded"):
			if form, err := url.ParseQuery(string(t.Body)); err == nil {
				for name, vs := range form {
					for _, v := range vs {
						add(pkey{t.Method, t.URL.Path, "form", name}, v)
					}
				}
			}
		}
	}
	return values
}

func nonEmptyCount(set map[string]struct{}) int {
	n := 0
	for v := range set {
		if strings.TrimSpace(v) != "" {
			n++
		}
	}
	return n
}

// dumpInventory prints every injectable parameter with its distinct legit value
// count and a few samples, so a reviewer can see exactly which fields SVDR is
// (and is not) measuring — and judge whether a 100% is real detection or a
// degenerate/tightly-typed surface.
func dumpInventory(templates []*model.HTTPRequest) {
	values := collectValues(templates)
	keys := make([]pkey, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.path != b.path {
			return a.path < b.path
		}
		if a.src != b.src {
			return a.src < b.src
		}
		return a.name < b.name
	})
	fmt.Printf("%-7s %-34s %-8s %-6s %-5s  %s\n", "method", "path", "param", "src", "n", "degenerate? / samples")
	for _, k := range keys {
		set := values[k]
		n := nonEmptyCount(set)
		samples := make([]string, 0, 3)
		for v := range set {
			if strings.TrimSpace(v) == "" {
				v = "<empty>"
			}
			if len(v) > 20 {
				v = v[:20] + "…"
			}
			samples = append(samples, v)
			if len(samples) == 3 {
				break
			}
		}
		sort.Strings(samples)
		flag := "no "
		if n <= 1 {
			flag = "YES"
		}
		fmt.Printf("%-7s %-34s %-8s %-6s %-5d  %s  %s\n",
			k.method, truncate(k.path, 34), truncate(k.name, 8), k.src, len(set), flag, strings.Join(samples, " | "))
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func clone(t *model.HTTPRequest) *model.HTTPRequest {
	u := *t.URL
	c := *t
	c.URL = &u
	c.Header = t.Header.Clone()
	return &c
}

func injectQuery(t *model.HTTPRequest, name, payload string) *model.HTTPRequest {
	c := clone(t)
	q := c.URL.Query()
	q.Set(name, payload)
	c.URL.RawQuery = q.Encode()
	return c
}

func injectForm(t *model.HTTPRequest, name, payload string) *model.HTTPRequest {
	form, err := url.ParseQuery(string(t.Body))
	if err != nil {
		return nil
	}
	form.Set(name, payload)
	c := clone(t)
	c.Body = []byte(form.Encode())
	return c
}

func injectJSON(t *model.HTTPRequest, name, payload string) *model.HTTPRequest {
	var obj map[string]any
	if err := json.Unmarshal(t.Body, &obj); err != nil {
		return nil
	}
	if _, ok := obj[name]; !ok {
		return nil
	}
	obj[name] = payload
	body, err := json.Marshal(obj)
	if err != nil {
		return nil
	}
	c := clone(t)
	c.Body = body
	return c
}

// jsonStringKeys returns the top-level keys of a JSON object whose values are
// strings — the fields a string payload can be injected into without changing
// the body's shape.
func jsonStringKeys(body []byte) map[string]struct{} {
	out := map[string]struct{}{}
	var obj map[string]any
	if json.Unmarshal(body, &obj) != nil {
		return out
	}
	for k, v := range obj {
		if _, ok := v.(string); ok {
			out[k] = struct{}{}
		}
	}
	return out
}

func contentType(t *model.HTTPRequest) string {
	ct := t.Header.Get("Content-Type")
	if ct == "" {
		return ""
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return strings.ToLower(ct)
	}
	return mt
}

func replayOne(server, hostOverride string, r *model.HTTPRequest) int {
	var body io.Reader
	if len(r.Body) > 0 {
		body = strings.NewReader(string(r.Body))
	}
	req, err := http.NewRequest(r.Method, server+r.URL.RequestURI(), body)
	if err != nil {
		return 0
	}
	for k, vs := range r.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if hostOverride != "" {
		req.Host = hostOverride
	} else if r.Host != "" {
		req.Host = r.Host
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

func loadPcap(path, bpf string) ([]*model.HTTPRequest, error) {
	ctx := context.Background()
	src := pcap.NewFileSource(path, bpf)
	packets, err := src.Packets(ctx)
	if err != nil {
		return nil, err
	}
	asm := pcap.NewAssembler()
	reqs, err := asm.Assemble(ctx, packets)
	if err != nil {
		return nil, err
	}
	var out []*model.HTTPRequest
	for r := range reqs {
		out = append(out, r)
	}
	return out, nil
}

func filterPaths(reqs []*model.HTTPRequest, skip *regexp.Regexp) []*model.HTTPRequest {
	if skip == nil {
		return reqs
	}
	out := reqs[:0:0]
	for _, r := range reqs {
		if r.URL != nil && skip.MatchString(r.URL.Path) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func placementSummary(m map[string]int) string {
	keys := sortedKeys(m)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, m[k]))
	}
	return strings.Join(parts, " ")
}

func placementRates(blocked, total map[string]int) string {
	keys := sortedKeys(total)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %.0f%%", k, pct(blocked[k], total[k])))
	}
	return strings.Join(parts, "  ")
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func pct(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return 100 * float64(n) / float64(total)
}
