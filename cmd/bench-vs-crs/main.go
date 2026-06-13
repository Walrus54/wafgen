// bench-vs-crs runs the same request corpus through several Coraza
// configurations and reports per-config accept-rate (legitimate traffic the
// WAF lets through) and block-rate (attack payloads it rejects).
// Configurations:
//
//	baseline    — SecRuleEngine On, no rules (passes everything; the floor)
//	wafcurs     — wafcurs-generated positive whitelist only
//	crs-pl1..4  — OWASP CRS v4 at paranoia levels 1..4 (signature/negative)
//	both        — wafcurs whitelist first, CRS (PL1) as fallback
//
// Methodology notes that make the numbers honest:
//
//   - The legit set (-legit) is a HELD-OUT sample: it must be generated from
//     the same distribution as the training pcap but a different seed, so the
//     accept-rate is measured on traffic the whitelist never saw. Otherwise
//     wafcurs trivially accepts 100% (memorisation, not generalisation).
//   - Attack payloads are injected into KNOWN, trained endpoints (the q/order
//     query params, the /login form, the /api/items JSON body, the /users/{id}
//     path). Injecting into an unknown endpoint would let the positive model
//     "block" every attack just because the endpoint is unrecognised — an
//     artefact, not detection. Each (payload, injection-point) pair is one
//     attack sample.
//
// Inputs:
//
//	-rules FILE     wafcurs whitelist.conf (trained on the matching pcap)
//	-legit FILE     held-out legit requests, TSV: METHOD\tTARGET\tCT\tBODY
//	-attack FILE    attack payloads, one per line
//	-host HOST      Host header sent on every request (default bench.example.com)
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"

	corazahttp "github.com/corazawaf/coraza/v3/http"
	"github.com/walrus/wafcurs/internal/infrastructure/corazaconf"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	var (
		whitelist = flag.String("rules", "", "wafcurs whitelist.conf")
		legitFile = flag.String("legit", "", "held-out legit requests, TSV METHOD\\tTARGET\\tCT\\tBODY")
		attackF   = flag.String("attack", "", "file of attack payloads, one per line")
		host      = flag.String("host", "bench.example.com", "Host header for every request")
		verbose   = flag.Bool("verbose", false, "print per-payload pass/block detail")
	)
	flag.Parse()

	if *whitelist == "" {
		return fmt.Errorf("missing -rules")
	}
	if *legitFile == "" {
		return fmt.Errorf("missing -legit")
	}
	if *attackF == "" {
		return fmt.Errorf("missing -attack")
	}

	legit, err := readLegit(*legitFile)
	if err != nil {
		return fmt.Errorf("read legit: %w", err)
	}
	payloads, err := readLines(*attackF)
	if err != nil {
		return fmt.Errorf("read attack: %w", err)
	}
	attacks := buildAttacks(payloads)

	fmt.Printf("legit (held-out): %d requests   attacks: %d payloads x %d inject points = %d samples\n\n",
		len(legit), len(payloads), len(injectors), len(attacks))
	fmt.Printf("%-10s  %-18s  %-18s\n", "config", "legit accept", "attack block")
	fmt.Println(strings.Repeat("-", 52))

	for _, cfg := range corazaconf.Configs {
		waf, err := corazaconf.Build(cfg, *whitelist)
		if err != nil {
			return fmt.Errorf("build %s: %w", cfg, err)
		}
		backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(200)
		})
		srv := httptest.NewServer(corazahttp.WrapHandler(waf, backend))

		legitAccept := runRequests(srv.URL, *host, legit, statusBelow400)
		attackBlock, missed := runRequestsList(srv.URL, *host, attacks, statusAtLeast400)
		srv.Close()

		fmt.Printf("%-10s  %5d/%-5d %5.1f%%   %5d/%-5d %5.1f%%\n",
			cfg,
			legitAccept, len(legit), pct(legitAccept, len(legit)),
			attackBlock, len(attacks), pct(attackBlock, len(attacks)),
		)
		if *verbose && len(missed) > 0 {
			for _, m := range missed {
				fmt.Printf("    MISSED  %s\n", m)
			}
		}
	}
	return nil
}

func pct(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return 100 * float64(n) / float64(total)
}

func statusBelow400(code int) bool   { return code < 400 }
func statusAtLeast400(code int) bool { return code >= 400 }

// injector turns one attack payload into a complete request against a known,
// trained endpoint. The surrounding request is otherwise legitimate, so a
// block is genuine detection of the injected value, not a structural reject.
type injector struct {
	name string
	make func(server, host, payload string) (*http.Request, error)
}

var injectors = []injector{
	{"q-query", func(s, h, p string) (*http.Request, error) {
		return get(s+"/search?q="+url.QueryEscape(p)+"&page=1", h)
	}},
	{"order-query", func(s, h, p string) (*http.Request, error) {
		return get(s+"/users?order="+url.QueryEscape(p)+"&limit=10", h)
	}},
	{"users-id-path", func(s, h, p string) (*http.Request, error) {
		return get(s+"/users/"+url.PathEscape(p), h)
	}},
	{"login-form", func(s, h, p string) (*http.Request, error) {
		body := url.Values{"username": {p}, "password": {"abc123"}}.Encode()
		return form(s+"/login", h, "application/x-www-form-urlencoded", body)
	}},
	{"items-json", func(s, h, p string) (*http.Request, error) {
		nameJSON, _ := json.Marshal(p)
		body := fmt.Sprintf(`{"name":%s,"qty":1,"tags":["new","fast"]}`, nameJSON)
		return form(s+"/api/items", h, "application/json", body)
	}},
}

// attack pairs a built request template with a label for -verbose misses.
type attack struct {
	label string
	make  func(server, host string) (*http.Request, error)
}

func buildAttacks(payloads []string) []attack {
	out := make([]attack, 0, len(payloads)*len(injectors))
	for _, p := range payloads {
		for _, inj := range injectors {
			p, inj := p, inj
			out = append(out, attack{
				label: inj.name + " <= " + p,
				make:  func(s, h string) (*http.Request, error) { return inj.make(s, h, p) },
			})
		}
	}
	return out
}

func get(rawurl, host string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawurl, nil)
	if err != nil {
		return nil, err
	}
	stdHeaders(req, host, "")
	return req, nil
}

func form(rawurl, host, ct, body string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, rawurl, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	stdHeaders(req, host, ct)
	return req, nil
}

func stdHeaders(req *http.Request, host, ct string) {
	req.Host = host
	req.Header.Set("User-Agent", "wafcurs-bench/1.0")
	req.Header.Set("Accept", "*/*")
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
}

// runRequests sends every legit request and counts those whose status
// satisfies accept.
func runRequests(server, host string, reqs []legitReq, accept func(int) bool) int {
	n := 0
	for _, lr := range reqs {
		req, err := lr.build(server, host)
		if err != nil {
			continue
		}
		if code, ok := do(req); ok && accept(code) {
			n++
		}
	}
	return n
}

// runRequestsList sends every attack and counts those whose status satisfies
// accept (here: blocked). Returns count and the labels that slipped through.
func runRequestsList(server, host string, attacks []attack, accept func(int) bool) (int, []string) {
	n := 0
	var missed []string
	for _, a := range attacks {
		req, err := a.make(server, host)
		if err != nil {
			continue
		}
		code, ok := do(req)
		if !ok {
			continue
		}
		if accept(code) {
			n++
		} else {
			missed = append(missed, a.label)
		}
	}
	return n, missed
}

func do(req *http.Request) (int, bool) {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, false
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, true
}

// legitReq is one held-out legitimate request parsed from the TSV legit file.
type legitReq struct {
	method, target, ct, body string
}

func (l legitReq) build(server, host string) (*http.Request, error) {
	var body io.Reader
	if l.body != "" {
		body = strings.NewReader(l.body)
	}
	req, err := http.NewRequestWithContext(context.Background(), l.method, server+l.target, body)
	if err != nil {
		return nil, err
	}
	stdHeaders(req, host, l.ct)
	return req, nil
}

// readLegit parses the TSV legit format produced by `wafcurs-genpcap -format
// lines`: METHOD\tTARGET\tCT\tBODY. For backward compatibility a line with no
// tab is treated as the old space-separated "METHOD URL [BODY]" form.
func readLegit(path string) ([]legitReq, error) {
	lines, err := readLines(path)
	if err != nil {
		return nil, err
	}
	out := make([]legitReq, 0, len(lines))
	for _, line := range lines {
		if strings.Contains(line, "\t") {
			f := strings.SplitN(line, "\t", 4)
			for len(f) < 4 {
				f = append(f, "")
			}
			out = append(out, legitReq{method: f[0], target: f[1], ct: f[2], body: f[3]})
			continue
		}
		f := strings.SplitN(line, " ", 3)
		if len(f) < 2 {
			continue
		}
		lr := legitReq{method: f[0], target: f[1]}
		if len(f) == 3 {
			lr.body = f[2]
			lr.ct = "application/x-www-form-urlencoded"
		}
		out = append(out, lr)
	}
	return out, nil
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}
