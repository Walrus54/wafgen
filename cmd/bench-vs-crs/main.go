// bench-vs-crs runs the same request corpus through four Coraza
// configurations and reports per-config accept-rate (false positives on
// legitimate traffic) and block-rate (true positives on attack
// payloads). Configurations:
//
//	baseline    — SecRuleEngine On, no rules loaded (pass everything)
//	wafcurs     — wafcurs-generated whitelist only
//	crs         — OWASP Core Rule Set v4 only (Detection→On)
//	both        — wafcurs + CRS layered (whitelist first, CRS as fallback)
//
// Inputs:
//
//	-legit FILE     newline-separated HTTP request lines (method + URL + body)
//	-attack FILE    newline-separated attack payloads to inject into <param>
//	-rules FILE     wafcurs whitelist.conf
//	-inject PARAM   form-encoded parameter to mutate with attack payloads
//	-target URL     the endpoint to POST against when -inject is set
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	corazahttp "github.com/corazawaf/coraza/v3/http"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	var (
		whitelist = flag.String("rules", "", "wafcurs whitelist.conf")
		legitFile = flag.String("legit", "", "file of legit request lines (METHOD URL or METHOD URL BODY)")
		attackF   = flag.String("attack", "", "file of attack payloads, one per line")
		injectIn  = flag.String("inject", "content", "form parameter to inject attack payloads into")
		template  = flag.String("template", "POST /index.php", "request shape for attack injection (METHOD PATH)")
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

	legit, err := readLines(*legitFile)
	if err != nil {
		return fmt.Errorf("read legit: %w", err)
	}
	attacks, err := readLines(*attackF)
	if err != nil {
		return fmt.Errorf("read attack: %w", err)
	}

	fmt.Printf("%-12s  %-15s  %-15s\n", "config", "legit accept", "attack block")
	fmt.Println(strings.Repeat("-", 50))
	for _, cfg := range []string{"baseline", "wafcurs", "crs", "both"} {
		waf, err := buildWAF(cfg, *whitelist)
		if err != nil {
			return fmt.Errorf("build %s: %w", cfg, err)
		}
		backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(200)
		})
		handler := corazahttp.WrapHandler(waf, backend)
		srv := httptest.NewServer(handler)

		legitAccept := runLegit(srv.URL, legit)
		attackBlock, missed := runAttacks(srv.URL, attacks, *injectIn, *template)
		fmt.Printf("%-12s  %5d/%-5d %4.1f%%  %5d/%-5d %4.1f%%\n",
			cfg,
			legitAccept, len(legit), 100*float64(legitAccept)/float64(len(legit)),
			attackBlock, len(attacks), 100*float64(attackBlock)/float64(len(attacks)),
		)
		if *verbose && len(missed) > 0 {
			for _, m := range missed {
				fmt.Printf("    MISSED  %s\n", m)
			}
		}
		srv.Close()
	}
	return nil
}

func buildWAF(mode, whitelist string) (coraza.WAF, error) {
	cfg := coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1048576
SecResponseBodyAccess Off
`)
	whitelistDirectives := ""
	if whitelist != "" {
		data, err := os.ReadFile(whitelist)
		if err != nil {
			return nil, fmt.Errorf("read whitelist: %w", err)
		}
		whitelistDirectives = string(data)
	}
	switch mode {
	case "baseline":
		// no rules
	case "wafcurs":
		cfg = cfg.WithDirectivesFromFile(whitelist)
	case "crs":
		cfg = cfg.WithRootFS(coreruleset.FS).
			WithDirectivesFromFile("@coraza.conf-recommended").
			WithDirectivesFromFile("@crs-setup.conf.example").
			WithDirectivesFromFile("@owasp_crs/*.conf").
			WithDirectives("SecRuleEngine On") // override DetectionOnly default
	case "both":
		// Inline the wafcurs whitelist as directives — WithRootFS swaps
		// the filesystem so a second WithDirectivesFromFile would resolve
		// against the embedded CRS FS, not disk. Inlining sidesteps that.
		cfg = cfg.WithRootFS(coreruleset.FS).
			WithDirectivesFromFile("@coraza.conf-recommended").
			WithDirectivesFromFile("@crs-setup.conf.example").
			WithDirectivesFromFile("@owasp_crs/*.conf").
			WithDirectives(whitelistDirectives).
			WithDirectives("SecRuleEngine On")
	}
	return coraza.NewWAF(cfg)
}

// runLegit sends each line as METHOD URL [BODY] and counts 2xx replies.
func runLegit(server string, lines []string) int {
	accepted := 0
	for _, line := range lines {
		req, err := parseLine(server, line)
		if err != nil {
			continue
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode < 400 {
			accepted++
		}
	}
	return accepted
}

// runAttacks injects each payload into the named form param of the
// given METHOD PATH and counts 4xx replies.
func runAttacks(server string, payloads []string, param, template string) (int, []string) {
	parts := strings.SplitN(template, " ", 2)
	if len(parts) != 2 {
		return 0, nil
	}
	method, path := parts[0], parts[1]
	blocked := 0
	var missed []string
	for _, p := range payloads {
		body := url.Values{
			"action":   {"upload"},
			"filename": {"normalfilename1234567890"},
			"password": {"normalpassword1234567"},
			"username": {"normaluser12"},
			param:      {p},
		}
		req, err := http.NewRequestWithContext(context.Background(), method, server+path,
			strings.NewReader(body.Encode()))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("User-Agent", "python-httpx/0.22.0")
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Accept-Encoding", "gzip, deflate")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode >= 400 {
			blocked++
		} else {
			missed = append(missed, p)
		}
	}
	return blocked, missed
}

func parseLine(server, line string) (*http.Request, error) {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		return nil, fmt.Errorf("malformed: %q", line)
	}
	method, target := parts[0], parts[1]
	var body io.Reader
	if len(parts) == 3 {
		body = strings.NewReader(parts[2])
	}
	req, err := http.NewRequestWithContext(context.Background(), method, server+target, body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("User-Agent", "python-httpx/0.22.0")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	return req, nil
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
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}
