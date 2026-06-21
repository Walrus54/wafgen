// wafeval replays a captured request corpus through every comparison config
// and reports, per config, the legitimate-accept rate and the attack-block
// rate. Unlike the synthetic cmd/bench-vs-crs, the corpora here are pcaps of
// REAL traffic against a real application (see cmd/wafrec): a held-out
// headless-browser crawl for the legit set, and third-party scanner output
// (sqlmap / nuclei / ZAP) for the attack set. Both corpora target the same
// endpoint surface the whitelist was trained on, so the numbers are honest:
//
//   - legit accept  = 1 - false-positive rate, on traffic never seen in
//     training (held-out session of the same crawl).
//   - attack block  = true-positive rate, on payloads authored by external
//     tools, hitting the application's real endpoints.
//
// Every config sees the byte-identical request set, replayed from the pcap, so
// the comparison is deterministic and fair.
//
//	wafeval -rules whitelist.conf -legit holdout.pcap -attack attack.pcap
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"

	corazahttp "github.com/corazawaf/coraza/v3/http"

	"github.com/Walrus54/wafgen/internal/domain/model"
	"github.com/Walrus54/wafgen/internal/infrastructure/corazaconf"
	"github.com/Walrus54/wafgen/internal/infrastructure/pcap"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	var (
		whitelist  = flag.String("rules", "", "wafgen whitelist.conf (trained on the matching pcap)")
		legitPcap  = flag.String("legit", "", "held-out legit traffic pcap")
		attackPcap = flag.String("attack", "", "attack traffic pcap (third-party scanner capture)")
		bpf        = flag.String("bpf", "tcp", "BPF filter applied to both pcaps")
		host       = flag.String("host", "", "override Host header (empty keeps the captured one)")
		skipPaths  = flag.String("skip-paths", "", "drop requests whose URL path matches this regex from BOTH corpora (e.g. static assets) so the rates isolate API behaviour")
	)
	flag.Parse()
	if *whitelist == "" {
		return fmt.Errorf("missing -rules")
	}

	var skip *regexp.Regexp
	if *skipPaths != "" {
		var err error
		if skip, err = regexp.Compile(*skipPaths); err != nil {
			return fmt.Errorf("skip-paths: %w", err)
		}
	}

	var legit, attack []*model.HTTPRequest
	var err error
	if *legitPcap != "" {
		if legit, err = loadPcap(*legitPcap, *bpf); err != nil {
			return fmt.Errorf("load legit: %w", err)
		}
		legit = filterPaths(legit, skip)
	}
	if *attackPcap != "" {
		if attack, err = loadPcap(*attackPcap, *bpf); err != nil {
			return fmt.Errorf("load attack: %w", err)
		}
		attack = filterPaths(attack, skip)
	}

	fmt.Printf("legit (held-out): %d requests   attack: %d requests\n\n", len(legit), len(attack))
	fmt.Printf("%-10s  %-20s  %-20s\n", "config", "legit accept", "attack block")
	fmt.Println(strings.Repeat("-", 56))

	for _, cfg := range corazaconf.Configs {
		waf, err := corazaconf.Build(cfg, *whitelist)
		if err != nil {
			return fmt.Errorf("build %s: %w", cfg, err)
		}
		backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
		})
		srv := httptest.NewServer(corazahttp.WrapHandler(waf, backend))

		accepted := replay(srv.URL, *host, legit, func(c int) bool { return c < 400 })
		blocked := replay(srv.URL, *host, attack, func(c int) bool { return c >= 400 })
		srv.Close()

		fmt.Printf("%-10s  %5d/%-5d %6.1f%%      %5d/%-5d %6.1f%%\n",
			cfg,
			accepted, len(legit), pct(accepted, len(legit)),
			blocked, len(attack), pct(blocked, len(attack)),
		)
	}
	return nil
}

// loadPcap reassembles every HTTP request from a pcap into memory using the
// same gopacket/tcpassembly path the trainer uses, so replay sees exactly what
// the profiler saw.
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

func replay(server, hostOverride string, reqs []*model.HTTPRequest, hit func(int) bool) int {
	n := 0
	for _, r := range reqs {
		var body io.Reader
		if len(r.Body) > 0 {
			body = strings.NewReader(string(r.Body))
		}
		req, err := http.NewRequest(r.Method, server+r.URL.RequestURI(), body)
		if err != nil {
			continue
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
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if hit(resp.StatusCode) {
			n++
		}
	}
	return n
}

// filterPaths drops requests whose URL path matches skip. nil skip is a no-op.
// Applied identically to both corpora so the comparison stays apples-to-apples.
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

func pct(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return 100 * float64(n) / float64(total)
}
