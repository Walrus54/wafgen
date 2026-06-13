// wafrec is a recording reverse proxy. It forwards every request to an
// upstream application and writes a faithful pcap of the requests it sees,
// using the same pcapgen envelope the rest of the harness consumes. This lets
// us capture REAL traffic against a real application — a headless-browser
// crawl for the legitimate training/held-out corpus, or a third-party scanner
// (sqlmap / nuclei / ZAP) for the attack corpus — without raw packet-capture
// privileges. The resulting pcap trains wafcurs (cmd/wafcurs -in) and the
// requests are replayable against every comparison config.
//
//	wafrec -target http://localhost:3000 -addr :8081 -pcap legit-train.pcap
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/walrus/wafcurs/internal/testutil/pcapgen"
)

func main() {
	var (
		target = flag.String("target", "http://localhost:3000", "upstream application base URL")
		addr   = flag.String("addr", ":8081", "listen address")
		pcapF  = flag.String("pcap", "capture.pcap", "output pcap path")
		mtu    = flag.Int("mtu", 1400, "per-segment payload cap")
	)
	flag.Parse()

	f, err := os.Create(*pcapF)
	if err != nil {
		log.Fatalf("create pcap: %v", err)
	}
	defer f.Close()
	builder, err := pcapgen.NewBuilder(f, *mtu)
	if err != nil {
		log.Fatalf("pcap builder: %v", err)
	}

	rec := &recorder{
		target:  *target,
		builder: builder,
		client: &http.Client{
			Timeout: 30 * time.Second,
			// Capture each hop the client actually issues, including the
			// redirect targets a scanner follows — don't collapse them.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		srcPort: 1024,
	}

	srv := &http.Server{Addr: *addr, Handler: rec}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = srv.Shutdown(context.Background())
	}()

	log.Printf("wafrec: listen=%s target=%s pcap=%s", *addr, *target, *pcapF)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
	rec.mu.Lock()
	n := rec.count
	rec.mu.Unlock()
	log.Printf("wafrec: recorded %d requests to %s", n, *pcapF)
}

type recorder struct {
	target  string
	builder *pcapgen.Builder
	client  *http.Client

	mu      sync.Mutex
	srcPort uint16
	count   int
}

func (rec *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()

	rec.record(r, body)

	out, err := http.NewRequestWithContext(r.Context(), r.Method, rec.target+r.URL.RequestURI(), bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	for k, vs := range r.Header {
		for _, v := range vs {
			out.Header.Add(k, v)
		}
	}
	out.Host = r.Host

	resp, err := rec.client.Do(out)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// record serialises one request into the pcap. Each request lands in its own
// TCP flow (unique src port), matching how pcapgen frames synthetic traffic
// and how tcpassembly recovers it downstream.
func (rec *recorder) record(r *http.Request, body []byte) {
	raw := rawRequest(r, body)

	rec.mu.Lock()
	defer rec.mu.Unlock()
	rec.srcPort++
	if rec.srcPort < 1024 { // wrapped past 65535
		rec.srcPort = 1024
	}
	err := rec.builder.AddRequest(pcapgen.Request{
		SrcIP:   net.IPv4(10, 0, 0, 1),
		DstIP:   net.IPv4(10, 0, 0, 2),
		SrcPort: rec.srcPort,
		DstPort: 80,
		Raw:     raw,
	})
	if err != nil {
		log.Printf("wafrec: add request: %v", err)
		return
	}
	rec.count++
}

// rawRequest rebuilds the on-wire HTTP/1.1 request bytes. We send the
// origin-form request-line, a synthesised Host header, and Content-Length so
// http.ReadRequest reassembles a complete, well-framed request.
func rawRequest(r *http.Request, body []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", r.Method, r.URL.RequestURI())
	fmt.Fprintf(&b, "Host: %s\r\n", r.Host)
	for k, vs := range r.Header {
		if k == "Host" || k == "Content-Length" {
			continue
		}
		for _, v := range vs {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	b.WriteString("\r\n")
	b.Write(body)
	return b.Bytes()
}
