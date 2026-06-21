// Package integration drives the full wafgen pipeline end-to-end against
// synthetic pcaps assembled in memory. No libpcap involvement — packets are
// generated with gopacket/layers and read back via pcapgo, so these tests
// run on any platform with `go test` alone.
package integration_test

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Walrus54/wafgen/internal/application/coverage"
	"github.com/Walrus54/wafgen/internal/application/pipeline"
	"github.com/Walrus54/wafgen/internal/application/templater"
	"github.com/Walrus54/wafgen/internal/domain/port"
	"github.com/Walrus54/wafgen/internal/infrastructure/exporter"
	"github.com/Walrus54/wafgen/internal/infrastructure/httpparse"
	"github.com/Walrus54/wafgen/internal/infrastructure/inference"
	pcapinfra "github.com/Walrus54/wafgen/internal/infrastructure/pcap"
	"github.com/Walrus54/wafgen/internal/infrastructure/profiler"
	"github.com/Walrus54/wafgen/internal/testutil/pcapgen"
)

// buildPipeline wires every stage against the supplied in-memory pcap bytes
// and writes the resulting SecRule config into dst.
func buildPipeline(in *bytes.Buffer, dst *bytes.Buffer, withTemplater bool, cov *coverage.Runner) *pipeline.Pipeline {
	var tpl port.PathTemplater
	if withTemplater {
		tpl = templater.New()
	}
	p := &pipeline.Pipeline{
		Source:    pcapinfra.NewReaderSource(in),
		Assembler: pcapinfra.NewAssembler(),
		Extractor: httpparse.NewExtractor(),
		Profiler:  profiler.New(),
		Templater: tpl,
		Engine:    inference.New(),
		Exporter:  exporter.New(1000000),
	}
	if cov != nil {
		p.OnParsedRequests = cov.SplitChannel
		p.OnRules = cov.CollectRules
		p.AfterExport = cov.Validate
	}
	return p
}

// flow assigns each AddRequest a unique TCP source port so tcpassembly
// sees one connection per request — keeps streams short and the assembler
// happy without us synthesising full SYN/ACK handshakes.
type flow struct{ next uint16 }

func newFlow() *flow { return &flow{next: 40000} }
func (f *flow) port() uint16 {
	p := f.next
	f.next++
	return p
}

func httpRequest(method, target, host, contentType, body string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, target)
	fmt.Fprintf(&b, "Host: %s\r\n", host)
	if contentType != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", contentType)
	}
	if body != "" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	fmt.Fprintf(&b, "User-Agent: curl/8.0\r\n")
	b.WriteString("\r\n")
	b.WriteString(body)
	return []byte(b.String())
}

func TestPipelineBasic(t *testing.T) {
	var pcapBuf bytes.Buffer
	b, err := pcapgen.NewBuilder(&pcapBuf, 1400)
	if err != nil {
		t.Fatal(err)
	}
	f := newFlow()

	// 10 requests to /users with the same enum-friendly order param
	for i := 0; i < 10; i++ {
		order := "asc"
		if i%2 == 1 {
			order = "desc"
		}
		raw := httpRequest("GET", "/users?order="+order, "api.example.com", "", "")
		if err := b.AddRequest(pcapgen.Request{SrcPort: f.port(), Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}
	// 8 requests to /users/<id> — extractor should normalise to /users/{id}
	for i := 100; i < 108; i++ {
		raw := httpRequest("GET", fmt.Sprintf("/users/%d", i), "api.example.com", "", "")
		if err := b.AddRequest(pcapgen.Request{SrcPort: f.port(), Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}

	var out bytes.Buffer
	p := buildPipeline(&pcapBuf, &out, true, nil)
	if err := p.Run(context.Background(), &out); err != nil {
		t.Fatal(err)
	}

	rules := out.String()
	for _, want := range []string{
		"GET /users",
		"GET /users/{id}",
		"@within asc desc",
		"SecRule REQUEST_METHOD",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("expected %q in whitelist; got:\n%s", want, rules)
		}
	}
}

func TestPipelineJSONContentType(t *testing.T) {
	var pcapBuf bytes.Buffer
	b, _ := pcapgen.NewBuilder(&pcapBuf, 1400)
	f := newFlow()

	for i := 0; i < 12; i++ {
		body := fmt.Sprintf(`{"name":"item-%d","qty":%d}`, i, i+1)
		raw := httpRequest("POST", "/api/items", "api.example.com", "application/json", body)
		if err := b.AddRequest(pcapgen.Request{SrcPort: f.port(), Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}

	var out bytes.Buffer
	p := buildPipeline(&pcapBuf, &out, true, nil)
	if err := p.Run(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	rules := out.String()

	for _, want := range []string{
		"POST /api/items",
		`REQUEST_HEADERS:Content-Type "!@within application/json"`,
		"ctl:requestBodyProcessor=JSON",
		"ARGS:json.name",
		"ARGS:json.qty",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("expected %q in whitelist; got:\n%s", want, rules)
		}
	}
}

func TestPipelineSlugTemplating(t *testing.T) {
	var pcapBuf bytes.Buffer
	b, _ := pcapgen.NewBuilder(&pcapBuf, 1400)
	f := newFlow()

	slugs := []string{"red-widget", "blue-thing", "green-gadget", "yellow-bauble", "purple-rain"}
	for _, slug := range slugs {
		raw := httpRequest("GET", "/products/"+slug, "shop.example.com", "", "")
		if err := b.AddRequest(pcapgen.Request{SrcPort: f.port(), Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}

	var out bytes.Buffer
	p := buildPipeline(&pcapBuf, &out, true, nil)
	if err := p.Run(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	rules := out.String()
	if !strings.Contains(rules, "/products/{slug}") {
		t.Errorf("templater should have merged slugs into /products/{slug}; got:\n%s", rules)
	}
	for _, raw := range slugs {
		if strings.Contains(rules, "/products/"+raw+" =") {
			t.Errorf("raw slug %q should have been folded into template; got:\n%s", raw, rules)
		}
	}
}

func TestPipelineCoverageHoldout(t *testing.T) {
	var pcapBuf bytes.Buffer
	b, _ := pcapgen.NewBuilder(&pcapBuf, 1400)
	f := newFlow()

	for i := 0; i < 100; i++ {
		raw := httpRequest("GET", fmt.Sprintf("/items?page=%d", i%5), "api.example.com", "", "")
		if err := b.AddRequest(pcapgen.Request{SrcPort: f.port(), Raw: raw}); err != nil {
			t.Fatal(err)
		}
	}

	var report bytes.Buffer
	cov := coverage.New(coverage.Config{HoldoutFraction: 0.3, Report: &report})

	var out bytes.Buffer
	p := buildPipeline(&pcapBuf, &out, true, cov)
	if err := p.Run(context.Background(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(report.String(), "wafgen coverage report") {
		t.Errorf("coverage report missing header; got:\n%s", report.String())
	}
	if !strings.Contains(report.String(), "accepted:") {
		t.Errorf("coverage report missing acceptance count; got:\n%s", report.String())
	}
}
