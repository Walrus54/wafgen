// pcap-dump extracts HTTP requests from a pcap and prints one per line
// in the bench-vs-crs input format: `METHOD PATH[?QUERY] [BODY]`.
// Bodies are URL-decoded form-encoded strings; non-form bodies are
// skipped.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/Walrus54/wafgen/internal/domain/model"
	"github.com/Walrus54/wafgen/internal/infrastructure/httpparse"
	"github.com/Walrus54/wafgen/internal/infrastructure/pcap"
)

func main() {
	in := flag.String("in", "", "pcap file")
	out := flag.String("out", "-", "output path; - for stdout")
	max := flag.Int("max", 0, "limit to first N requests; 0 = no limit")
	flag.Parse()
	if *in == "" {
		log.Fatal("missing -in")
	}
	w := os.Stdout
	if *out != "-" {
		f, err := os.Create(*out)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		w = f
	}
	bw := bufio.NewWriter(w)
	defer bw.Flush()

	ctx := context.Background()
	src := pcap.NewFileSource(*in, "tcp")
	packets, err := src.Packets(ctx)
	if err != nil {
		log.Fatal(err)
	}
	asm := pcap.NewAssembler()
	reqs, err := asm.Assemble(ctx, packets)
	if err != nil {
		log.Fatal(err)
	}

	count := 0
	for req := range reqs {
		if *max > 0 && count >= *max {
			break
		}
		line := formatRequest(req)
		if line == "" {
			continue
		}
		fmt.Fprintln(bw, line)
		count++
	}
	fmt.Fprintf(os.Stderr, "dumped %d requests\n", count)
	_ = httpparse.DefaultHeaderAllowlist
	_ = model.HTTPRequest{}
}

func formatRequest(req *model.HTTPRequest) string {
	if req == nil || req.URL == nil {
		return ""
	}
	method := req.Method
	target := req.URL.RequestURI()
	if len(req.Body) == 0 {
		return method + " " + target
	}
	// Only form-encoded bodies survive the bench tool's request parser.
	ct := strings.ToLower(req.Header.Get("Content-Type"))
	if !strings.HasPrefix(ct, "application/x-www-form-urlencoded") {
		return method + " " + target
	}
	body := strings.TrimSpace(string(req.Body))
	if body == "" {
		return method + " " + target
	}
	return method + " " + target + " " + body
}
