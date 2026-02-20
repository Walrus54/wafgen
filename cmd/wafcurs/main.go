package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/walrus/wafcurs/internal/application/pipeline"
	"github.com/walrus/wafcurs/internal/infrastructure/exporter"
	"github.com/walrus/wafcurs/internal/infrastructure/httpparse"
	"github.com/walrus/wafcurs/internal/infrastructure/inference"
	"github.com/walrus/wafcurs/internal/infrastructure/pcap"
	"github.com/walrus/wafcurs/internal/infrastructure/profiler"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	var (
		in     = flag.String("in", "", "input pcap file (required)")
		out    = flag.String("out", "whitelist.conf", "output SecRule file")
		bpf    = flag.String("bpf", "tcp", "BPF filter applied to the pcap")
		ruleID = flag.Int("rule-id", 1000000, "first SecRule id")
	)
	flag.Parse()
	if *in == "" {
		flag.Usage()
		return fmt.Errorf("missing -in")
	}

	dst, err := os.Create(*out)
	if err != nil {
		return fmt.Errorf("create %q: %w", *out, err)
	}
	defer dst.Close()

	// Cancel the whole pipeline on SIGINT/SIGTERM so partial output is still
	// flushed by the exporter's deferred Flush.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	p := &pipeline.Pipeline{
		Source:    pcap.NewFileSource(*in, *bpf),
		Assembler: pcap.NewAssembler(),
		Extractor: httpparse.NewExtractor(),
		Profiler:  profiler.New(),
		Engine:    inference.New(),
		Exporter:  exporter.New(*ruleID),
	}
	return p.Run(ctx, dst)
}
