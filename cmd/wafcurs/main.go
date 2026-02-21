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
	"github.com/walrus/wafcurs/internal/application/templater"
	"github.com/walrus/wafcurs/internal/domain/port"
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
		in          = flag.String("in", "", "input pcap file (required)")
		out         = flag.String("out", "whitelist.conf", "output SecRule file")
		bpf         = flag.String("bpf", "tcp", "BPF filter applied to the pcap")
		ruleID      = flag.Int("rule-id", 1000000, "first SecRule id")
		noTemplate  = flag.Bool("no-template", false, "disable path templater stage")
		minTplGroup = flag.Int("template-min", 3, "minimum sibling profiles to merge into a template")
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

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var tpl port.PathTemplater
	if !*noTemplate {
		t := templater.New()
		t.MinGroupSize = *minTplGroup
		tpl = t
	}

	p := &pipeline.Pipeline{
		Source:    pcap.NewFileSource(*in, *bpf),
		Assembler: pcap.NewAssembler(),
		Extractor: httpparse.NewExtractor(),
		Profiler:  profiler.New(),
		Templater: tpl,
		Engine:    inference.New(),
		Exporter:  exporter.New(*ruleID),
	}
	return p.Run(ctx, dst)
}
