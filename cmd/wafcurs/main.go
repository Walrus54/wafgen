package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/walrus/wafcurs/internal/application/coverage"
	"github.com/walrus/wafcurs/internal/application/pipeline"
	"github.com/walrus/wafcurs/internal/application/templater"
	"github.com/walrus/wafcurs/internal/domain/model"
	"github.com/walrus/wafcurs/internal/domain/port"
	"github.com/walrus/wafcurs/internal/infrastructure/exporter"
	"github.com/walrus/wafcurs/internal/infrastructure/httpparse"
	"github.com/walrus/wafcurs/internal/infrastructure/inference"
	"github.com/walrus/wafcurs/internal/infrastructure/inference/rpni"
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
		in            = flag.String("in", "", "input pcap file (required)")
		out           = flag.String("out", "whitelist.conf", "output SecRule file")
		bpf           = flag.String("bpf", "tcp", "BPF filter applied to the pcap")
		ruleID        = flag.Int("rule-id", 1000000, "first SecRule id")
		noTemplate    = flag.Bool("no-template", false, "disable path templater stage")
		minTplGroup   = flag.Int("template-min", 3, "minimum sibling profiles to merge into a template")
		holdout       = flag.Float64("coverage-holdout", 0, "fraction of requests reserved for coverage validation (0..0.5)")
		coverageFile  = flag.String("coverage-report", "coverage.txt", "coverage report path (used when -coverage-holdout > 0)")
		reservoirSize = flag.Int("reservoir-size", model.DefaultReservoirSize, "Vitter-R sample cap per parameter")
		maxDistinct   = flag.Int("max-distinct", model.DefaultMaxDistinct, "cap on tracked distinct values before enum disqualification")
		engineName    = flag.String("engine", "lattice", "inference engine: lattice | rpni")
		rpniK         = flag.Int("rpni-k", 2, "k-tails merge depth (only used when -engine=rpni)")
		rpniMaxSample = flag.Int("rpni-max-samples", 256, "per-parameter sample cap fed to RPNI (protects O(n²))")
	)
	flag.Parse()
	if *in == "" {
		flag.Usage()
		return fmt.Errorf("missing -in")
	}

	var engine port.InferenceEngine
	switch *engineName {
	case "lattice":
		engine = inference.New()
	case "rpni":
		engine = &rpni.Engine{K: *rpniK, MaxSamples: *rpniMaxSample}
	default:
		return fmt.Errorf("unknown -engine %q (want: lattice | rpni)", *engineName)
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
		Profiler: profiler.NewWithSampler(model.SamplerConfig{
			ReservoirSize: *reservoirSize,
			MaxDistinct:   *maxDistinct,
		}),
		Templater: tpl,
		Engine:    engine,
		Exporter:  exporter.New(*ruleID),
	}

	if *holdout > 0 {
		reportFile, err := os.Create(*coverageFile)
		if err != nil {
			return fmt.Errorf("create coverage report %q: %w", *coverageFile, err)
		}
		defer reportFile.Close()

		runner := coverage.New(coverage.Config{HoldoutFraction: *holdout, Report: reportFile})
		p.OnParsedRequests = runner.SplitChannel
		p.OnRules = runner.CollectRules
		p.AfterExport = runner.Validate
	}

	return p.Run(ctx, dst)
}
