package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/Walrus54/wafgen/internal/application/coverage"
	"github.com/Walrus54/wafgen/internal/application/pipeline"
	"github.com/Walrus54/wafgen/internal/application/sequence"
	"github.com/Walrus54/wafgen/internal/application/templater"
	"github.com/Walrus54/wafgen/internal/domain/model"
	"github.com/Walrus54/wafgen/internal/domain/port"
	"github.com/Walrus54/wafgen/internal/infrastructure/exporter"
	"github.com/Walrus54/wafgen/internal/infrastructure/httpparse"
	"github.com/Walrus54/wafgen/internal/infrastructure/inference"
	"github.com/Walrus54/wafgen/internal/infrastructure/pcap"
	"github.com/Walrus54/wafgen/internal/infrastructure/profiler"
	"github.com/Walrus54/wafgen/internal/logging"
)

func main() {
	if err := run(); err != nil {
		slog.Error("wafgen failed", "err", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		in            = flag.String("in", "", "input pcap file (mutually exclusive with -iface)")
		iface         = flag.String("iface", "", "live capture interface, e.g. eth0 (mutually exclusive with -in); pipeline runs until SIGINT")
		out           = flag.String("out", "whitelist.conf", "output SecRule file")
		bpf           = flag.String("bpf", "tcp", "BPF filter applied to the pcap")
		ruleID        = flag.Int("rule-id", 1000000, "first SecRule id")
		noTemplate    = flag.Bool("no-template", false, "disable path templater stage")
		minTplGroup   = flag.Int("template-min", 3, "minimum sibling profiles to merge into a template")
		holdout       = flag.Float64("coverage-holdout", 0, "fraction of requests reserved for coverage validation (0..0.5)")
		coverageFile  = flag.String("coverage-report", "coverage.txt", "coverage report path (used when -coverage-holdout > 0)")
		reservoirSize = flag.Int("reservoir-size", model.DefaultReservoirSize, "Vitter-R sample cap per parameter")
		maxDistinct   = flag.Int("max-distinct", model.DefaultMaxDistinct, "cap on tracked distinct values before enum disqualification")
		schema        = flag.Bool("schema", true, "emit the structural layer: allowed-parameter-name set + HPP guards")
		schemaMinHits = flag.Uint64("schema-min-hits", 20, "per-endpoint request count below which the closed-world parameter set is suppressed (too little traffic to trust)")
		dist          = flag.Bool("dist", false, "attach a distributional anomaly model (char-class Markov) to permissive free-text fallbacks; enforced by the coverage matcher, not the Coraza export")
		distMargin    = flag.Float64("dist-margin", 0.5, "distributional threshold margin above the training-max score (higher = fewer false positives, lower recall)")
		seqOut        = flag.String("sequence-graph", "", "write a session-aware endpoint transition graph (JSON) to this path; empty disables the stage")
		seqMinCount   = flag.Uint64("sequence-min-count", 2, "drop edges seen fewer than this many times — noise floor for the sequence graph")
		logLevel      = flag.String("log-level", "info", "slog level: debug | info | warn | error")
		logFormat     = flag.String("log-format", "text", "slog format: text | json")
	)
	flag.Parse()
	logging.Setup(*logLevel, *logFormat)
	if *in == "" && *iface == "" {
		flag.Usage()
		return fmt.Errorf("specify either -in or -iface")
	}
	if *in != "" && *iface != "" {
		return fmt.Errorf("-in and -iface are mutually exclusive")
	}

	infEngine := inference.New()
	infEngine.EmitSchema = *schema
	infEngine.SchemaMinHits = *schemaMinHits
	infEngine.EmitDist = *dist
	infEngine.DistMargin = *distMargin
	var engine port.InferenceEngine = infEngine

	// Write to a sibling temp file and rename on success, so a mid-pipeline
	// failure can't leave a truncated whitelist.conf in place of the previous
	// good one.
	tmp, err := os.CreateTemp(filepath.Dir(*out), ".wafgen-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp output: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		tmp.Close()
		if !committed {
			os.Remove(tmpName)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var tpl port.PathTemplater
	if !*noTemplate {
		t := templater.New()
		t.MinGroupSize = *minTplGroup
		tpl = t
	}

	var src port.PacketSource
	if *iface != "" {
		src = pcap.NewLiveSource(*iface, *bpf)
		slog.Info("live capture started", "iface", *iface, "bpf", *bpf)
	} else {
		src = pcap.NewFileSource(*in, *bpf)
	}

	p := &pipeline.Pipeline{
		Source:    src,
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

	// Sequence learner is composable with the coverage hook below — they
	// both wrap the ParsedRequest stream, and the pipeline currently
	// allows only one OnParsedRequests hook, so we chain them manually
	// when both are enabled.
	var seqLearner *sequence.Learner
	if *seqOut != "" {
		seqLearner = sequence.New()
		p.OnParsedRequests = seqLearner.SplitChannel
	}

	// Tap the rule stream to measure the corpus-leak rate: the fraction of
	// value constraints whose regex/enum still admits a canonical attack
	// payload. This is the value-level detection proxy the product otherwise
	// has no runtime number for; it does not alter the emitted whitelist.
	var collected []*model.EndpointRules
	leakTap := func(ctx context.Context, in <-chan *model.EndpointRules) <-chan *model.EndpointRules {
		out := make(chan *model.EndpointRules)
		go func() {
			defer close(out)
			for r := range in {
				collected = append(collected, r)
				select {
				case out <- r:
				case <-ctx.Done():
					return
				}
			}
		}()
		return out
	}
	p.OnRules = leakTap

	if *holdout > 0 {
		reportFile, err := os.Create(*coverageFile)
		if err != nil {
			return fmt.Errorf("create coverage report %q: %w", *coverageFile, err)
		}
		defer reportFile.Close()

		runner := coverage.New(coverage.Config{HoldoutFraction: *holdout, Report: reportFile})
		if seqLearner != nil {
			// Chain: incoming → sequence → coverage → onward.
			seqHook := seqLearner.SplitChannel
			covHook := runner.SplitChannel
			p.OnParsedRequests = func(ctx context.Context, in <-chan *model.ParsedRequest) <-chan *model.ParsedRequest {
				return covHook(ctx, seqHook(ctx, in))
			}
		} else {
			p.OnParsedRequests = runner.SplitChannel
		}
		// Chain: rules → leakTap → coverage collector → exporter.
		p.OnRules = func(ctx context.Context, in <-chan *model.EndpointRules) <-chan *model.EndpointRules {
			return runner.CollectRules(ctx, leakTap(ctx, in))
		}
		p.AfterExport = runner.Validate
	}

	if err := p.Run(ctx, tmp); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("flush output: %w", err)
	}
	if err := os.Rename(tmpName, *out); err != nil {
		return fmt.Errorf("finalise %q: %w", *out, err)
	}
	committed = true

	if rep := inference.MeasureLeak(collected); rep.Checkable > 0 {
		slog.Info("corpus leak rate",
			"leaking_constraints", rep.Leaks,
			"checkable_constraints", rep.Checkable,
			"rate", fmt.Sprintf("%.1f%%", rep.Rate()*100),
			"leaks_with_dist", rep.LeaksWithDist)
	}

	if seqLearner != nil {
		if err := seqLearner.WriteFile(*seqOut, *seqMinCount); err != nil {
			return fmt.Errorf("write sequence graph: %w", err)
		}
	}
	return nil
}
