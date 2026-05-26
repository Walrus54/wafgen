package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/walrus/wafcurs/internal/application/coverage"
	"github.com/walrus/wafcurs/internal/application/pipeline"
	"github.com/walrus/wafcurs/internal/application/sequence"
	"github.com/walrus/wafcurs/internal/application/templater"
	"github.com/walrus/wafcurs/internal/domain/model"
	"github.com/walrus/wafcurs/internal/domain/port"
	"github.com/walrus/wafcurs/internal/infrastructure/exporter"
	"github.com/walrus/wafcurs/internal/infrastructure/httpparse"
	"github.com/walrus/wafcurs/internal/infrastructure/inference"
	"github.com/walrus/wafcurs/internal/infrastructure/inference/rpni"
	"github.com/walrus/wafcurs/internal/infrastructure/pcap"
	"github.com/walrus/wafcurs/internal/infrastructure/profiler"
	"github.com/walrus/wafcurs/internal/logging"
)

func main() {
	if err := run(); err != nil {
		slog.Error("wafcurs failed", "err", err)
		os.Exit(1)
	}
}

func readLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		out = append(out, line)
	}
	return out, nil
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
		engineName    = flag.String("engine", "lattice", "inference engine: lattice | rpni")
		rpniK         = flag.Int("rpni-k", 2, "k-tails merge depth (only used when -engine=rpni)")
		rpniMaxSample = flag.Int("rpni-max-samples", 256, "per-parameter sample cap fed to RPNI (protects O(n²))")
		rpniAutoNeg   = flag.Int("rpni-auto-negatives", 0, "synthesise N negative samples per parameter; 0 keeps positive-only k-tails behaviour")
		rpniNegFile   = flag.String("rpni-negatives-file", "", "file with one negative sample per line; appended to AttackCorpus when -rpni-auto-negatives > 0 or used alone otherwise")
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

	var engine port.InferenceEngine
	switch *engineName {
	case "lattice":
		engine = inference.New()
	case "rpni":
		e := &rpni.Engine{K: *rpniK, MaxSamples: *rpniMaxSample, AutoNegatives: *rpniAutoNeg}
		// AttackCorpus is added when EITHER auto-synthesis is on OR a
		// user negatives file is supplied — pure positive-only k-tails is
		// preserved when both knobs are zero.
		if *rpniAutoNeg > 0 || *rpniNegFile != "" {
			e.Negatives = append(e.Negatives, rpni.AttackCorpus...)
		}
		if *rpniNegFile != "" {
			extra, err := readLines(*rpniNegFile)
			if err != nil {
				return fmt.Errorf("read negatives file: %w", err)
			}
			e.Negatives = append(e.Negatives, extra...)
		}
		engine = e
	default:
		return fmt.Errorf("unknown -engine %q (want: lattice | rpni)", *engineName)
	}

	// Write to a sibling temp file and rename on success, so a mid-pipeline
	// failure can't leave a truncated whitelist.conf in place of the previous
	// good one.
	tmp, err := os.CreateTemp(filepath.Dir(*out), ".wafcurs-*.tmp")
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
		p.OnRules = runner.CollectRules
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

	if seqLearner != nil {
		if err := seqLearner.WriteFile(*seqOut, *seqMinCount); err != nil {
			return fmt.Errorf("write sequence graph: %w", err)
		}
	}
	return nil
}
