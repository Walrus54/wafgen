package pipeline

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"runtime"
	"sync"

	"github.com/Walrus54/wafgen/internal/domain/model"
	"github.com/Walrus54/wafgen/internal/domain/port"
)

// Pipeline wires every stage together. Adapters are injected so the
// orchestrator stays ignorant of gopacket, regex engines, or file formats.
type Pipeline struct {
	Source          port.PacketSource
	Assembler       port.StreamAssembler
	Extractor       port.RequestExtractor
	Profiler        port.Profiler
	Templater       port.PathTemplater // optional; nil disables the stage
	Engine          port.InferenceEngine
	Exporter        port.Exporter
	InferenceWorker int

	// Optional hooks let the CLI splice cross-cutting concerns (coverage,
	// metrics, debug taps) into the pipeline without forcing the orchestrator
	// to know about them. Each hook receives a channel and returns one — pass
	// the input through unchanged to disable a hook.
	OnParsedRequests func(context.Context, <-chan *model.ParsedRequest) <-chan *model.ParsedRequest
	OnRules          func(context.Context, <-chan *model.EndpointRules) <-chan *model.EndpointRules
	AfterExport      func(context.Context) error
}

func (p *Pipeline) Run(ctx context.Context, dst io.Writer) error {
	packets, err := p.Source.Packets(ctx)
	if err != nil {
		return fmt.Errorf("source: %w", err)
	}
	requests, err := p.Assembler.Assemble(ctx, packets)
	if err != nil {
		return fmt.Errorf("assemble: %w", err)
	}
	parsed, err := p.Extractor.Extract(ctx, requests)
	if err != nil {
		return fmt.Errorf("extract: %w", err)
	}
	if p.OnParsedRequests != nil {
		parsed = p.OnParsedRequests(ctx, parsed)
	}
	profiles, err := p.Profiler.Profile(ctx, parsed)
	if err != nil {
		return fmt.Errorf("profile: %w", err)
	}

	if p.Templater != nil {
		profiles, err = p.Templater.Template(ctx, profiles)
		if err != nil {
			return fmt.Errorf("template: %w", err)
		}
	}

	rules := p.inferStage(ctx, profiles)
	if p.OnRules != nil {
		rules = p.OnRules(ctx, rules)
	}
	if err := p.Exporter.Export(ctx, rules, dst); err != nil {
		return err
	}
	if p.AfterExport != nil {
		return p.AfterExport(ctx)
	}
	return nil
}

// inferStage fans profiles into N workers so regex synthesis can use every
// core. Output ordering is intentionally unspecified — the exporter sorts
// by EndpointKey before writing to guarantee deterministic output.
func (p *Pipeline) inferStage(ctx context.Context, in <-chan *model.EndpointProfile) <-chan *model.EndpointRules {
	workers := p.InferenceWorker
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	out := make(chan *model.EndpointRules, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case prof, ok := <-in:
					if !ok {
						return
					}
					rules, err := p.Engine.Infer(ctx, prof)
					if err != nil {
						// Surface the failure rather than silently dropping
						// the endpoint from the whitelist — a missing rule
						// is a hole in the WAF that's invisible without this.
						slog.Error("inference failed; endpoint skipped",
							"method", prof.Key.Method,
							"endpoint", prof.Key.Endpoint,
							"hits_lost", prof.Hits,
							"err", err)
						continue
					}
					if rules == nil {
						continue
					}
					select {
					case <-ctx.Done():
						return
					case out <- rules:
					}
				}
			}
		}()
	}
	go func() { wg.Wait(); close(out) }()
	return out
}
