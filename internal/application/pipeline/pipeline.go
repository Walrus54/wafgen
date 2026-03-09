package pipeline

import (
	"context"
	"fmt"
	"io"
	"runtime"
	"sync"

	"github.com/walrus/wafcurs/internal/domain/model"
	"github.com/walrus/wafcurs/internal/domain/port"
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
	return p.Exporter.Export(ctx, rules, dst)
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
					if err != nil || rules == nil {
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
