package pcap

import (
	"context"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/tcpassembly"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

// Assemble fans incoming packets into tcpassembly and emits one
// *model.HTTPRequest per fully-parsed HTTP request from any flow. The output
// channel closes after every per-flow goroutine has finished draining.
func (a *Assembler) Assemble(ctx context.Context, in <-chan gopacket.Packet) (<-chan *model.HTTPRequest, error) {
	out := make(chan *model.HTTPRequest, a.BufferSz)
	var streamWG sync.WaitGroup

	factory := &httpStreamFactory{out: out, wg: &streamWG}
	pool := tcpassembly.NewStreamPool(factory)
	assembler := tcpassembly.NewAssembler(pool)

	go func() {
		// Order matters: stop feeding the assembler, flush remaining segments,
		// wait for per-stream goroutines to finish, then close `out`.
		defer close(out)
		defer streamWG.Wait()
		defer assembler.FlushAll()

		ticker := time.NewTicker(a.FlushInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return

			case pkt, ok := <-in:
				if !ok {
					return
				}
				netLayer := pkt.NetworkLayer()
				if netLayer == nil {
					continue
				}
				tcp, ok := pkt.TransportLayer().(*layers.TCP)
				if !ok {
					continue
				}
				ts := pkt.Metadata().Timestamp
				assembler.AssembleWithTimestamp(netLayer.NetworkFlow(), tcp, ts)

			case <-ticker.C:
				assembler.FlushOlderThan(time.Now().Add(-a.FlushAge))
			}
		}
	}()

	return out, nil
}
