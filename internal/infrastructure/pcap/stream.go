package pcap

import (
	"bufio"
	"errors"
	"io"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/tcpassembly"
	"github.com/google/gopacket/tcpassembly/tcpreader"

	"github.com/Walrus54/wafgen/internal/domain/model"
)

// bodyCap bounds the bytes we read per request body. Large uploads aren't
// useful for whitelist inference and would let a single connection pin
// arbitrary memory.
const bodyCap = 1 << 20 // 1 MiB

// httpStreamFactory implements tcpassembly.StreamFactory. tcpassembly calls
// New() once per TCP flow, so we get exactly one goroutine per connection —
// the canonical gopacket pattern.
type httpStreamFactory struct {
	out chan<- *model.HTTPRequest
	wg  *sync.WaitGroup
}

func (f *httpStreamFactory) New(net, transport gopacket.Flow) tcpassembly.Stream {
	r := tcpreader.NewReaderStream()
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		f.consume(net, transport, &r)
	}()
	return &r
}

func (f *httpStreamFactory) consume(net, transport gopacket.Flow, r *tcpreader.ReaderStream) {
	br := bufio.NewReader(r)
	flowID := net.String() + "|" + transport.String()
	for {
		req, err := http.ReadRequest(br)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return
		}
		if err != nil {
			// Stream is out of HTTP sync; drain so tcpassembly can recycle it.
			tcpreader.DiscardBytesToFirstError(r)
			return
		}

		body, _ := io.ReadAll(io.LimitReader(req.Body, bodyCap))
		_, _ = io.Copy(io.Discard, req.Body) // drain remainder past the cap
		req.Body.Close()

		out := &model.HTTPRequest{
			Method:    req.Method,
			URL:       req.URL,
			Proto:     req.Proto,
			Header:    req.Header,
			Body:      body,
			Host:      req.Host,
			Timestamp: time.Now(), // assembler stamps with packet time upstream
			FlowID:    flowID,
		}
		select {
		case f.out <- out:
		default:
			// Downstream stuck; block rather than drop — back-pressure is the
			// whole point of the pipeline.
			f.out <- out
		}
	}
}

// Assembler drives gopacket's tcpassembly with our HTTP-aware factory.
type Assembler struct {
	FlushInterval time.Duration
	FlushAge      time.Duration
	BufferSz      int
	Logger        *log.Logger
}

func NewAssembler() *Assembler {
	return &Assembler{
		FlushInterval: 30 * time.Second,
		FlushAge:      2 * time.Minute,
		BufferSz:      512,
	}
}
