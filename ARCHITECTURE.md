# wafcurs — System Architecture

`wafcurs` synthesizes a Coraza WAF positive-security model (whitelist) from
captured HTTP traffic. The design is offline, deterministic, and streaming:
no LLMs, no full-file buffering, no surprises.

## 1. Pipeline Flow

```
 ┌──────────┐     ┌──────────────┐    ┌────────────┐    ┌──────────┐
 │  PCAP    │ ──► │ TCP Reassembly│──►│  Extractor │──►│ Profiler │
 │  Reader  │ pkt │ (gopacket)    │req│ (params)   │prq│ (agg.)   │
 └──────────┘     └──────────────┘    └────────────┘    └────┬─────┘
                                                              │ profile
                                                              ▼
                                                       ┌──────────────┐
                                                       │ Inference    │
                                                       │ (regex DFA)  │
                                                       └──────┬───────┘
                                                              │ rules
                                                              ▼
                                                       ┌──────────────┐
                                                       │ Exporter     │
                                                       │ (SecRule)    │
                                                       └──────────────┘
```

Each arrow is a buffered Go channel. Stages run concurrently as goroutines;
the slowest stage exerts back-pressure through channel saturation. The whole
pipeline is bounded by channel-buffer × stage-count, so a 50 GB PCAP costs
the same RAM as a 50 MB one.

## 2. Component Boundaries (Clean Architecture)

| Layer            | Responsibility                                                                                    | Knows About            |
| ---------------- | ------------------------------------------------------------------------------------------------- | ---------------------- |
| `domain/model`   | Pure data: HTTPRequest, ParsedRequest, EndpointProfile, Constraint, EndpointRules                 | nothing                |
| `domain/port`    | Interfaces (PacketSource, StreamAssembler, RequestExtractor, Profiler, InferenceEngine, Exporter) | only `model`           |
| `application`    | Pipeline orchestration — wires stages, propagates `ctx`, fans-in/out                              | `port`, `model`        |
| `infrastructure` | Concrete adapters: gopacket, net/http parsing, regex inference, SecRule emitter                   | external libs + `port` |
| `cmd/wafcurs`    | CLI flags, dependency injection, signal handling                                                  | everything             |

Dependencies point inward: `infrastructure` imports `domain`, never the
reverse. Swapping `gopacket` for a hypothetical `libtins` wrapper means
writing one new `port.PacketSource` implementation; nothing else changes.

## 3. Concurrency Model

- **Generator** — `pcap.FileSource.Packets()` reads packets lazily off disk.
- **Reassembly** — `tcpassembly.Assembler` dispatches segments to one
  goroutine per TCP flow. Each goroutine runs `http.ReadRequest` in a loop
  over a `tcpreader.ReaderStream`, emitting `*model.HTTPRequest` values into
  a shared fan-in channel. This is the "one stream → one consumer goroutine"
  pattern recommended by gopacket; it lets parsing of independent flows
  proceed in parallel.
- **Worker pool** — `application.Pipeline` spins N extractor + inference
  workers (default `runtime.GOMAXPROCS`) reading from the request channel.
- **Aggregation** — Profiler holds a single `map[Key]*EndpointProfile`
  guarded by a mutex (or sharded by hash of Method+Path). At input close,
  it drains the map into the rules channel.
- **Shutdown** — every stage selects on `ctx.Done()`. `cmd/wafcurs` installs
  a SIGINT handler that cancels the root context; channels close cleanly via
  defers, no leaks.

## 4. Error Handling

- I/O errors (corrupt PCAP, malformed HTTP) are logged and the offending
  packet/stream is skipped. The pipeline never panics on adversarial input.
- Stage construction errors (missing file, bad permissions) bubble up to
  `main` and exit with non-zero status.
- `tcpassembly.FlushOlderThan` reaps stale half-open flows every 30 s so
  long-running captures don't leak streams.

## 5. Out of Scope (yet)

The inference engine and exporter are stubs in this skeleton — interfaces
are defined, implementations land in subsequent commits. The network
ingestion path is complete and ready to feed them.
