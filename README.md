# wafcurs

`wafcurs` is a CLI tool that synthesises a **positive security model**
(whitelist) for the [Coraza WAF](https://coraza.io) from captured HTTP
traffic. Feed it a `.pcap` of clean traffic behind your reverse proxy and it
emits a `whitelist.conf` containing strict per-endpoint `SecRule` directives.

The pipeline is **offline, deterministic, and streaming**: identical input
PCAPs produce byte-identical output across runs, there are no LLMs in the
loop, and a 50 GB capture uses the same RAM as a 50 MB one.

## What's implemented

### Network ingestion

- `gopacket` packet source with lazy decode + no-copy buffer sharing
- TCP reassembly via `tcpassembly`, one consumer goroutine per flow
- Bounded per-stream HTTP body read (1 MiB cap) — adversarial uploads can't
  pin memory
- Periodic `FlushOlderThan` reaps half-open flows on long captures
- Optional BPF filter (`--bpf`) applied at the libpcap level

### Request extraction

- Query parameters from `URL.RawQuery`
- Form bodies (`application/x-www-form-urlencoded`)
- Recursive JSON flattening with Coraza-style paths (`user.email`,
  `tags[*]`)
- Headers — configurable allowlist (User-Agent, Accept, Accept-Language,
  Accept-Encoding, Content-Type, Authorization, Referer, Origin) plus every
  `X-*` header
- Cookies via `http.Request.Cookies()` → one parameter per cookie
- Canonical Content-Type (strips `; charset=…`, lowercased)
- Streaming path normalisation: `/users/123 → /users/{id}`,
  `/items/<uuid>/edit → /items/{uuid}/edit`

### Endpoint profiling

- Aggregation by `(Method, Endpoint)` with bounded memory (bucket count =
  number of distinct routes, not traffic volume)
- Per-parameter value collection, presence tracking (`Optional` flag)
- Per-endpoint Content-Type frequency map
- Hit count per endpoint

### Path templating (post-aggregation)

After profiling, a second stage detects parameters that the streaming
normaliser missed:

- `{uuid}` — canonical UUID pattern
- `{id}` — pure digits
- `{hash}` — uniform-length hex
- `{slug}` — lowercase alnum + dashes (`red-widget`)
- `{key}` — generic `[A-Za-z0-9_-]+` when nothing tighter fits

The templater groups profiles by `(Method, SegmentCount)`, greedily picks the
segment column with the highest mergeable cardinality, and folds matching
profiles together. Disable with `--no-template`; tune aggressiveness with
`--template-min`.

### Inference engine

Deterministic constraint synthesis with the following decision order:

1. **Enum** — ≤8 distinct values → `@within asc desc admin`
2. **UUID** — canonical UUID pattern → strict UUID regex
3. **Integer** — pure digits → `^\d{minLen,maxLen}$`
4. **Generic char-class** — union of observed character categories
   (`[a-f0-9]`, `[a-zA-Z0-9_-]`, …) anchored with length bounds

All output is sorted by `(Source, Name)` so identical profiles produce
identical rules across runs.

### SecRule exporter

Per endpoint, emits:

- Method guard — `SecRule REQUEST_METHOD "!@streq GET" …`
- Content-Type guard — `SecRule REQUEST_HEADERS:Content-Type "!@within …"`
  in phase 1 (rejects before body parsing)
- Per-parameter `!@rx` or `!@within` rules with correct targets:
  - `ARGS:foo` for query / form / JSON
  - `REQUEST_HEADERS:User-Agent` for headers
  - `REQUEST_COOKIES:session` for cookies

Output is sorted by `(Endpoint, Method)`, sequential rule IDs starting from
`--rule-id` (default `1000000`). Single-quoted message strings are escaped.

### Coverage validation

When `--coverage-holdout` is non-zero, a deterministic FNV-1a hash assigns
each request to either the training set (default 80%) or a holdout buffer
(20%). After the whitelist is written, the runner:

1. Compiles every `EndpointRules` into in-memory matchers
   (template paths become `^/users/[^/]+/posts$` regexes, enums become hash
   sets, regex constraints get `regexp.Compile`d)
2. Replays the holdout buffer through the matchers
3. Writes a per-endpoint report to `--coverage-report`: pass / fail counts
   plus the dominant failure cause (unknown route, content-type miss, regex
   miss, missing required field, unknown parameter)

Useful for thesis evaluation — measures how strict the synthesised rules
are against unseen-but-legitimate traffic from the same pcap.

## Build

```
sudo apt install libpcap-dev    # gopacket/pcap is a cgo wrapper
go build ./cmd/wafcurs
```

Tested on Go 1.22+, Linux. Other platforms should work as long as `libpcap`
headers are available.

## Usage

```
./wafcurs -in capture.pcap -out whitelist.conf

# with templating tuned for sparse traffic and 20% coverage holdout
./wafcurs -in capture.pcap \
          -out whitelist.conf \
          -template-min 5 \
          -coverage-holdout 0.2 \
          -coverage-report coverage.txt
```

### Flags

| Flag                | Default          | Purpose                                                  |
| ------------------- | ---------------- | -------------------------------------------------------- |
| `-in`               | (required)       | input pcap / pcapng file                                 |
| `-out`              | `whitelist.conf` | SecRule output path                                      |
| `-bpf`              | `tcp`            | BPF filter applied at libpcap level                      |
| `-rule-id`          | `1000000`        | first SecRule id; subsequent rules increment             |
| `-no-template`      | `false`          | disable the path templater stage                         |
| `-template-min`     | `3`              | minimum sibling profiles to merge into a template        |
| `-coverage-holdout` | `0`              | fraction (0..0.5) of requests held out for validation    |
| `-coverage-report`  | `coverage.txt`   | coverage report path (used when `-coverage-holdout > 0`) |

## Project layout

```
cmd/wafcurs/                 CLI entrypoint, flag parsing, DI wiring
internal/
  domain/
    model/                   pure data: HTTPRequest, EndpointProfile, …
    port/                    interfaces — the only thing infrastructure
                             may depend on inward
  application/
    pipeline/                stage orchestrator with optional hooks
    templater/               post-aggregation path templating
    coverage/                holdout split + offline matcher + report
  infrastructure/
    pcap/                    gopacket FileSource + tcpassembly driver
    httpparse/               request → ParsedRequest with headers/cookies
    profiler/                in-memory bucket-by-EndpointKey
    inference/               deterministic constraint synthesis
    exporter/                Coraza SecRule emitter
ARCHITECTURE.md              pipeline diagram + Clean-Architecture layers
```

See `ARCHITECTURE.md` for the data-flow diagram, concurrency model, and
error-handling contract.

## Tests

```
go test ./...
```

18 tests across 11 packages cover the inference engine (enum / digit / UUID
/ hex / alphanumeric paths + determinism), the path templater (slug / hash
merges + MinGroupSize threshold), header & cookie extraction, JSON
flattening with the `[*]` array convention, canonical content-type
normalisation, coverage matcher compilation (template paths, enums,
content-types), and an end-to-end coverage runner smoke test.

## Status

Production-grade for the network → SecRule path. The inference engine is
deterministic and well-tested but uses a simple union-of-char-classes
approach; the planned DFA-based regex generalisation (Angluin-style L\*
or RPNI) is future work for the thesis evaluation chapter.

## License

Thesis project. Not yet licensed for redistribution.
