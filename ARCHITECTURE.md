# wafgen — System Architecture

`wafgen` synthesizes a Coraza WAF positive-security model (whitelist) from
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
| `cmd/wafgen`     | CLI flags, dependency injection, signal handling                                                  | everything             |

Dependencies point inward: `infrastructure` imports `domain`, never the
reverse. Swapping `gopacket` for a hypothetical `libtins` wrapper means
writing one new `port.PacketSource` implementation; nothing else changes.

### 2.1 Class diagram (ports, adapters & domain model)

The hexagon: seven `domain/port` interfaces in the centre, concrete
`infrastructure`/`application` adapters realising them on the outside, and the
pure `domain/model` data that flows stage to stage. The layered `Engine` carries
its inference toggles (token-template, schema, Layer C / distributional,
skeleton, exportable distillation) as configuration.

```mermaid
classDiagram
direction LR

class PacketSource {
  <<interface>>
  +Packets(ctx) packets
}
class StreamAssembler {
  <<interface>>
  +Assemble(packets) HTTPRequests
}
class RequestExtractor {
  <<interface>>
  +Extract(requests) ParsedRequests
}
class Profiler {
  <<interface>>
  +Profile(parsed) EndpointProfiles
}
class PathTemplater {
  <<interface>>
  +Template(profiles) EndpointProfiles
}
class InferenceEngine {
  <<interface>>
  +Infer(EndpointProfile) EndpointRules
}
class Exporter {
  <<interface>>
  +Export(rules, writer)
}

class FileSource
class LiveSource
class ReaderSource
class Assembler
class Extractor
class InMemoryProfiler
class Templater
class SecRuleExporter
class Engine {
  +int MaxEnumCardinality
  +int MaxShapes
  +bool EmitSchema
  +bool EmitDist
  +int DistOrder
  +bool EmitSkeleton
  +bool EmitDistRegex
  +Infer(EndpointProfile) EndpointRules
}

FileSource ..|> PacketSource
LiveSource ..|> PacketSource
ReaderSource ..|> PacketSource
Assembler ..|> StreamAssembler
Extractor ..|> RequestExtractor
InMemoryProfiler ..|> Profiler
Templater ..|> PathTemplater
Engine ..|> InferenceEngine
SecRuleExporter ..|> Exporter

class HTTPRequest
class ParsedRequest
class EndpointKey {
  +string Method
  +string Endpoint
}
class ParameterProfile {
  +string Name
  +Values string
  +CharClass ClassUnion
  +map Shapes
  +map Skeletons
}
class EndpointProfile {
  +EndpointKey Key
  +uint64 Hits
  +map Parameters
}
class Constraint {
  +ConstraintKind Kind
  +string Regex
  +Enum string
  +CharMarkov Dist
  +string DistRegex
}
class SchemaRules {
  +map KnownNames
  +ScalarNames ParamKey
}
class EndpointRules {
  +EndpointKey Key
  +Constraints Constraint
  +SchemaRules Schema
}
class CharMarkov

HTTPRequest --> ParsedRequest : Extract
ParsedRequest --> EndpointProfile : Profile
EndpointProfile *-- EndpointKey
EndpointProfile *-- "*" ParameterProfile
EndpointProfile --> EndpointRules : Infer
EndpointRules *-- "*" Constraint
EndpointRules *-- "0..1" SchemaRules
Constraint *-- "0..1" CharMarkov

Engine ..> EndpointProfile : reads
Engine ..> EndpointRules : writes
SecRuleExporter ..> EndpointRules : serialises
```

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
- **Shutdown** — every stage selects on `ctx.Done()`. `cmd/wafgen` installs
  a SIGINT handler that cancels the root context; channels close cleanly via
  defers, no leaks.

## 4. Error Handling

- I/O errors (corrupt PCAP, malformed HTTP) are logged and the offending
  packet/stream is skipped. The pipeline never panics on adversarial input.
- Stage construction errors (missing file, bad permissions) bubble up to
  `main` and exit with non-zero status.
- `tcpassembly.FlushOlderThan` reaps stale half-open flows every 30 s so
  long-running captures don't leak streams.

## 5. Inference — Formal Description

Let `S(e, s, n) = { v₁, v₂, …, v_k }` be the multiset of values observed for
the parameter named `n` (source `s` ∈ {query, form, json, header, cookie})
on endpoint `e` across the training corpus. The inference engine produces
exactly one constraint `c` per such triple — a predicate `c : Σ* → {0, 1}`
expressed in regular-language form so the SecRule exporter can hand it to
Coraza unmodified.

### 5.1 Acceptance ladder

The engine traverses five levels, picking the first whose predicate accepts
every `v ∈ S` and is tighter than the previous one. Let `|distinct(S)|`
denote the count of distinct values and `ℓ(v)` the byte length of `v`.

1. **Enum.** If `|distinct(S)| ≤ K_enum` (default `K_enum = 8`), emit
   `c_enum(x) = [x ∈ distinct(S)]`. This is the strictest predicate the
   engine emits — it accepts a finite literal language.

2. **UUID.** Else, if every `v ∈ S` matches the canonical RFC 4122 layout,
   emit the fixed regex `r_uuid` for that grammar.

3. **Integer.** Else, if `v ∈ {0..9}*` for every `v ∈ S` with `|v| ≥ 1`,
   emit `^\d{ℓ_min, ℓ_max}$` where `ℓ_min = min_{v ∈ S} ℓ(v)` and
   `ℓ_max = max_{v ∈ S} ℓ(v)`.

4. **Typed-token template.** Else, tokenise each `v` into maximal runs of
   one character category (digit / lower / upper / control / non-ASCII)
   plus single-character punctuation literals, and key it by the resulting
   _shape_. If the values span ≤ `K_shapes` (default 4) distinct shapes,
   emit a per-segment regex per shape with `{min,max}` length bounds folded
   over the group (e.g. `^[A-Z]{2}\d{4}$`), alternated across shapes. This
   preserves positional structure — fixed prefixes, separators, fixed-width
   fields — that the class union of level 5 flattens away. The template is
   only emitted from a _complete_ reservoir sample (no eviction), so
   sample-tight per-segment bounds can never reject a held-out value.

5. **Char-class fallback.** Otherwise, build the character-set
   `χ(S) = ⋃_{v ∈ S} ⋃_{c ∈ v} class(c)` over the lattice defined below,
   pick the canonical regex `body(χ)` for it, and emit
   `^body(χ){ℓ_min, ℓ_max}$`.

### 5.2 Character-class lattice

The implementation uses a small finite lattice `L = (C, ⊆)` of character
sets, ordered by set inclusion. The atoms are:

```
{0–9},  {a–f},  {g–z},  {A–F},  {G–Z},
{_},  {-},  {.},  {/},  {+},  {=},  {space},
{printable ASCII \ above},  {C0/C1 control + DEL},  {non-ASCII ≥ 0x80}
```

For an observed character `c ∈ Σ`, `class(c) ∈ L` is the unique atom (or
join of atoms, for the hex digits which belong to both `{a-f}` and
`{0-9}`-as-hex) containing it. The full character set used by the engine
is the **join** `χ(S) = ⋁_{c ∈ ⋃ S} class(c)` — that is, the least upper
bound in `L` of every atom we needed. The control and non-ASCII atoms are
kept disjoint deliberately: a non-ASCII (i18n) field renders `[^\x00-\x7f]`
rather than a blanket `[\s\S]`, so an injection byte (CRLF, NUL) it never
contained stays excluded.

The mapping `body : L → regex` returns the syntactically tightest regex
naming the corresponding element. For example
`χ = {0–9} ∪ {a–f}_as_hex ⇒ body(χ) = [a-f0-9]`,
`χ = {0–9} ∪ {a–z} ∪ {A–Z} ⇒ body(χ) = [a-zA-Z0-9]`,
and so on; the canonical bodies live in
`internal/infrastructure/inference/charclass.go`.

### 5.3 Soundness and strictness

**Soundness (no training value is rejected).** For each level the predicate
trivially accepts every `v ∈ S`:

- Enum: by construction.
- UUID / Integer: the level is only entered if the regex matches all of `S`.
- Template: per-segment `{min,max}` bounds are folded over every member of a
  shape group, so the rendered regex matches each. A match-all belt re-checks
  the compiled regex against `S` and degrades to level 5 on any miss — the
  analogue of a state-merging learner's positive-preservation invariant. The
  bounds are read only from a complete reservoir sample, so eviction cannot
  silently tighten them below a held-out value's true run length.
- Char-class: `χ(S)` is the union of every observed character's class, and
  `ℓ_min, ℓ_max` bracket every observed length, so
  `^body(χ){ℓ_min, ℓ_max}$` accepts `S` by definition.

The unit tests in `template_test.go` re-derive this from outside the engine:
the `mustMatchAll` helper compiles each synthesised regex and verifies it
accepts every training value.

**Strictness within the lattice.** Within `L × ℕ × ℕ`, the predicate
`(χ(S), ℓ_min, ℓ_max)` is the unique least element that still accepts `S`:
any tighter `χ' < χ(S)` would fail to cover at least one observed
character, and any tighter `(ℓ'_min, ℓ'_max)` would reject at least one
observed length. The lattice itself is not the tightest _possible_ model
(see §5.6) — but within the design space we admit, the result is optimal.

### 5.4 Determinism

The engine reads `S` as a slice (preserving insertion order from the
upstream profiler), computes `χ(S)` via commutative-and-associative bit-OR,
and sorts the resulting constraints by `(Source, Name)` before returning
them. The path templater applies a deterministic tie-break on column count
when multiple segment positions admit the same merge size. End-to-end:
identical input PCAP → identical EndpointRules → identical bytes from
the SecRule exporter, across runs and across machines. The
`TestDeterministicAcrossRuns` test exercises this by running `Infer`
repeatedly on the same profile and demanding bit-identical output.

### 5.5 Memory complexity

Per parameter the engine keeps a **Vitter-R reservoir** of at most
`M = ` `-reservoir-size` (default 1024) sampled values, so aggregate memory
is `O(|endpoints| × |params| × M)` — bounded by configuration regardless of
input volume.

Sampling does not weaken soundness, because the statistics the ladder needs
are folded **online over the whole stream**, not read from the sample:
`ℓ_min / ℓ_max`, the class union `χ(S)`, and the all-integer / all-UUID
flags are exact extrema independent of which values the reservoir happened
to retain. Only the two stages that genuinely need the raw values — the
typed-token template and the distributional model — read the sample, and
both are gated on the reservoir being _complete_ (no eviction), degrading to
the stream-exact fallback otherwise. The distinct-value set for enum
detection is likewise tracked exactly up to `-max-distinct`, past which the
parameter is marked overflowed and disqualified from enum.

### 5.6 False positives, false negatives, and the lattice ceiling

A WAF rule that rejects legitimate traffic (FP) is operationally worse
than one that admits malicious traffic (FN) — pages users, generates
churn. The acceptance ladder is therefore conservative on FN at the
boundary: every level prefers a slightly looser predicate to one that
might miss valid input.

Specifically:

- **Enum threshold `K_enum`.** Raising `K_enum` admits more constraint
  candidates as enums (strictest) but increases the chance that a
  legitimate-but-unseen value triggers an FP. Default `K_enum = 8`
  balances the two for typical small-cardinality query fields (`order ∈
{asc, desc}`, `lang ∈ {en, ru, de, fr}`).
- **Length bounds.** Tight extrema (`ℓ_min, ℓ_max`) maximise strictness
  but fail on holdout values longer than anything seen in training. The
  thesis evaluation chapter quantifies this via the `--coverage-holdout`
  metric — 20% of traffic is reserved at random and replayed against the
  synthesised rules; the FP rate is reported per-endpoint.
- **Class-union ceiling.** The class-union fallback (level 5) discards
  positional structure: a value like `AB-1234` collapses to
  `[A-Z0-9-]{7}`, which over-accepts `1234-AB`. The **typed-token
  template** (level 4) raises this ceiling for structured fields by keeping
  per-segment shape and bounds, recovering `^[A-Z]{2}-\d{4}$`. What remains
  beneath the ceiling are genuinely free-text fields (search, comments)
  whose regex is irreducibly permissive; for those the optional
  **distributional layer** (char-class Markov) scores a value's
  class-transition profile and flags injection payloads structurally unlike
  the training register. All stages stay offline, deterministic, and free
  of LLM/oracle dependencies.

### 5.7 Position relative to grammatical inference

Standard regular-language learners trade off in three axes:

| Algorithm        | Input             | Output                 | Memory        | Determinism |
| ---------------- | ----------------- | ---------------------- | ------------- | ----------- |
| RPNI (classical) | S⁺ + S⁻           | minimum DFA            | O(\|S\|²)     | yes         |
| L\*              | membership oracle | minimum DFA            | O(\|Σ\| · n²) | yes         |
| wafgen           | positive samples  | layered regex + Markov | O(M), bounded | yes         |

wafgen is a single streaming path — single-pass, no backtracking, fits
inside the Go channel pipeline, scales to ~10⁵ req/s on commodity hardware
(see `BENCHMARKS.md`). Unlike RPNI it needs no negative samples, and unlike
L\* no membership oracle: it learns only from positive (legitimate) traffic.
The cost of that is generalisation reach — it cannot invent cyclic DFA
structure from positive data alone — which is exactly why the model is
**layered** rather than a single learner: the typed-token template recovers
fixed-format structure, the schema layer constrains the parameter set, and
the distributional layer covers free-text, each sound and deterministic.

The "price of streaming / no oracle" is measured directly with
`-coverage-holdout 0.2`: 20% of traffic is reserved at random and replayed
against the synthesised rules (legitimate by construction, so rejection =
FP). The matcher mirrors all three layers, so the reported per-endpoint FP
rate reflects the structural and distributional guards too, not just
per-value regex. Full discussion in `BENCHMARKS.md`.
