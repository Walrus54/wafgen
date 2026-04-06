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

## 5. Inference — Formal Description

Let `S(e, s, n) = { v₁, v₂, …, v_k }` be the multiset of values observed for
the parameter named `n` (source `s` ∈ {query, form, json, header, cookie})
on endpoint `e` across the training corpus. The inference engine produces
exactly one constraint `c` per such triple — a predicate `c : Σ* → {0, 1}`
expressed in regular-language form so the SecRule exporter can hand it to
Coraza unmodified.

### 5.1 Acceptance ladder

The engine traverses four levels, picking the first whose predicate accepts
every `v ∈ S` and is tighter than the previous one. Let `|distinct(S)|`
denote the count of distinct values and `ℓ(v)` the byte length of `v`.

1. **Enum.** If `|distinct(S)| ≤ K_enum` (default `K_enum = 8`), emit
   `c_enum(x) = [x ∈ distinct(S)]`. This is the strictest predicate
   expressible in our lattice — it accepts a finite literal language.

2. **UUID.** Else, if every `v ∈ S` matches the canonical RFC 4122 layout,
   emit the fixed regex `r_uuid` for that grammar.

3. **Integer.** Else, if `v ∈ {0..9}*` for every `v ∈ S` with `|v| ≥ 1`,
   emit `^\d{ℓ_min, ℓ_max}$` where `ℓ_min = min_{v ∈ S} ℓ(v)` and
   `ℓ_max = max_{v ∈ S} ℓ(v)`.

4. **Char-class.** Otherwise, build the character-set
   `χ(S) = ⋃_{v ∈ S} ⋃_{c ∈ v} class(c)` over the lattice defined below,
   pick the canonical regex `body(χ)` for it, and emit
   `^body(χ){ℓ_min, ℓ_max}$`.

### 5.2 Character-class lattice

The implementation uses a small finite lattice `L = (C, ⊆)` of character
sets, ordered by set inclusion. The atoms are:

```
{0–9},  {a–f},  {g–z},  {A–F},  {G–Z},
{_},  {-},  {.},  {/},  {+},  {=},  {space},  {printable ASCII \ above}
```

For an observed character `c ∈ Σ`, `class(c) ∈ L` is the unique atom (or
join of atoms, for the hex digits which belong to both `{a-f}` and
`{0-9}`-as-hex) containing it. The full character set used by the engine
is the **join** `χ(S) = ⋁_{c ∈ ⋃ S} class(c)` — that is, the least upper
bound in `L` of every atom we needed.

The mapping `body : L → regex` returns the syntactically tightest regex
naming the corresponding element. For example
`χ = {0–9} ∪ {a–f}_as_hex ⇒ body(χ) = [a-f0-9]`,
`χ = {0–9} ∪ {a–z} ∪ {A–Z} ⇒ body(χ) = [a-zA-Z0-9]`,
and so on. There are 21 canonical bodies in the current implementation
(`internal/infrastructure/inference/charclass.go`).

### 5.3 Soundness and strictness

**Soundness (no training value is rejected).** For each level the predicate
trivially accepts every `v ∈ S`:

- Enum: by construction.
- UUID / Integer: the level is only entered if the regex matches all of `S`.
- Char-class: `χ(S)` is the union of every observed character's class, and
  `ℓ_min, ℓ_max` bracket every observed length, so
  `^body(χ){ℓ_min, ℓ_max}$` accepts `S` by definition.

The unit test `TestEngineInfer/*` re-derives this from outside the engine:
each synthesised regex is compiled and verified to accept every training
value (`engine_test.go`).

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
`TestEngineInferDeterministic` test exercises this by running `Infer`
twice on the same profile and demanding bit-identical output.

### 5.5 Memory complexity

Per parameter the engine currently keeps every observed value:
`|ParameterProfile.Values| = |S|`. Aggregate memory is therefore
`O(Σ_{(e, s, n)} |S(e, s, n)|)`, i.e. linear in the training-corpus size.

This is the dominant memory consumer at scale — `BENCHMARKS.md` shows
~4 KiB per training request at 200 K requests. A reservoir sampler that
caps `|S|` at `M` (say 1024) per `(e, s, n)` would yield
`O(|endpoints| × |params| × M)` — bounded by configuration regardless of
input volume — at the cost of weakening the `ℓ_min / ℓ_max` bounds to
_approximate_ extrema. Implementation is straightforward (Vitter R) but
deferred for the thesis evaluation chapter to quantify the accuracy hit.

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
- **Lattice ceiling.** Some legitimate languages — e.g. base64 with
  variable padding, ISO-8601 timestamps, JWTs — are _regular_ but their
  natural regex lies outside `L`. The lattice engine falls back to
  printable ASCII for these, which over-accepts. The alt-engine
  `infrastructure/inference/rpni` closes this gap via positive-only
  state merging (PTA + k-tails) and ships behind `-engine=rpni`; both
  engines remain offline, deterministic, and free of LLM/oracle
  dependencies. Lattice stays the default because RPNI without an oracle
  cannot distinguish "cyclic structure worth merging" from "heterogeneous
  literals" and over-fits on the latter — quantified in §5.7.

### 5.7 Position relative to grammatical inference

Standard regular-language learners trade off in three axes:

| Algorithm        | Input             | Output               | Memory            | Determinism |
| ---------------- | ----------------- | -------------------- | ----------------- | ----------- |
| RPNI (classical) | S⁺ + S⁻           | minimum DFA          | O(\|S\|²)         | yes         |
| L\*              | membership oracle | minimum DFA          | O(\|Σ\| · n²)     | yes         |
| wafcurs lattice  | positive samples  | regex in `L × ℕ × ℕ` | O(\|S\|), tunable | yes         |
| wafcurs rpni     | positive samples  | DFA → regex          | O(\|S\|²), capped | yes         |

The lattice engine is the default streaming path — single-pass, no
backtracking, fits inside the Go channel pipeline, scales to 107 K req/s
on commodity hardware (see `BENCHMARKS.md`). The rpni engine is the
opt-in DFA-learning path: positive-only k-tails (no negative samples
needed) capped at `-rpni-max-samples` per parameter so the per-parameter
cost stays bounded regardless of corpus size.

The "price of streaming / no oracle" is measured directly by running
both engines on the same pcap with `-coverage-holdout 0.2`:
`scripts/bench-engines.sh` reports per-engine accept-rate on the held-out
fraction (legitimate traffic by construction, so rejection = FP). On the
reference 10K-request corpus the lattice engine accepts 54.95% of
holdout vs RPNI's 42.23% — the gap is driven by parameters with
literal-heavy heterogeneous values (e.g. `item-<id>`) where RPNI lacks
the cyclic structure k-tails needs to generalise. Full discussion in
`BENCHMARKS.md` § "Lattice vs RPNI on the same corpus".
