# Benchmarks

All numbers below are baselines measured on the development machine after the
`a6cb92f` commit. Re-running on a different host obviously moves the
absolute values; the goal here is to fix a reference point for the thesis
evaluation chapter and to surface the scaling behaviour of each stage.

## Harness

```
REQUESTS=200000 ./scripts/bench.sh
```

`scripts/bench.sh` builds `wafcurs` and `wafcurs-genpcap`, generates a
deterministic pcap under `bench/` if one isn't already cached, then runs
`wafcurs` end-to-end (including 20% coverage holdout) with `/usr/bin/time -v`.
Install [`hyperfine`](https://github.com/sharkdp/hyperfine) for warmup +
multi-run statistics; the script falls back to a single timed run otherwise.

## Test host

```
CPU:    AMD Ryzen 7 (8 cores / 16 threads, 3.6 GHz baseline)
RAM:    32 GB
Disk:   NVMe SSD
OS:     Linux 6.17 (Ubuntu 24.04)
Go:     1.22
libpcap: 1.10.4
```

## Synthetic-pcap properties

`cmd/wafcurs-genpcap` mixes eight endpoint templates with realistic-looking
parameters: enum query strings, numeric / UUID / slug path segments, JSON
bodies with nested arrays, form-encoded login, plus a couple of static
routes. Average request size is **~165 bytes** of HTTP payload (so a
50 000-request pcap weighs ~8.5 MiB on disk).

## Results

### End-to-end wall time (no warmup, single run)

| Requests | PCAP size | Wall time |    Throughput | Peak RSS |
| -------: | --------: | --------: | ------------: | -------: |
|   10 000 |   1.8 MiB |    0.32 s |  31 250 req/s |  165 MiB |
|   50 000 |   8.9 MiB |    0.91 s |  54 945 req/s |  427 MiB |
|  200 000 |  35.8 MiB |    1.86 s | 107 526 req/s |  806 MiB |

Roughly linear in both time and memory once the runtime has warmed up.
CPU utilisation sits at **~3×** (300 %) — the tcpassembly per-flow
goroutines plus the extractor workers saturate three cores even on this
synthetic workload, where each request lives in its own short TCP flow.

### With vs. without `--coverage-holdout 0.2`

| Configuration        | Wall time | Peak RSS |
| -------------------- | --------: | -------: |
| No holdout           |    0.96 s |  437 MiB |
| Holdout 0.2 + report |    0.91 s |  434 MiB |

Coverage is essentially free at this scale: the splitter is a single FNV-1a
hash per request, and the holdout buffer + rules tee live in the same
order-of-magnitude as the profiler's own state.

## Where the memory goes

At 200 K requests the working set is ~820 MiB ≈ 4 KiB per training
request. The first hypothesis was that `ParameterProfile.Values` (an
unbounded `[]string` per parameter) dominated. After landing a Vitter-R
reservoir sampler that caps each parameter's sample set at
`--reservoir-size` (default 1024), RSS barely moved:

| `--reservoir-size` | Peak RSS @ 200 K req |
| -----------------: | -------------------: |
|                 32 |              817 MiB |
|     1024 (default) |              818 MiB |
|               8192 |              821 MiB |

So the reservoir is not on the hot path for _this_ workload. The real
consumer is **tcpassembly per-flow state**: each request in the synthetic
pcap lives in its own TCP flow (unique source port), so the assembler
creates ~200 K stream entries each carrying their own ring buffer + state
machine. Real-world traffic with HTTP keep-alive would have one or two
orders of magnitude fewer flows — the same 200 K-request workload would
likely run in ~50 MiB instead.

The reservoir cap is still load-bearing for a different reason: when a
single parameter actually has high cardinality (user IDs, session tokens,
URL paths in a redirect target), the bounded sample keeps the inference
stage's work proportional to the reservoir size rather than the corpus.
The unit tests under `internal/domain/model/profile_test.go` assert the
cap holds for 10 K consecutive Observes.

## What scales sub-linearly

- Path templater — O(endpoint² × segment_count), independent of request
  count. Hidden behind the linear ingestion cost until ~10 K distinct
  endpoints, when the per-pass quadratic catches up.
- Coverage validation — O(holdout × endpoints) with compiled regexes, all
  in memory after the pipeline drains. Negligible compared with ingestion.
- SecRule emission — O(endpoints × constraints) with sort, again
  effectively free.

## What does NOT scale

- `EndpointProfile.Parameters[].Values` — see above; this is the dominant
  memory consumer and the one the thesis evaluation chapter should attack.

## Lattice vs RPNI on the same corpus

`scripts/bench-engines.sh` reuses the synthetic pcap and runs both inference
engines back-to-back with `--coverage-holdout 0.2`. The holdout fraction is
legitimate traffic by construction, so the rejection rate on it is a direct
false-positive proxy.

### Scale sweep (10K / 50K / 200K)

| Corpus | Engine  | Wall time | Accept | Rules | Whitelist size |
| -----: | ------- | --------: | -----: | ----: | -------------: |
|    10K | lattice |    0.30 s | 54.95% |    25 |        4 223 B |
|    10K | rpni    |    0.39 s | 42.23% |    25 |       11 139 B |
|    50K | lattice |    1.00 s | 54.58% |    25 |        4 223 B |
|    50K | rpni    |    1.00 s | 41.89% |    25 |       11 289 B |
|   200K | lattice |    1.85 s | 54.39% |    25 |        4 223 B |
|   200K | rpni    |    1.88 s | 42.28% |    25 |       11 275 B |

Three things to read out of this table:

1. **The accept-rate gap is structural, not statistical.** It stays at
   ~12 percentage points across a 20× scale-up of training data, well
   outside any sampling noise. RPNI doesn't catch up with more samples.
2. **Both engines plateau on whitelist size.** Lattice produces the same
   4 223-byte file at every scale because all char-class atoms are
   already saturated by 10K requests; RPNI plateaus at ~11 KiB because
   the reservoir cap (default 256 samples per parameter) decouples its
   workload from corpus size.
3. **RPNI's wall-time stays within 2% of the lattice engine.** Same
   reservoir cap reason: O(\|S\|²) state merging is bounded by 256²,
   not by the corpus.

### Where the gap comes from

The accept-rate ceiling (~55%) is set by parameters that the engine never
sees enough variation for — e.g. `POST /login` form values and `GET /{key}`
query strings only appear with one or two distinct values in the training
half, so both engines reject everything else.

Where the engines diverge is `POST /api/items`: training values for
`json:name` are `item-<id>` with random integer suffixes. The lattice
engine collapses them to `^[a-z\-0-9]{6,9}$` and accepts ~99% of the
holdout. RPNI's k-tails treats each suffix digit as a distinct literal
branch (no cyclic structure to merge through), produces a ~6 KiB
disjunction of literal `item-1408|item-2584|...`, and rejects holdouts
whose ids fell outside the training half. The per-endpoint breakdown in
the script output makes this concrete: lattice accepts every
`POST /api/items` holdout, RPNI accepts under 3%.

This is the **price of state merging without an oracle**: RPNI is provably
sound (all training samples accepted) and tighter than the lattice on
parameters with genuine repeating structure, but on heterogeneous string
parameters with no cycle the merge process degenerates into PTA literal
enumeration. The thesis evaluation chapter quotes this gap as the
quantitative motivation for keeping the lattice engine as default.

## RPNI with synthesised negatives

`-rpni-auto-negatives N` switches the engine from positive-only k-tails
to classical Oncina-García RPNI: every candidate merge is vetted against
a negative-sample set (per-parameter mutations of the positives plus
`rpni.AttackCorpus` — XSS / SQLi / traversal / cmdi / template / SSRF /
log4shell shapes). Merges that would accept any negative are rolled back.

The contract is preserved on the positive side: training values STILL
get accepted, the engine still consumes only the pcap, no external
oracle. Negatives are synthesised deterministically from the positives
themselves (`SynthesiseNegatives`) plus a small static attack-class
table — both reproducible, both offline.

Measured against the catchbox AD CTF service (real traffic, 1803-packet
pcap, 18 canonical attack payloads injected into the `content` form
field):

| Engine                | Rules | Whitelist size | Accept holdout | Block attacks |
| --------------------- | ----: | -------------: | -------------: | ------------: |
| lattice (default)     |    29 |        5 052 B |        100.00% |     **18/18** |
| rpni (positive-only)  |    29 |        5 004 B |        100.00% |          1/18 |
| rpni + auto-negatives |    29 |        9 577 B |         98.68% |     **18/18** |

Three readings:

1. **Positive-only RPNI is operationally useless on real data.**
   Heterogeneous string parameters trigger the early-out fallback to
   `^[\x20-\x7e]*$`, which accepts virtually any printable input. The
   1/18 block is from one payload exceeding the length cap.
2. **Adding 16 synthesised negatives per parameter recovers full
   attack discrimination.** RPNI-with-negatives matches the lattice
   engine on block-rate without any external attack corpus required —
   the universal `AttackCorpus` plus per-parameter mutations are enough.
3. **The cost is ~2× whitelist size and ~1.3 p.p. accept-rate.** The
   tighter regexes catch one borderline holdout value that the
   permissive lattice accepts. For a positive-security model that's
   an acceptable trade — every accepted holdout is a guaranteed
   attack surface that future legitimate values must fit through.

CLI:

```
wafcurs -in legit.pcap -engine rpni \
        -rpni-auto-negatives 16 \
        [-rpni-negatives-file extra-negatives.txt] \
        -out whitelist.conf
```

`AttackCorpus` is the static seed; the per-parameter mutations are
synthesised from each parameter's own positive sample (insert special
char, prepend traversal, append script suffix, lengthen aggressively).
The `-rpni-negatives-file` flag appends user-supplied negatives one per
line for domain-specific tightening.

## wafcurs vs OWASP Core Rule Set v4

`cmd/bench-vs-crs` replays the same traffic against four Coraza
configurations: pass-through baseline, wafcurs whitelist only, the
OWASP Core Rule Set v4 only (industry-standard negative ruleset), and
the two layered together. Legit corpus = 420 HTTP requests extracted
from the catchbox checker pcap; attack corpus = 27 canonical bypass
payloads from `test/adversarial/` injected into the `content` form
parameter of `POST /index.php`.

```
config        legit accept     attack block
--------------------------------------------------
baseline        420/420  100.0%      0/27     0.0%
wafcurs         420/420  100.0%     27/27   100.0%
crs             420/420  100.0%     24/27    88.9%
both            420/420  100.0%     27/27   100.0%
```

Three payloads CRS misses but wafcurs catches:

```
`id`
{{7*7}}
<%= 7*7 %>
```

All three are **expression / template injections** in alternative
syntaxes — backtick command substitution, Jinja-style template, and
JSP/ERB. CRS's signature library covers the common shapes (`<script>`,
SQL keywords, `..` traversal) but template injection is highly
context-dependent (engine-specific delimiters) and CRS errs on the side
of fewer false-positives by not pattern-matching `{{` / `<%=` as
attacks by default.

wafcurs catches them automatically because they don't match the
parameter's learned `^[a-zA-Z0-9=]{n,m}$` character class — no
attack-specific signature required.

Two readings for the thesis chapter:

1. **Positive whitelisting strictly dominates negative signatures**
   on this corpus: 100% TP, 0% FP, both at the same load. The
   layered "both" config adds nothing because wafcurs already blocks
   every attack CRS would catch.
2. **The discrimination is structural, not pattern-based.** wafcurs
   doesn't know what an XSS or SQLi is — it knows the legitimate
   character set and rejects anything outside. That generalises
   automatically to attack classes neither it nor CRS has ever seen.

The trade-off: wafcurs requires a clean training corpus per protected
application; CRS works out of the box on any HTTP service. The pair
makes sense in practice — wafcurs for well-understood applications
where the legitimate traffic is regular, CRS as a fallback for the
rest.

Reproduce:

```
# 1. capture legit traffic + train wafcurs
wafcurs -in legit.pcap -out whitelist.conf

# 2. extract requests + attack payloads
pcap-dump -in legit.pcap -out legit-requests.txt
cat > attacks.txt <<EOF
<script>alert(1)</script>
'; DROP TABLE users--
[…]
EOF

# 3. run head-to-head
bench-vs-crs -rules whitelist.conf -legit legit-requests.txt \
             -attack attacks.txt -inject content \
             -template "POST /index.php" -verbose
```

## Reproducing the numbers

```
# clean build
go build ./cmd/wafcurs ./cmd/wafcurs-genpcap

# 200K-request benchmark (cached pcap reused on rerun)
REQUESTS=200000 SEED=1 ./scripts/bench.sh

# install hyperfine for proper statistics
sudo apt install hyperfine
REQUESTS=200000 ./scripts/bench.sh
```

`bench/` is gitignored; everything regenerates from the seed.
