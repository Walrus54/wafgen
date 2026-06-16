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

## wafcurs vs OWASP Core Rule Set v4 (paranoia 1–4)

`cmd/bench-vs-crs` replays one corpus through seven Coraza
configurations under a single engine: a pass-through `baseline`, the
`wafcurs` positive whitelist alone, OWASP CRS v4 at each of its four
paranoia levels (`crs-pl1`…`crs-pl4`, the industry-standard negative
ruleset), and `both` (wafcurs first, CRS PL1 as fallback).

Two methodology choices make the numbers honest rather than
self-confirming — earlier revisions of this benchmark reported a
suspicious "100% block / 0% FP" for wafcurs that was an artefact of
both:

- **Held-out legit set.** The legitimate corpus is generated from the
  _same distribution_ as the training pcap but a **different RNG seed**
  (`-format lines`, see `scripts/bench-vs-analogs.sh`). Accept-rate
  therefore measures generalisation to unseen traffic, not recall of
  memorised training requests.
- **Injection into trained endpoints.** Each attack payload is injected
  into endpoints wafcurs actually learned — the `q`/`order` query
  params, the `/login` form, the `/api/items` JSON body, and the
  `/users/{id}` path. Injecting into an _unknown_ endpoint would let the
  positive model "block" every attack simply because the path is
  unrecognised (the default-deny catch-all), which measures nothing
  about value-level detection.

Corpus: 3 000 held-out legit requests; 72 attack payloads
(`bench/attacks.txt`, spanning XSS/SQLi/traversal/cmdi/SSRF/template/
log4shell/NoSQL plus evasions) × 5 injection points = 360 attack
samples. Training pcap = 50 000 requests, seed 1; legit seed 2.

```
config      legit accept        attack block
----------------------------------------------------
baseline     3000/3000  100.0%       0/360     0.0%
wafcurs      3000/3000  100.0%     360/360   100.0%
crs-pl1      2614/3000   87.1%     285/360    79.2%
crs-pl2      2614/3000   87.1%     336/360    93.3%
crs-pl3      2614/3000   87.1%     342/360    95.0%
crs-pl4      2614/3000   87.1%     346/360    96.1%
both         2614/3000   87.1%     360/360   100.0%
```

The first honest run of this harness exposed two real gaps in the
exporter — wafcurs blocked only 248/360 (68.9%), letting two attack
classes through. Both were fixed (`internal/infrastructure/exporter`),
and the run above is the post-fix result:

- **Path-segment injection** (`/users/{id}` etc.). The endpoint scope
  guard matched any segment (`[^/]+`), so a payload in a path parameter
  satisfied the path shape and reached the backend. Fix: the scope-guard
  regex now substitutes each placeholder's _learned value class_
  (`{id}`→`\d+`, `{uuid}`→…, `{slug}`→…), so an out-of-class segment
  matches no whitelisted endpoint and hits the default-deny rule.
- **JSON-body injection** (`/api/items`). Coraza only parses a JSON body
  into `ARGS` once a body processor is selected — which a standalone
  whitelist never did — and even then exposes keys as `ARGS:json.<key>`
  (arrays as `json.tags.0`, `json.tags.1`, …), not `ARGS:<key>`. The
  exporter targeted `ARGS:name`, so every JSON constraint silently
  no-op'd. Fix: emit a global `ctl:requestBodyProcessor=JSON` selector
  and target `ARGS:json.<key>` for scalars / a regex selector
  (`ARGS:/^json\.tags\.\d+$/`) for arrays.

Readings for the thesis chapter:

1. **On regular, learnable traffic the positive model dominates.** Once
   path and JSON values are actually constrained, wafcurs blocks 100% of
   the corpus at **zero** false positives on held-out legitimate traffic,
   while CRS — even at PL1 — blocks ~13% of perfectly valid requests and
   never exceeds 96% recall. wafcurs rejects anything outside a learned
   character class, with no attack-specific signature.
2. **CRS trades false positives for recall**, and recall climbs
   monotonically with paranoia (79%→96%) at a fixed ~13% FP cost on this
   API-shaped traffic — the classic signature-WAF tuning curve.
3. **The wafcurs result is a ceiling, not a free lunch.** It holds only
   where traffic is regular enough to learn a tight whitelist (the
   benchmark's synthetic API is deliberately so). The two fixes above
   show how easily a positive model degrades to silent pass-through when
   a value class is left unconstrained — every parameter source has to be
   covered or it is a hole, whereas CRS works out of the box on any
   service. `both` (100% block, CRS's 13% FP) is the safe default when
   the traffic model is uncertain.

Reproduce (one command — trains, builds held-out set, runs all configs):

```
REQUESTS=50000 LEGIT_N=3000 ./scripts/bench-vs-analogs.sh
```

or drive the comparator directly against your own data:

```
bench-vs-crs -rules whitelist.conf \
             -legit holdout.tsv \   # TSV: METHOD<TAB>TARGET<TAB>CT<TAB>BODY
             -attack attacks.txt -verbose
```

## Third-party stand: Wallarm GoTestWAF

The comparator above is _in-distribution_: attacks hit the exact endpoints
wafcurs trained on. To cross-check with an independent, maintained tool and
an external corpus, `scripts/gotestwaf.sh` serves each config as a live
endpoint (`cmd/waf-serve`) and scans it with
[GoTestWAF](https://github.com/wallarm/gotestwaf) — the current reference WAF
assessment tool. Its corpus (OWASP / OWASP-API / community 16–128 KB payloads
across multiple encoders and placeholders) plus a **true-negative** set of
legitimate natural-language texts gives both an attack-detection rate and a
false-positive rate from a source wafcurs never saw.

```
config      attack detect (block/sent)  legit pass (pass/sent)    score
--------------------------------------------------------------------------------
baseline    0%      (0/675)             100%   (141/141)          n/a
wafcurs     100%    (675/675)           0%     (0/141)            75%
crs-pl1     47.63%  (321/674)           90.78% (128/141)          63.12%
crs-pl2     57.27%  (386/674)           36.88% (52/141)           66.25%
crs-pl3     59.35%  (400/674)           26.95% (38/141)           64.29%
crs-pl4     64.09%  (432/674)           0%     (0/141)            65.84%
both        100%    (675/675)           0%     (0/141)            75%
```

This is the most important methodological point in the whole evaluation: the
two stands measure opposite regimes, and reading either alone is misleading.

- **In-distribution (the comparator above)** is wafcurs's home turf: traffic
  to trained endpoints with in-class values. There it is 100% block / 0% FP.
- **Out-of-distribution (GoTestWAF)** hits arbitrary endpoints and
  placeholders the whitelist never learned. A positive model has exactly one
  answer for an unrecognised endpoint — the default-deny catch-all — so it
  blocks **everything**: 100% of attacks _and_ 100% of the legitimate text
  set (0% legit pass). `both` inherits the same behaviour because wafcurs runs
  first.

The honest reading: wafcurs's "100% detection" is not signature intelligence —
it is a positive model rejecting unknown surface wholesale. That is ideal when
deployed in front of exactly the application it was trained on, and useless as
a general-purpose scanner target. CRS, by contrast, traces a clean
recall↔false-positive curve independent of endpoint: detection climbs
47.6%→64.1% across PL1→PL4 while the legit-text pass-rate collapses
90.8%→0%. A signature WAF degrades gracefully on unknown traffic; a positive
WAF does not degrade, it refuses. The right deployment for each follows
directly: wafcurs pinned to a known application, CRS (or `both`) wherever the
traffic surface is open or unknown.

Reproduce:

```
./scripts/gotestwaf.sh          # all configs; installs gotestwaf if absent
CONFIGS="wafcurs crs-pl2" ./scripts/gotestwaf.sh   # subset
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
