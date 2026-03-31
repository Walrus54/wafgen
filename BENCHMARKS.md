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
