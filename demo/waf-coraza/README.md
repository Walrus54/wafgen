# wafcurs + Coraza reverse-proxy demo

Minimal Go reverse-proxy that enforces a `wafcurs`-generated whitelist via
[Coraza](https://coraza.io) and adds a per-IP bruteforce detector for
**templated path families** (the class of attack pure positive-WAF cannot
distinguish from legitimate traffic on shape alone).

## Layers, in order

1. **Per-IP bruteforce detector** (in-process, runs before Coraza).
   - Parses the whitelist for endpoint blocks containing `{var}`
     placeholders.
   - For each (client IP, templated-path-family) pair, keeps a sliding
     window of distinct paths seen.
   - When distinct count crosses `-bruteforce-threshold` within
     `-bruteforce-window`, subsequent requests return `429 Too Many
Requests` without touching Coraza or the backend.
2. **Coraza WAF** (positive whitelist).
   - URL+method scope guards per endpoint, default-deny catch-all at
     the bottom.
   - Per-parameter regex / enum / length / content-type / body-size
     enforcement.
3. **Reverse proxy** to the backend application.

## Example

```
go run . \
    -listen :9090 \
    -backend http://localhost:9091 \
    -rules /path/to/wafcurs-whitelist.conf \
    -audit /tmp/audit.log \
    -bruteforce-threshold 15 \
    -bruteforce-window 10s
```

## Reference test (catchbox AD CTF service)

Tuned thresholds: `15 distinct paths per 10s`. Measured against the
`bambi7-service-catchbox` checker (legitimate traffic) plus a synthetic
20-attempt bruteforce burst:

| traffic                                          | total | denied at WAF | denied at bruteforce-detector |
| ------------------------------------------------ | ----: | ------------: | ----------------------------: |
| Checker, 30 rounds (180 tasks, ~600 HTTP req)    |   600 |             0 |                             0 |
| 20-attempt /uploads/{md5}/{file} burst, one IP   |    20 |             0 |                             5 |
| Documented catchbox exploits (3 distinct shapes) |     3 |             3 |                           N/A |

The bruteforce detector handles the one attack class that wafcurs's
positive whitelist cannot — `exploit_file_creat` brute-forces the
`/uploads/<md5>/<filename>` template, which is structurally indistinguishable
from a legitimate file download. Without the detector, an attacker can fire
hundreds of guesses freely; with it, after `threshold` distinct guesses the
remaining window is sealed at `429`.

## Tuning

- **Threshold too low** → false positives (legitimate clients with
  multiple resources under the same template trigger 429).
- **Threshold too high** → bruteforce window stays open long enough for
  the attack to succeed.

For the catchbox demo: `threshold=8` triggered on the checker itself
(180/180 still passed at the enochecker level but individual HTTP
requests fell to 429); `threshold=15` is the sweet spot where the
checker passes cleanly and the synthetic 20-burst triggers after 15.

## What this does NOT add

True ownership checks (binding session → resource) require application
context the WAF doesn't have. The bruteforce detector is the most useful
signal you can derive purely from URL shape + client IP.
