# Honest WAF comparison on a real application (OWASP Juice Shop)

This benchmark replaces the earlier synthetic comparison, which was unsound for
two reasons: (1) both the legitimate corpus and the attack corpus were authored
by the same party that built the model, yielding self-fulfilling 100 %/0 %
numbers; and (2) the external scanner hit endpoints the positive model was never
trained on, so it default-denied everything — an artefact of an untrained
surface, not a property of the model.

A positive-security WAF can only be measured fairly when **training and test
traffic share the same real endpoint surface**, and when **neither corpus is
hand-authored**. This stand satisfies both.

## Method

| Stage                  | Tool                                                                               | Data origin                                          |
| ---------------------- | ---------------------------------------------------------------------------------- | ---------------------------------------------------- |
| Application            | `bkimminich/juice-shop` in Docker                                                  | real app, real endpoints                             |
| Legit train / held-out | headless Chromium crawl (`scripts/legit-crawl`) driven through `cmd/wafrec`        | the **app** decides which endpoints user actions hit |
| Whitelist              | `cmd/wafcurs` trained on the train pcap                                            | —                                                    |
| Attacks (on-surface)   | **sqlmap** against the real `q` search param and the JSON login body               | third-party tool, real injectable endpoints          |
| Attacks (broad)        | **GoTestWAF** OWASP + OWASP-API + community payloads (false-positive set excluded) | third-party corpus                                   |
| Scoring                | `cmd/wafeval` replays each pcap through all 7 Coraza configs                       | byte-identical requests to every config              |

`cmd/wafrec` is a recording reverse proxy: it forwards traffic to Juice Shop and
writes a faithful pcap of what it sees, so real browser and scanner traffic is
captured without raw-capture privileges. Train and held-out are two crawl
sessions from the **same** action repertoire and term pool, differing only by
RNG seed and user identity — a held-out set drawn from the training distribution.

Reproduce with `scripts/bench-real-app.sh`.

## Results

Configs: `baseline` (no rules), `wafcurs` (positive whitelist), `crs-pl1..4`
(OWASP CRS v4 paranoia 1–4), `both` (wafcurs + CRS PL1).

### Full traffic (incl. static assets)

`legit accept` = 1 − false-positive rate on held-out traffic; `attack block` =
true-positive rate.

| config   | legit accept (SQLi run) | attack block — sqlmap (on-surface) | attack block — GoTestWAF (broad) |
| -------- | ----------------------- | ---------------------------------- | -------------------------------- |
| baseline | 100.0 %                 | 0 %                                | 0 %                              |
| wafcurs  | 72.9 %                  | **100 %**                          | **100 %**                        |
| crs-pl1  | 74.0 %                  | 100 %                              | 47.5 %                           |
| crs-pl2  | 73.2 %                  | 100 %                              | 54.6 %                           |
| crs-pl3  | 71.3 %                  | 100 %                              | 57.6 %                           |
| crs-pl4  | 67.8 %                  | 100 %                              | 62.6 %                           |
| both     | 71.0 %                  | 100 %                              | 100 %                            |

The full-traffic `legit accept` is dominated by **static-asset coverage**: the
held-out crawl loads product images and bundle chunks that the train crawl never
fetched, so the positive model default-denies them. That is a crawl-coverage
artefact, not a model property — a production deployment would either train on
enough traffic to see all assets or serve them off a CDN outside the WAF.

### API-only (static assets excluded)

Restricting both corpora to API endpoints (dropping `/assets`, `*.js/css/img`,
`socket.io`) isolates the model's behaviour on the surface that actually matters:

| config      | legit accept         | attack block — sqlmap | attack block — GoTestWAF |
| ----------- | -------------------- | --------------------- | ------------------------ |
| baseline    | 100.0 %              | 0 %                   | 0 %                      |
| **wafcurs** | **99.3 %** (142/143) | **100 %**             | **100 %**                |
| crs-pl1     | 100.0 %              | 100 %                 | 47.5 %                   |
| crs-pl2     | 97.9 %               | 100 %                 | 54.6 %                   |
| crs-pl3     | 97.9 %               | 100 %                 | 57.6 %                   |
| crs-pl4     | 88.8 %               | 100 %                 | 62.6 %                   |
| both        | 99.3 %               | 100 %                 | 100 %                    |

## Reading the numbers

- **On the trained API surface, wafcurs accepts 99.3 % of held-out legit traffic
  while blocking 100 % of both attack corpora.** Its single false positive is the
  held-out login: the positive model whitelisted the one e-mail it saw in
  training (`crawl-train-…@juice.test`) and rejects any other value
  (`crawl-holdout-…@juice.test`). This is the inherent limit of a positive model
  on free-form user input — it cannot tell a new legitimate e-mail from an
  injection in the same field. Both are simply "a value I never saw."

- **On-surface SQLi is blocked by every config (100 %)** — wafcurs by value
  mismatch, CRS by signature. No differentiation here.

- **On the broad third-party corpus, CRS shows a genuine recall↔FP curve**
  (47.5 % → 62.6 % detection as paranoia rises PL1→PL4, with legit acceptance
  falling 100 % → 88.8 %). wafcurs blocks 100 %, but most of that is
  **out-of-distribution default-deny** (GoTestWAF hits paths/params outside the
  trained surface), not signature intelligence. The proof it is not simply
  "deny everything" is the 99.3 % held-out acceptance.

- **Takeaway.** A positive WAF in front of _its own_ trained application is
  extremely strong: near-zero false positives and total attack coverage on that
  surface. Its weaknesses are exactly the dual of its strength — it cannot
  validate free-form user input, and it has no notion of "attack" beyond
  "unfamiliar," so it offers nothing on surfaces it was not trained on. CRS is
  the opposite: surface-independent signature detection with a tunable but
  unavoidable false-positive cost, and incomplete coverage of novel payloads.
  The `both` config inherits wafcurs's coverage at a ~0.7 pp FP cost.
