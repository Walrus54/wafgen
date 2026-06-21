#!/usr/bin/env bash
# P-TEST-2: one honest, end-to-end app-level measurement of a REAL free-text
# field (Juice Shop's product-search `q`) through real Coraza.
#
# Why: the headless crawl never delivers a search term through Juice Shop's
# ngx-mat-search-bar, so the crawled `q` is degenerate (empty / one value) and
# wafeval-surface cannot measure value detection on it (see real-app-bench-
# results, field-level-results). Here we bypass the UI and hit
# /rest/products/search?q=<term> DIRECTLY through wafrec, with two DISJOINT lists
# of real dictionary words for train and hold-out. `q` becomes genuinely
# high-cardinality free text, so SVDR on it is meaningful.
#
# Pipeline:
#   1. Juice Shop in Docker                                  (the application)
#   2. wafrec records direct q-hits, TRAIN word list  -> legit-q-train.pcap
#   3. wafrec records direct q-hits, HOLDOUT word list-> legit-q-holdout.pcap
#   4. wafcurs trains a whitelist from the train pcap
#   5. wafeval-surface injects AttackCorpus into q on the hold-out template
#      -> SVDR through every Coraza config (regex layer only; no Layer C)
#
# Narrow by design (one field) but a real end-to-end anchor that cross-checks the
# offline field-level `search` result (~66% regex detection at 0% FP).
#
# Requirements: docker, go, curl, /usr/share/dict/words.
set -euo pipefail
cd "$(dirname "$0")/.."

PORT_APP="${PORT_APP:-3000}"
PORT_PROXY="${PORT_PROXY:-8081}"
BASE="http://localhost:${PORT_PROXY}"
OUT="${OUT:-bench/real-app}"
DICT="${DICT:-/usr/share/dict/words}"
N_TRAIN="${N_TRAIN:-400}"
N_HOLDOUT="${N_HOLDOUT:-200}"

mkdir -p "${OUT}"
echo "==> building binaries"
go build -o "${OUT}/wafrec"          ./cmd/wafrec
go build -o "${OUT}/wafcurs"         ./cmd/wafcurs
go build -o "${OUT}/wafeval-surface" ./cmd/wafeval-surface
REC="${OUT}/wafrec"

# --- word lists: real, disjoint, deterministic -------------------------------
# Lowercase alpha words 4..10 chars; every 3rd line is hold-out, the rest train.
# Disjoint by construction, both drawn from one distribution.
WORDS="$(mktemp)"; TRAINW="$(mktemp)"; HOLDW="$(mktemp)"
grep -E '^[a-z]{4,10}$' "${DICT}" | sort -u > "${WORDS}"
# head reads a file argument (no upstream pipe) so it never SIGPIPEs awk under
# `set -o pipefail`.
awk 'NR%3==0' "${WORDS}" > "${HOLDW}.all"; head -n "${N_HOLDOUT}" "${HOLDW}.all" > "${HOLDW}"
awk 'NR%3!=0' "${WORDS}" > "${TRAINW}.all"; head -n "${N_TRAIN}" "${TRAINW}.all" > "${TRAINW}"
echo "==> word lists: train=$(wc -l < "${TRAINW}") holdout=$(wc -l < "${HOLDW}") (disjoint, real)"

# --- 1. application ----------------------------------------------------------
if [[ "$(docker inspect -f '{{.State.Running}}' juiceshop 2>/dev/null || true)" != "true" ]]; then
    echo "==> starting Juice Shop"
    docker rm -f juiceshop >/dev/null 2>&1 || true
    docker run -d --name juiceshop -p "${PORT_APP}:3000" bkimminich/juice-shop:latest >/dev/null
fi
for i in $(seq 1 90); do
    [[ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:${PORT_APP}/" || true)" == "200" ]] && break
    sleep 1
done

# Free the proxy port in case a previous run left a wafrec bound to it — a stale
# listener would make every new recorder fail to bind and silently capture
# nothing.
pkill -x wafrec 2>/dev/null || true
sleep 1

# start_rec launches wafrec in the background and stores its PID in REC_PID.
# It deliberately does NOT use `pid=$(...)` command substitution: the backgrounded
# wafrec would inherit the substitution's stdout pipe and hold it open, so $()
# blocks forever (no requests ever get fired). A direct `& REC_PID=$!` avoids the
# pipe entirely.
REC_PID=""
start_rec() { "${REC}" -target "http://localhost:${PORT_APP}" -addr ":${PORT_PROXY}" -pcap "$1" & REC_PID=$!; }
stop()      { kill -INT "$REC_PID" 2>/dev/null || true; wait "$REC_PID" 2>/dev/null || true; }

# hit_q <wordfile> — fire one direct search request per word through the proxy.
# Each request is hard-bounded (connect + total) so one slow upstream response
# can never stall the whole capture loop.
hit_q() {
    local n=0
    while read -r w; do
        [[ -z "$w" ]] && continue
        curl -s -o /dev/null --connect-timeout 3 --max-time 8 \
            "${BASE}/rest/products/search?q=${w}" || true
        n=$((n + 1))
    done < "$1"
    echo "    fired ${n} requests from $(basename "$1")"
}

# --- 2/3. legit corpora: direct q-hits, disjoint word lists ------------------
echo "==> recording TRAIN q-hits"
start_rec "${OUT}/legit-q-train.pcap"; sleep 1
hit_q "${TRAINW}"
stop

echo "==> recording HOLD-OUT q-hits"
start_rec "${OUT}/legit-q-holdout.pcap"; sleep 1
hit_q "${HOLDW}"
stop

# --- 4. train ----------------------------------------------------------------
echo "==> training whitelist on q corpus"
"${OUT}/wafcurs" -in "${OUT}/legit-q-train.pcap" -out "${OUT}/whitelist-q.conf" -log-level info

# --- 5. honest on-surface SVDR ----------------------------------------------
echo
echo "================ field inventory (q should be NON-degenerate) ================"
"${OUT}/wafeval-surface" -rules "${OUT}/whitelist-q.conf" -legit "${OUT}/legit-q-holdout.pcap" -debug
echo
echo "================ on-surface SVDR for q (real Coraza, regex layer) ============"
"${OUT}/wafeval-surface" -rules "${OUT}/whitelist-q.conf" -legit "${OUT}/legit-q-holdout.pcap"
echo
echo "==> done. Stop the app with: docker rm -f juiceshop"
rm -f "${WORDS}" "${TRAINW}" "${HOLDW}" "${TRAINW}.all" "${HOLDW}.all"
