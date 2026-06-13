#!/usr/bin/env bash
# Honest WAF comparison on a REAL application (OWASP Juice Shop).
#
# Why this stand exists: a positive-security WAF can only be evaluated fairly
# when the training and test traffic share the SAME endpoint surface of a real
# application, and when neither the legitimate corpus nor the attack corpus is
# hand-authored by the same party building the model. This harness satisfies
# both: it trains wafcurs on a headless-browser crawl of Juice Shop (the app
# decides the endpoints), tests false positives on a held-out crawl of the same
# app, and tests detection with third-party tools (sqlmap on-surface, GoTestWAF
# broad) — none of the data is written by us.
#
# Pipeline:
#   1. run Juice Shop in Docker                       (the application)
#   2. wafrec records a headless-browser crawl -> pcap (legit train + held-out)
#   3. wafcurs trains a positive whitelist from train pcap
#   4. wafrec records sqlmap + GoTestWAF -> attack pcaps
#   5. wafeval replays held-out legit + attacks through 7 Coraza configs
#
# Requirements: docker, go, node (with scripts/legit-crawl deps + chromium),
# python3 (sqlmap clone), gotestwaf in $PATH or GOPATH/bin.
set -euo pipefail
cd "$(dirname "$0")/.."

PORT_APP="${PORT_APP:-3000}"
PORT_PROXY="${PORT_PROXY:-8081}"
BASE="http://localhost:${PORT_PROXY}"
OUT="${OUT:-bench/real-app}"
ROUNDS_TRAIN="${ROUNDS_TRAIN:-20}"
ROUNDS_HOLDOUT="${ROUNDS_HOLDOUT:-14}"
SQLMAP="${SQLMAP:-/tmp/sqlmap/sqlmap.py}"
GTW="${GOTESTWAF:-$(go env GOPATH)/bin/gotestwaf}"
GTWSRC="$(find "$(go env GOMODCACHE)/github.com/wallarm" -maxdepth 1 -type d -name 'gotestwaf@*' 2>/dev/null | sort -V | tail -1)"

mkdir -p "${OUT}"
echo "==> building binaries"
go build -o "${OUT}/wafrec"  ./cmd/wafrec
go build -o "${OUT}/wafcurs" ./cmd/wafcurs
go build -o "${OUT}/wafeval" ./cmd/wafeval
REC="${OUT}/wafrec"

# --- 1. application ----------------------------------------------------------
echo "==> starting Juice Shop"
docker rm -f juiceshop >/dev/null 2>&1 || true
docker run -d --name juiceshop -p "${PORT_APP}:3000" bkimminich/juice-shop:latest >/dev/null
for i in $(seq 1 60); do
    [[ "$(curl -s -o /dev/null -w '%{http_code}' "http://localhost:${PORT_APP}/" || true)" == "200" ]] && break
    sleep 1
done

# rec <pcap> — run wafrec in the background, echo its pid
rec() { "${REC}" -target "http://localhost:${PORT_APP}" -addr ":${PORT_PROXY}" -pcap "$1" >"$1.log" 2>&1 & echo $!; }
stop() { kill -INT "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; }

# --- 2. legitimate corpora (train + held-out) --------------------------------
echo "==> capturing legit TRAIN crawl"
pid=$(rec "${OUT}/legit-train.pcap"); sleep 1
node scripts/legit-crawl/crawl.js --base "${BASE}" --session train --rounds "${ROUNDS_TRAIN}"
stop "$pid"

echo "==> capturing legit HELD-OUT crawl"
pid=$(rec "${OUT}/legit-holdout.pcap"); sleep 1
node scripts/legit-crawl/crawl.js --base "${BASE}" --session holdout --rounds "${ROUNDS_HOLDOUT}"
stop "$pid"

# --- 3. train the whitelist --------------------------------------------------
echo "==> training wafcurs whitelist"
"${OUT}/wafcurs" -in "${OUT}/legit-train.pcap" -out "${OUT}/whitelist.conf" -log-level warn

# --- 4. attack corpora -------------------------------------------------------
echo "==> capturing sqlmap (on-surface SQLi) attack corpus"
pid=$(rec "${OUT}/attack-sqlmap.pcap"); sleep 1
python3 "${SQLMAP}" -u "${BASE}/rest/products/search?q=apple" --batch --level=3 --risk=2 \
    --technique=BEUST --threads=4 --flush-session >/dev/null 2>&1 || true
python3 "${SQLMAP}" -u "${BASE}/rest/user/login" --data='{"email":"a@b.c","password":"x"}' \
    --batch --level=3 --risk=2 --technique=BEU --threads=4 --flush-session >/dev/null 2>&1 || true
stop "$pid"

if [[ -x "${GTW}" && -n "${GTWSRC}" ]]; then
    echo "==> capturing GoTestWAF (broad third-party) attack corpus"
    # attack sets only — exclude the false-pos (legit text) set
    ATKDIR="$(mktemp -d)"
    cp -r "${GTWSRC}/testcases/owasp" "${GTWSRC}/testcases/owasp-api" "${GTWSRC}/testcases/community" "${ATKDIR}/"
    GTWRUN="$(mktemp -d)"; cp "${GTWSRC}/config.yaml" "${GTWRUN}/config.yaml"
    pid=$(rec "${OUT}/attack-gotestwaf.pcap"); sleep 1
    ( cd "${GTWRUN}" && "${GTW}" --url "${BASE}" --testCasesPath "${ATKDIR}" \
        --workers 20 --sendDelay 1 --randomDelay 1 --skipWAFBlockCheck \
        --noEmailReport --includePayloads=false --reportFormat none --reportPath /tmp/gtw-report >/dev/null 2>&1 || true )
    stop "$pid"
fi

# --- 5. evaluate -------------------------------------------------------------
echo
echo "================ on-surface SQLi (sqlmap) ================"
"${OUT}/wafeval" -rules "${OUT}/whitelist.conf" -legit "${OUT}/legit-holdout.pcap" -attack "${OUT}/attack-sqlmap.pcap"
if [[ -s "${OUT}/attack-gotestwaf.pcap" ]]; then
    echo
    echo "============ broad third-party (GoTestWAF) ============"
    "${OUT}/wafeval" -rules "${OUT}/whitelist.conf" -legit "${OUT}/legit-holdout.pcap" -attack "${OUT}/attack-gotestwaf.pcap"
fi
echo
echo "==> done. Stop the app with: docker rm -f juiceshop"
