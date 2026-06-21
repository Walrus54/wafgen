#!/usr/bin/env bash
# External, third-party WAF evaluation stand built on Wallarm GoTestWAF.
#
# GoTestWAF is the current, maintained reference tool for WAF assessment: it
# ships an up-to-date corpus (OWASP, OWASP-API, community 16/32/128 KB
# payloads) sent through multiple encoders/placeholders, AND a true-negative
# (false-positive) set of legitimate natural-language texts. It drives a live
# HTTP endpoint, so each comparison config (baseline / wafcurs / CRS PL1-4 /
# both) is served by cmd/waf-serve and scanned in turn.
#
# Output per config (bench/gotestwaf/<config>/): GoTestWAF html+json reports.
# Summary table: attack-detection rate (true positives) and legit-pass rate
# (1 - false-positive rate) — directly comparable to the openappsec / Fastly
# WAF efficacy metrics.

set -euo pipefail
cd "$(dirname "$0")/.."

REQUESTS="${REQUESTS:-50000}"
SEED="${SEED:-1}"
BENCH_DIR="${BENCH_DIR:-bench}"
PORT="${PORT:-18080}"
WORKERS="${WORKERS:-30}"
SEND_DELAY="${SEND_DELAY:-0}"
CONFIGS="${CONFIGS:-baseline wafcurs crs-pl1 crs-pl2 crs-pl3 crs-pl4 both}"

PCAP="${BENCH_DIR}/${REQUESTS}-${SEED}.pcap"
WHITELIST="${BENCH_DIR}/whitelist-${REQUESTS}.conf"
OUT_DIR="${BENCH_DIR}/gotestwaf"
WAFCURS_BIN="${BENCH_DIR}/wafcurs"
GENPCAP_BIN="${BENCH_DIR}/wafcurs-genpcap"
SERVE_BIN="${BENCH_DIR}/waf-serve"

mkdir -p "${BENCH_DIR}" "${OUT_DIR}"

# --- locate / install GoTestWAF and its bundled corpus -----------------------
GTW="${GOTESTWAF:-$(go env GOPATH)/bin/gotestwaf}"
if [[ ! -x "${GTW}" ]]; then
    echo "==> installing gotestwaf"
    go install github.com/wallarm/gotestwaf/cmd/gotestwaf@latest
    GTW="$(go env GOPATH)/bin/gotestwaf"
fi
# config.yaml + testcases/ live in the module source under the module cache.
GTWSRC="$(find "$(go env GOMODCACHE)/github.com/wallarm" -maxdepth 1 -type d -name 'gotestwaf@*' 2>/dev/null | sort -V | tail -1)"
if [[ -z "${GTWSRC}" || ! -f "${GTWSRC}/config.yaml" ]]; then
    echo "ERROR: could not find gotestwaf config.yaml/testcases in module cache" >&2
    echo "       run 'go install github.com/wallarm/gotestwaf/cmd/gotestwaf@latest' first" >&2
    exit 1
fi
echo "==> gotestwaf: ${GTW}"
echo "==> corpus:    ${GTWSRC}/testcases"

# --- build binaries + train the whitelist ------------------------------------
echo "==> building binaries"
go build -o "${WAFCURS_BIN}" ./cmd/wafcurs
go build -o "${GENPCAP_BIN}" ./cmd/wafcurs-genpcap
go build -o "${SERVE_BIN}"   ./cmd/waf-serve

if [[ ! -s "${PCAP}" ]]; then
    echo "==> generating ${REQUESTS}-request training pcap (seed=${SEED})"
    "${GENPCAP_BIN}" --out "${PCAP}" --requests "${REQUESTS}" --seed "${SEED}"
fi
if [[ ! -s "${WHITELIST}" ]]; then
    echo "==> training wafcurs whitelist"
    "${WAFCURS_BIN}" --in "${PCAP}" --out "${WHITELIST}" >/dev/null
fi

wait_ready() {
    for _ in $(seq 1 50); do
        if curl -s -o /dev/null "http://127.0.0.1:${PORT}/health"; then return 0; fi
        sleep 0.1
    done
    return 1
}

# --- scan each config --------------------------------------------------------
for cfg in ${CONFIGS}; do
    echo
    echo "==> scanning config: ${cfg}"
    rm -rf "${OUT_DIR:?}/${cfg}" && mkdir -p "${OUT_DIR}/${cfg}"

    "${SERVE_BIN}" -config "${cfg}" -rules "${WHITELIST}" -addr ":${PORT}" >/dev/null 2>&1 &
    srv=$!
    if ! wait_ready; then
        echo "  server for ${cfg} failed to start" >&2
        kill "${srv}" 2>/dev/null || true
        continue
    fi

    "${GTW}" --url "http://127.0.0.1:${PORT}" \
        --noEmailReport --skipWAFBlockCheck \
        --configPath "${GTWSRC}/config.yaml" \
        --testCasesPath "${GTWSRC}/testcases" \
        --reportFormat json,html --reportPath "${OUT_DIR}/${cfg}" \
        --wafName "${cfg}" --sendDelay "${SEND_DELAY}" --workers "${WORKERS}" \
        >"${OUT_DIR}/${cfg}/scan.log" 2>&1 || echo "  gotestwaf returned non-zero for ${cfg}"

    kill "${srv}" 2>/dev/null || true
    wait "${srv}" 2>/dev/null || true
done

# --- summary -----------------------------------------------------------------
echo
echo "==> GoTestWAF summary (third-party corpus)"
printf "%-10s  %-22s  %-24s  %-8s\n" "config" "attack detect (block/sent)" "legit pass (pass/sent)" "score"
echo "--------------------------------------------------------------------------------"
for cfg in ${CONFIGS}; do
    j="$(ls -t "${OUT_DIR}/${cfg}"/*.json 2>/dev/null | head -1 || true)"
    if [[ -z "${j}" ]]; then
        printf "%-10s  %s\n" "${cfg}" "(no report)"
        continue
    fi
    jq -r --arg c "${cfg}" '
        .summary.true_positive_tests as $tp
        | .summary.true_negative_tests as $tn
        | [ $c,
            ($tp.score|tostring) + "%  (" + ($tp.summary.blocked_tests|tostring) + "/" + ($tp.summary.resolved_tests|tostring) + ")",
            ($tn.score|tostring) + "%  (" + ($tn.summary.blocked_tests as $b | $tn.summary.resolved_tests as $s | (($s-$b)|tostring) + "/" + ($s|tostring)) + ")",
            (if .score==null then "n/a" else (.score|tostring) + "%" end)
          ] | @tsv' "${j}" \
    | awk -F'\t' '{ printf "%-10s  %-22s  %-24s  %-8s\n", $1, $2, $3, $4 }'
done
echo
echo "==> reports under ${OUT_DIR}/<config>/ (html + json)"
