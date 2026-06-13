#!/usr/bin/env bash
# Comparative evaluation: wafcurs vs OWASP CRS (paranoia 1..4) vs a hybrid.
#
# Methodology (this is what makes the table defensible in the thesis):
#   1. Train wafcurs on a synthetic pcap  (seed=TRAIN_SEED).
#   2. Build a HELD-OUT legit set from the SAME distribution but a DIFFERENT
#      seed (seed=LEGIT_SEED) — measures generalisation, not memorisation.
#   3. Inject a broad attack corpus into the trained endpoints and run legit +
#      attacks through every WAF config under one Coraza engine.
#
# Output: per-config legit accept-rate (1 - false-positive rate) and attack
# block-rate (true-positive rate), written to bench/vs-analogs-<N>.txt.

set -euo pipefail
cd "$(dirname "$0")/.."

REQUESTS="${REQUESTS:-50000}"     # training pcap size
LEGIT_N="${LEGIT_N:-3000}"        # held-out legit requests
TRAIN_SEED="${TRAIN_SEED:-1}"
LEGIT_SEED="${LEGIT_SEED:-2}"     # MUST differ from TRAIN_SEED
BENCH_DIR="${BENCH_DIR:-bench}"

PCAP="${BENCH_DIR}/${REQUESTS}-${TRAIN_SEED}.pcap"
WHITELIST="${BENCH_DIR}/whitelist-${REQUESTS}.conf"
LEGIT="${BENCH_DIR}/legit-holdout-${LEGIT_N}-${LEGIT_SEED}.tsv"
ATTACKS="${BENCH_DIR}/attacks.txt"
REPORT="${BENCH_DIR}/vs-analogs-${REQUESTS}.txt"

WAFCURS_BIN="${BENCH_DIR}/wafcurs"
GENPCAP_BIN="${BENCH_DIR}/wafcurs-genpcap"
BENCH_BIN="${BENCH_DIR}/bench-vs-crs"

mkdir -p "${BENCH_DIR}"

if [[ "${TRAIN_SEED}" == "${LEGIT_SEED}" ]]; then
    echo "ERROR: TRAIN_SEED and LEGIT_SEED must differ (no train/test leakage)" >&2
    exit 1
fi

echo "==> building binaries"
go build -o "${WAFCURS_BIN}" ./cmd/wafcurs
go build -o "${GENPCAP_BIN}" ./cmd/wafcurs-genpcap
go build -o "${BENCH_BIN}"   ./cmd/bench-vs-crs

if [[ ! -s "${PCAP}" ]]; then
    echo "==> generating ${REQUESTS}-request training pcap (seed=${TRAIN_SEED})"
    "${GENPCAP_BIN}" --out "${PCAP}" --requests "${REQUESTS}" --seed "${TRAIN_SEED}"
fi

echo "==> generating ${LEGIT_N} held-out legit requests (seed=${LEGIT_SEED})"
"${GENPCAP_BIN}" --out "${LEGIT}" --requests "${LEGIT_N}" --seed "${LEGIT_SEED}" --format lines

echo "==> training wafcurs whitelist"
"${WAFCURS_BIN}" --in "${PCAP}" --out "${WHITELIST}" >/dev/null

echo "==> running comparative evaluation"
echo
"${BENCH_BIN}" -rules "${WHITELIST}" -legit "${LEGIT}" -attack "${ATTACKS}" | tee "${REPORT}"
echo
echo "==> report saved to ${REPORT}"
