#!/usr/bin/env bash
# wafcurs benchmark harness.
#
# Generates a synthetic pcap (cached under bench/), runs wafcurs against it,
# and prints throughput + peak RSS. Uses hyperfine when available for
# multi-run statistics; falls back to /usr/bin/time -v otherwise.

set -euo pipefail
cd "$(dirname "$0")/.."

REQUESTS="${REQUESTS:-200000}"
SEED="${SEED:-1}"
BENCH_DIR="${BENCH_DIR:-bench}"
PCAP="${BENCH_DIR}/${REQUESTS}-${SEED}.pcap"
WAFCURS_BIN="${BENCH_DIR}/wafcurs"
GENPCAP_BIN="${BENCH_DIR}/wafcurs-genpcap"

mkdir -p "${BENCH_DIR}"

echo "==> building binaries"
go build -o "${WAFCURS_BIN}"  ./cmd/wafcurs
go build -o "${GENPCAP_BIN}" ./cmd/wafcurs-genpcap

if [[ ! -s "${PCAP}" ]]; then
    echo "==> generating ${REQUESTS}-request pcap (seed=${SEED}) into ${PCAP}"
    "${GENPCAP_BIN}" --out "${PCAP}" --requests "${REQUESTS}" --seed "${SEED}"
fi

SIZE_BYTES="$(stat -c %s "${PCAP}")"
SIZE_MIB="$(awk -v b="${SIZE_BYTES}" 'BEGIN { printf "%.2f", b/1024/1024 }')"
echo "==> pcap: ${SIZE_MIB} MiB / ${REQUESTS} requests"

WHITELIST="${BENCH_DIR}/whitelist-${REQUESTS}.conf"
COVERAGE="${BENCH_DIR}/coverage-${REQUESTS}.txt"
CMD=("${WAFCURS_BIN}" --in "${PCAP}" --out "${WHITELIST}" --coverage-holdout 0.2 --coverage-report "${COVERAGE}")

if command -v hyperfine >/dev/null 2>&1; then
    echo "==> hyperfine (3 warmup, 5 runs)"
    hyperfine --warmup 3 --runs 5 -- "${CMD[*]}"
else
    echo "==> hyperfine not found — falling back to /usr/bin/time -v"
    /usr/bin/time -v "${CMD[@]}" 2>&1 | tail -25
fi

ACCEPT_LINE="$(grep -E '^accepted:' "${COVERAGE}" || true)"
echo "==> coverage: ${ACCEPT_LINE}"
echo "==> whitelist: $(wc -l < "${WHITELIST}") rules, $(stat -c %s "${WHITELIST}") bytes"
