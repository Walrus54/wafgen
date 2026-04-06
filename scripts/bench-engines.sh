#!/usr/bin/env bash
# Side-by-side comparison of the lattice and RPNI inference engines on the
# same synthetic pcap. Reports holdout accept rate (false-positive proxy),
# whitelist size, and wall time per engine.

set -euo pipefail
cd "$(dirname "$0")/.."

REQUESTS="${REQUESTS:-50000}"
SEED="${SEED:-1}"
BENCH_DIR="${BENCH_DIR:-bench}"
PCAP="${BENCH_DIR}/${REQUESTS}-${SEED}.pcap"
WAFCURS_BIN="${BENCH_DIR}/wafcurs"
GENPCAP_BIN="${BENCH_DIR}/wafcurs-genpcap"
HOLDOUT="${HOLDOUT:-0.2}"

mkdir -p "${BENCH_DIR}"

echo "==> building binaries"
go build -o "${WAFCURS_BIN}"  ./cmd/wafcurs
go build -o "${GENPCAP_BIN}" ./cmd/wafcurs-genpcap

if [[ ! -s "${PCAP}" ]]; then
    echo "==> generating ${REQUESTS}-request pcap (seed=${SEED}) into ${PCAP}"
    "${GENPCAP_BIN}" --out "${PCAP}" --requests "${REQUESTS}" --seed "${SEED}"
fi

run_engine() {
    local name="$1"
    local wl="${BENCH_DIR}/whitelist-${name}-${REQUESTS}.conf"
    local cov="${BENCH_DIR}/coverage-${name}-${REQUESTS}.txt"
    local t_start t_end
    t_start="$(date +%s.%N)"
    "${WAFCURS_BIN}" \
        --in "${PCAP}" \
        --out "${wl}" \
        --engine "${name}" \
        --coverage-holdout "${HOLDOUT}" \
        --coverage-report "${cov}" >/dev/null
    t_end="$(date +%s.%N)"
    local wall
    wall="$(awk -v s="${t_start}" -v e="${t_end}" 'BEGIN { printf "%.2f", e-s }')"
    local accept_pct rules wl_bytes
    accept_pct="$(awk '/^accepted:/ { gsub(/[()%,]/, "", $3); print $3 }' "${cov}")"
    rules="$(grep -c '^SecRule' "${wl}" || true)"
    wl_bytes="$(stat -c %s "${wl}")"
    printf "%-8s  %6s s  accept=%6s%%  rules=%4d  whitelist=%6d bytes\n" \
        "${name}" "${wall}" "${accept_pct}" "${rules}" "${wl_bytes}"
}

echo "==> running engines on ${REQUESTS}-request pcap (holdout=${HOLDOUT})"
echo
run_engine lattice
run_engine rpni
echo
echo "==> per-endpoint comparison (lattice | rpni)"
paste \
    <(grep -E '^[A-Z]+ /' "${BENCH_DIR}/coverage-lattice-${REQUESTS}.txt") \
    <(grep -E '^[A-Z]+ /' "${BENCH_DIR}/coverage-rpni-${REQUESTS}.txt") \
    | column -t -s $'\t' -o '    │    '
