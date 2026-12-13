#!/usr/bin/env bash
# Build atur-proxy with profiling symbols and run a perf-backed analytics suite.
#
# Usage:
#   ./scripts/perf-analytics.sh                  # record + report
#   ./scripts/perf-analytics.sh record           # only record
#   ./scripts/perf-analytics.sh report           # only report (needs prior record)
#   ./scripts/perf-analytics.sh flame            # flamegraph SVG (needs FlameGraph)
#   ./scripts/perf-analytics.sh alloc            # counting-allocator profile
#   CONCURRENCY=64 DURATION=6 ./scripts/perf-analytics.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

CMD="${1:-all}"
CONCURRENCY="${CONCURRENCY:-64}"
DURATION="${DURATION:-6}"
FREQ="${PERF_FREQ:-997}"
OUT_DIR="${PERF_OUT_DIR:-${ROOT}/target/perf}"
BIN_BENCH="${ROOT}/target/release-perf/examples/bench_http_proxy"
BIN_ALLOC="${ROOT}/target/release-perf/examples/bench_alloc_profile"
DATA="${OUT_DIR}/atur-proxy.data"
REPORT="${OUT_DIR}/perf-report.txt"
FOLDED="${OUT_DIR}/perf.folded"
FLAME_SVG="${OUT_DIR}/flamegraph.svg"
BENCH_LOG="${OUT_DIR}/bench.txt"
ALLOC_LOG="${OUT_DIR}/alloc-profile.txt"

mkdir -p "${OUT_DIR}"

need_perf_access() {
  local paranoid kptr
  paranoid="$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || echo 99)"
  kptr="$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null || echo 99)"
  if [[ "${paranoid}" -gt 2 ]]; then
    echo "error: kernel.perf_event_paranoid=${paranoid} blocks CPU sampling." >&2
    echo "       run:  make perf-setup   (requires sudo password once)" >&2
    exit 1
  fi
  if [[ "${kptr}" -gt 0 ]]; then
    echo "error: kernel.kptr_restrict=${kptr} hides kallsyms → ~85% unresolved [k] samples." >&2
    echo "       run:  make perf-setup   (sets kptr_restrict=0)" >&2
    exit 1
  fi
  # Confirm kallsyms is not zero-masked for this user.
  local sample
  sample="$(awk 'NR==1 {print $1; exit}' /proc/kallsyms 2>/dev/null || true)"
  if [[ -z "${sample}" || "${sample}" == "0000000000000000" ]]; then
    echo "error: /proc/kallsyms still masked; kernel samples will not resolve." >&2
    echo "       run:  make perf-setup" >&2
    exit 1
  fi
}

build_profile() {
  echo "==> building release-perf examples (symbols, opt-level=3)"
  export RUSTFLAGS="${RUSTFLAGS:--C force-frame-pointers=yes}"
  cargo build -p atur-proxy --profile release-perf \
    --example bench_http_proxy \
    --example bench_alloc_profile
}

run_record() {
  need_perf_access
  build_profile
  echo "==> perf record -g -F ${FREQ} -- ${BIN_BENCH} ${CONCURRENCY} ${DURATION}"
  # shellcheck disable=SC2086
  perf record -g --call-graph dwarf,16384 -F "${FREQ}" -o "${DATA}" -- \
    "${BIN_BENCH}" "${CONCURRENCY}" "${DURATION}" | tee "${BENCH_LOG}"
  echo "==> wrote ${DATA}"
  echo "==> wrote ${BENCH_LOG}"
}

run_report() {
  if [[ ! -s "${DATA}" ]]; then
    echo "error: missing ${DATA} — run record first" >&2
    exit 1
  fi
  echo "==> perf report → ${REPORT}"
  {
    echo "# atur-proxy perf report"
    echo "# generated: $(date -Is)"
    echo "# cmd: bench_http_proxy ${CONCURRENCY} ${DURATION}"
    echo
    echo "===== bench stdout ====="
    if [[ -f "${BENCH_LOG}" ]]; then
      cat "${BENCH_LOG}"
    else
      echo "(no bench log)"
    fi
    echo
    echo "===== by shared object (DSO) ====="
    perf report -i "${DATA}" --stdio --no-children -n --sort dso --percent-limit 0.5 || true
    echo
    echo "===== top (no children) ====="
    perf report -i "${DATA}" --stdio --no-children -n --percent-limit 0.5 || true
    echo
    echo "===== hotspot filter: connect / spawn / copy / send / epoll ====="
    perf report -i "${DATA}" --stdio --no-children -n --percent-limit 0.1 2>/dev/null \
      | grep -iE 'connect|spawn|copy_bidirectional|memmove|memcpy|send|recv|epoll|accept|io_uring|TcpStream|poll' \
      | head -80 || true
    echo
    echo "===== callers (graph) ====="
    perf report -i "${DATA}" --stdio -g graph,0.5,caller --percent-limit 1 || true
    echo
    echo "===== callees (fractal) ====="
    perf report -i "${DATA}" --stdio -g graph,0.5,callee --percent-limit 1 || true
  } | tee "${REPORT}"
  echo "==> wrote ${REPORT}"
}

run_flame() {
  need_perf_access
  if [[ ! -s "${DATA}" ]]; then
    echo "error: missing ${DATA} — run record first" >&2
    exit 1
  fi

  local fg_dir=""
  for candidate in "${HOME}/FlameGraph" /opt/FlameGraph "${ROOT}/third_party/FlameGraph"; do
    if [[ -x "${candidate}/flamegraph.pl" ]]; then
      fg_dir="${candidate}"
      break
    fi
  done
  if [[ -z "${fg_dir}" ]]; then
    echo "error: FlameGraph not found. Install with:" >&2
    echo "  git clone https://github.com/brendangregg/FlameGraph ~/FlameGraph" >&2
    exit 1
  fi

  echo "==> folding stacks → ${FOLDED}"
  perf script -i "${DATA}" \
    | "${fg_dir}/stackcollapse-perf.pl" >"${FOLDED}"
  echo "==> rendering → ${FLAME_SVG}"
  "${fg_dir}/flamegraph.pl" \
    --title "atur-proxy bench c=${CONCURRENCY} t=${DURATION}s" \
    "${FOLDED}" >"${FLAME_SVG}"
  echo "==> wrote ${FLAME_SVG}"
}

run_alloc() {
  build_profile
  echo "==> alloc profile → ${ALLOC_LOG}"
  "${BIN_ALLOC}" "${ALLOC_ITERS:-3000}" | tee "${ALLOC_LOG}"
}

run_all() {
  run_record
  run_report
  echo
  echo "Analytics artifacts in ${OUT_DIR}:"
  ls -lh "${OUT_DIR}" || true
  echo
  echo "Next: make analytics-flame   # optional SVG"
  echo "      make analytics-alloc   # heap alloc counts"
}

case "${CMD}" in
  all|record|report|flame|alloc) ;;
  -h|--help|help)
    sed -n '2,14p' "$0"
    exit 0
    ;;
  *)
    echo "usage: $0 [all|record|report|flame|alloc]" >&2
    exit 1
    ;;
esac

case "${CMD}" in
  all) run_all ;;
  record) run_record ;;
  report) run_report ;;
  flame) run_flame ;;
  alloc) run_alloc ;;
esac
