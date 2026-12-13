#!/usr/bin/env bash
# Configure the host so unprivileged `perf record` resolves both user and kernel
# samples (paranoid + kallsyms / kptr_restrict).
#
# Usage:
#   sudo ./scripts/perf-setup.sh
#   make perf-setup
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: run as root (try: sudo $0)" >&2
  exit 1
fi

PARANOID_TARGET="${PERF_EVENT_PARANOID:-1}"
# 0 = expose kernel pointers / kallsyms to all users (needed to resolve [k] samples).
KPTR_TARGET="${KPTR_RESTRICT:-0}"
SYSCTL_DROPIN="/etc/sysctl.d/99-atur-perf.conf"

echo "==> before:"
echo "    kernel.perf_event_paranoid=$(cat /proc/sys/kernel/perf_event_paranoid)"
echo "    kernel.kptr_restrict=$(cat /proc/sys/kernel/kptr_restrict)"

sysctl -w "kernel.perf_event_paranoid=${PARANOID_TARGET}" >/dev/null
sysctl -w "kernel.kptr_restrict=${KPTR_TARGET}" >/dev/null
sysctl -w kernel.perf_event_mlock_kb=2048 >/dev/null || true

cat >"${SYSCTL_DROPIN}" <<EOF
# Managed by atur scripts/perf-setup.sh
# Allow user-space CPU sampling and resolve kernel symbols in perf reports.
kernel.perf_event_paranoid = ${PARANOID_TARGET}
kernel.kptr_restrict = ${KPTR_TARGET}
kernel.perf_event_mlock_kb = 2048
EOF

echo "==> wrote ${SYSCTL_DROPIN}"
echo "==> after:"
echo "    kernel.perf_event_paranoid=$(cat /proc/sys/kernel/perf_event_paranoid)"
echo "    kernel.kptr_restrict=$(cat /proc/sys/kernel/kptr_restrict)"

# Sanity: kallsyms should show real addresses (not all zeros) when kptr_restrict=0.
if [[ "${KPTR_TARGET}" -eq 0 ]]; then
  sample="$(awk 'NR==1 {print $1; exit}' /proc/kallsyms)"
  if [[ "${sample}" == "0000000000000000" ]]; then
    echo "warning: /proc/kallsyms still masked; kernel samples may stay unresolved" >&2
  else
    echo "==> /proc/kallsyms readable (sample addr=${sample})"
  fi
fi

if ! command -v perf >/dev/null 2>&1; then
  echo "warning: perf not found in PATH" >&2
  KVER="$(uname -r)"
  echo "         try: apt install linux-tools-common linux-tools-${KVER}" >&2
else
  echo "==> $(perf version 2>&1 | head -1)"
fi

if [[ ! -d /opt/FlameGraph ]] && [[ ! -d "${HOME}/FlameGraph" ]]; then
  echo "==> tip: clone FlameGraph for SVG flames:"
  echo "         git clone https://github.com/brendangregg/FlameGraph ~/FlameGraph"
fi

echo
echo "perf setup complete. Re-run analytics so samples pick up kallsyms:"
echo "  make analytics"
echo "  make analytics-report"
