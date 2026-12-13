#!/usr/bin/env bash
# Build release proxy bench and print req/s on this machine.
#
# Usage:
#   ./scripts/bench-http-proxy.sh [CONCURRENCY] [DURATION_SECS]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CONCURRENCY="${1:-32}"
DURATION="${2:-5}"

cd "$ROOT"
echo "building release example..."
cargo build -p atur-proxy --release --example bench_http_proxy

echo
echo "running bench (concurrency=${CONCURRENCY}, duration=${DURATION}s)..."
./target/release/examples/bench_http_proxy "$CONCURRENCY" "$DURATION"
