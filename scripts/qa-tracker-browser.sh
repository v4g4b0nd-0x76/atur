#!/usr/bin/env bash
# Step A QA: ingest companion-shaped events, assert JSONL + colors/tags/filters.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

export XDG_DATA_HOME="${XDG_DATA_HOME:-$(mktemp -d /tmp/atur-qa-browser-XXXXXX)}"
INGEST_PORT="${INGEST_PORT:-18765}"
PROXY_PORT="${PROXY_PORT:-18080}"
INGEST="127.0.0.1:${INGEST_PORT}"

echo "== build =="
cargo build -q -p atur-proxy

BIN="${ROOT}/target/debug/atur-proxy"
SESSION="qa-browser-$$"

cleanup() {
  "$BIN" scan stop >/dev/null 2>&1 || true
  if [[ -n "${SCAN_PID:-}" ]]; then
    kill "$SCAN_PID" 2>/dev/null || true
    wait "$SCAN_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

echo "== scan browser install =="
"$BIN" scan browser install --ingest "http://${INGEST}/ingest"

echo "== start scan (browser mode) =="
"$BIN" scan start --mode browser --port "$PROXY_PORT" --ingest "$INGEST" \
  --session "$SESSION" --match 'example|googlesyndication|httpbin|ads' &
SCAN_PID=$!

for i in $(seq 1 50); do
  if curl -sf "http://${INGEST}/health" >/dev/null; then
    break
  fi
  sleep 0.1
done
curl -sf "http://${INGEST}/health" >/dev/null

ORIGIN="https://fixture.example"
echo "== post companion events =="
curl -sf -X POST "http://${INGEST}/ingest" -H 'Content-Type: application/json' -d "[
  {\"url\":\"https://fixture.example/app.js\",\"method\":\"GET\",\"status\":200,\"duration_ms\":12,\"tabOrigin\":\"${ORIGIN}\",\"tabId\":1},
  {\"url\":\"https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js\",\"method\":\"GET\",\"status\":200,\"duration_ms\":40,\"tabOrigin\":\"${ORIGIN}\",\"tabId\":1},
  {\"url\":\"https://totally-unrelated.test/tracker.gif\",\"method\":\"GET\",\"status\":204,\"tabOrigin\":\"https://other.test\",\"tabId\":2}
]"

sleep 0.3
STORE="${XDG_DATA_HOME}/atur/tracker/${SESSION}/events.jsonl"
test -f "$STORE"
echo "== assert JSONL =="
grep -q 'fixture.example/app.js' "$STORE"
grep -q 'googlesyndication' "$STORE"
grep -q 'tab_origin' "$STORE" || grep -q 'fixture.example' "$STORE"
# noise host should be dropped by --match
if grep -q 'totally-unrelated.test' "$STORE"; then
  echo "FAIL: match filter did not drop totally-unrelated.test" >&2
  exit 1
fi
# tags/colors present after decorate
grep -q '"tags"' "$STORE"
grep -q '"color"' "$STORE"

echo "== export =="
OUT="$(mktemp /tmp/atur-qa-export-XXXXXX.html)"
"$BIN" scan export --session "$SESSION" --format html -o "$OUT"
grep -q 'atur scan' "$OUT"

# Optional live browser smoke (skip if no firefox)
FIXTURE="file://${ROOT}/atur-tracker/fixtures/scan-demo.html"
if command -v firefox >/dev/null 2>&1; then
  echo "== optional firefox clean launch =="
  "$BIN" scan browser launch --firefox --clean --url "$FIXTURE" --proxy-port "$PROXY_PORT" || true
  sleep 2
else
  echo "(skip firefox launch — not installed)"
fi

echo "OK qa-tracker-browser"
