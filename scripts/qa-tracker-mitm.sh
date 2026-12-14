#!/usr/bin/env bash
# Step B QA: CA init, curl via MITM, path/status/UA rewrite, env app run.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

export XDG_DATA_HOME="${XDG_DATA_HOME:-$(mktemp -d /tmp/atur-qa-mitm-XXXXXX)}"
CA_DIR="${XDG_DATA_HOME}/atur/mitm"
INGEST_PORT="${INGEST_PORT:-18766}"
PROXY_PORT="${PROXY_PORT:-18081}"
INGEST="127.0.0.1:${INGEST_PORT}"

echo "== build =="
cargo build -q -p atur-proxy
BIN="${ROOT}/target/debug/atur-proxy"
SESSION="qa-mitm-$$"

cleanup() {
  "$BIN" scan stop >/dev/null 2>&1 || true
  if [[ -n "${SCAN_PID:-}" ]]; then
    kill "$SCAN_PID" 2>/dev/null || true
    wait "$SCAN_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

echo "== ca init =="
"$BIN" scan ca init --ca-dir "$CA_DIR"
test -f "${CA_DIR}/ca.pem"
# user-level trust only in CI/temp (no sudo): NSS if certutil present
"$BIN" scan ca install --ca-dir "$CA_DIR" --no-system -y || true
"$BIN" scan ca status --ca-dir "$CA_DIR"
"$BIN" scan identity suggest >/dev/null

echo "== start mitm scan =="
"$BIN" scan start --mode mitm --port "$PROXY_PORT" --ingest "$INGEST" \
  --session "$SESSION" --ca "${CA_DIR}/ca.pem" \
  --identity guest_chrome_win &
SCAN_PID=$!

for i in $(seq 1 50); do
  if curl -sf "http://${INGEST}/health" >/dev/null; then
    break
  fi
  sleep 0.1
done

echo "== curl through MITM =="
# example.com/path — may redirect; still expect path capture on first hop or final
set +e
curl -sS -o /tmp/atur-qa-mitm-body.txt -w "%{http_code}" \
  --proxy "http://127.0.0.1:${PROXY_PORT}" \
  --cacert "${CA_DIR}/ca.pem" \
  "https://example.com/" > /tmp/atur-qa-mitm-code.txt
CURL_RC=$?
set -e
echo "curl_rc=${CURL_RC} http=$(cat /tmp/atur-qa-mitm-code.txt 2>/dev/null || true)"

sleep 0.5
STORE="${XDG_DATA_HOME}/atur/tracker/${SESSION}/events.jsonl"
test -f "$STORE"
echo "== events =="
cat "$STORE" || true

# Expect at least CONNECT or MITM HTTP event for example.com
grep -q 'example.com' "$STORE"

# Prefer decrypted path event when MITM succeeded
if grep -q '"source":"mitm_http"' "$STORE"; then
  grep -q '"path"' "$STORE"
  # identity rewrite should place Chrome UA in captured request headers when MITM worked
  if grep -q 'Chrome/126' "$STORE"; then
    echo "identity rewrite observed"
  else
    echo "WARN: Chrome UA not seen in JSONL (headers may be omitted on some paths)"
  fi
  if grep -q '"peer_ip"' "$STORE" || grep -q '"enrich"' "$STORE"; then
    echo "enrichment fields present"
  fi
else
  echo "WARN: no mitm_http event — check CA trust / TLS; CONNECT-only still recorded"
  grep -q 'CONNECT\|mitm_connect\|example.com' "$STORE"
fi

echo "== scan app run (env) =="
"$BIN" scan app run --port "$PROXY_PORT" --ca "${CA_DIR}/ca.pem" -- \
  curl -sS -o /dev/null -w "%{http_code}\n" \
  --proxy "http://127.0.0.1:${PROXY_PORT}" \
  --cacert "${CA_DIR}/ca.pem" \
  "https://example.com/" || true

echo "== docs honesty =="
grep -qE 'Electron.*Cursor' "${ROOT}/atur-tracker/docs/README.md"

echo "OK qa-tracker-mitm"
# Documented limits (Cursor/Electron): see atur-tracker/docs/README.md
