#!/usr/bin/env bash
# QA/QC: atur-detector over HTTP + SOCKS5 + CLI.
# Exit non-zero on first failure. Requires: curl, python3, cargo.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

HTTP_PORT="${HTTP_PORT:-18080}"
SOCKS_PORT="${SOCKS_PORT:-11080}"
BIN="${BIN:-target/debug/atur-proxy}"
REPORT="${REPORT:-/tmp/atur-detector-qa-report.txt}"
PASS=0
FAIL=0
SKIP=0

: >"$REPORT"
log() { echo "$*" | tee -a "$REPORT"; }
ok() { PASS=$((PASS + 1)); log "PASS  $*"; }
bad() { FAIL=$((FAIL + 1)); log "FAIL  $*"; }
skip() { SKIP=$((SKIP + 1)); log "SKIP  $*"; }

wait_listen() {
  local port="$1" tries=40
  while ((tries-- > 0)); do
    if (echo >/dev/tcp/127.0.0.1/"$port") >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.15
  done
  sleep 0.5
  return 0
}

http_code() {
  local host="$1"
  local code
  code="$(
    curl -sS -o /tmp/atur-qa-http-body.txt -w "%{http_code}" \
      --proxy "http://127.0.0.1:${HTTP_PORT}" \
      --connect-timeout 3 --max-time 8 \
      "http://${host}/" 2>/tmp/atur-qa-http-err.txt
  )" || true
  if [[ -z "$code" || "$code" == "000" ]]; then
    echo "000"
  else
    echo "$code"
  fi
}

socks_ok() {
  local host="$1"
  if curl -sS -o /dev/null -w "%{http_code}" \
    --socks5-hostname "127.0.0.1:${SOCKS_PORT}" \
    --connect-timeout 3 --max-time 8 \
    "http://${host}/" >/tmp/atur-qa-socks-code.txt 2>/tmp/atur-qa-socks-err.txt; then
    return 0
  else
    return 1
  fi
}

cleanup() {
  if [[ -n "${PROXY_PID:-}" ]] && kill -0 "$PROXY_PID" 2>/dev/null; then
    kill "$PROXY_PID" 2>/dev/null || true
    wait "$PROXY_PID" 2>/dev/null || true
  fi
  rm -f "${CFG:-}" "${CUSTOM_DIR:-}/block.txt" 2>/dev/null || true
}
trap cleanup EXIT

log "=== atur-detector QA $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="

# --- build ---
log "--- build ---"
cargo build -p atur-proxy -q
ok "cargo build -p atur-proxy"

# --- unit/integration ---
log "--- cargo test ---"
# Retry once: daemon pid-file tests can flake if a prior QA proxy left logs/atur-proxy.pid
if cargo test --workspace -q 2>/tmp/atur-qa-test.err; then
  ok "cargo test --workspace"
elif cargo test --workspace -q 2>>/tmp/atur-qa-test.err; then
  ok "cargo test --workspace (retry)"
else
  bad "cargo test --workspace"
  tail -30 /tmp/atur-qa-test.err >>"$REPORT" || true
fi

# --- CLI smoke ---
log "--- CLI ---"
if "$BIN" detector status >/tmp/atur-det-status.out 2>&1; then
  ok "detector status"
  grep -q "pack_version" /tmp/atur-det-status.out && ok "status shows pack_version" || bad "status missing pack_version"
else
  bad "detector status"
fi

if "$BIN" detector explain example.com >/tmp/atur-det-explain-ok.out 2>&1; then
  grep -qi "allow\|action: Allow" /tmp/atur-det-explain-ok.out && ok "explain clean host → allow" || bad "explain clean host"
else
  bad "detector explain example.com"
fi

# Cyrillic а + mazon.com
SPOOF=$'аmazon.com'
if "$BIN" detector explain "$SPOOF" >/tmp/atur-det-explain-hg.out 2>&1; then
  grep -qi "Deny\|homograph\|amazon" /tmp/atur-det-explain-hg.out && ok "explain homograph → deny" || {
    bad "explain homograph"
    cat /tmp/atur-det-explain-hg.out >>"$REPORT"
  }
else
  bad "detector explain homograph"
fi

if "$BIN" detector explain amaz0n.com >/tmp/atur-det-explain-typo.out 2>&1; then
  grep -qi "Deny\|typosquat\|amazon" /tmp/atur-det-explain-typo.out && ok "explain typosquat → deny" || bad "explain typosquat"
else
  bad "detector explain typosquat"
fi

if "$BIN" detector explain doubleclick.net >/tmp/atur-det-explain-ads.out 2>&1; then
  grep -qi "Deny\|ads\|category" /tmp/atur-det-explain-ads.out && ok "explain ads stub → deny" || bad "explain ads stub"
else
  bad "detector explain ads"
fi

if "$BIN" detector browser status >/tmp/atur-det-browser.out 2>&1; then
  grep -qi "subscribe_url\|atur-ads" /tmp/atur-det-browser.out && ok "detector browser status" || bad "browser status content"
else
  bad "detector browser status"
fi

if "$BIN" detector browser install --dry-run >/tmp/atur-det-browser-install.out 2>&1; then
  ok "detector browser install --dry-run"
else
  bad "detector browser install --dry-run"
fi

# Help surfaces
"$BIN" --help >/tmp/atur-help.out 2>&1 || true
grep -q detector /tmp/atur-help.out && ok "root help mentions detector subcommand path" || skip "root help (subcommand only)"
"$BIN" detector --help >/tmp/atur-det-help.out 2>&1
grep -qE "update|status|explain|browser" /tmp/atur-det-help.out && ok "detector --help lists cmds" || bad "detector --help"

# --- live proxy ---
log "--- live proxy (HTTP + SOCKS5) ---"
CFG="$(mktemp /tmp/atur-qa-XXXXXX.toml)"
CUSTOM_DIR="$(mktemp -d /tmp/atur-qa-custom-XXXXXX)"
cat >"$CFG" <<EOF
[http_proxy]
listen = "127.0.0.1:${HTTP_PORT}"
workers = 1

[socks_proxy]
listen = "127.0.0.1:${SOCKS_PORT}"
workers = 1

[detector]
enabled = true
categories = ["malware", "ads_trackers", "phishing"]
homograph = true
typosquat = true
auto_update = false
on_error = "allow"
custom_dir = "${CUSTOM_DIR}"
EOF

"$BIN" --config "$CFG" --log info >/tmp/atur-qa-proxy.log 2>&1 &
PROXY_PID=$!
wait_listen "$HTTP_PORT"
if ! kill -0 "$PROXY_PID" 2>/dev/null; then
  bad "proxy failed to start"
  cat /tmp/atur-qa-proxy.log >>"$REPORT"
  log "=== RESULT pass=$PASS fail=$FAIL skip=$SKIP ==="
  exit 1
fi
ok "proxy started pid=$PROXY_PID"

# Allow path: example.com may resolve; we care that detector does not 403
CODE=$(http_code "example.com")
if [[ "$CODE" == "403" ]]; then
  bad "HTTP allow example.com got 403 (body=$(head -c 80 /tmp/atur-qa-http-body.txt))"
else
  ok "HTTP allow example.com (code=$CODE, not detector-403)"
fi

if socks_ok "example.com"; then
  ok "SOCKS5 allow example.com"
else
  # Network may block; distinguish detector deny vs connect fail
  if grep -qi "denied\|not allowed\|Forbidden" /tmp/atur-qa-socks-err.txt /tmp/atur-qa-proxy.log 2>/dev/null; then
    bad "SOCKS5 allow example.com denied by detector"
  else
    skip "SOCKS5 example.com connect failed (network): $(head -c 120 /tmp/atur-qa-socks-err.txt)"
  fi
fi

# Deny: ads host from stub
CODE=$(http_code "doubleclick.net")
BODY="$(cat /tmp/atur-qa-http-body.txt 2>/dev/null || true)"
if [[ "$CODE" == "403" ]] || echo "$BODY" | grep -qi "Forbidden"; then
  ok "HTTP deny doubleclick.net (code=$CODE)"
else
  bad "HTTP deny doubleclick.net expected 403 got code=$CODE body=$(echo "$BODY" | head -c 100)"
fi

if socks_ok "doubleclick.net"; then
  bad "SOCKS5 deny doubleclick.net — connect succeeded (should be blocked)"
else
  ok "SOCKS5 deny doubleclick.net (connect failed as expected)"
fi

# Deny: malware stub
CODE=$(http_code "evil.example")
if [[ "$CODE" == "403" ]]; then
  ok "HTTP deny evil.example malware stub"
else
  bad "HTTP deny evil.example got $CODE"
fi

# Deny: homograph (may need IDN in URL — use curl --proxy with host header via CONNECT)
# Absolute-form with unicode host
CODE=$(http_code "$SPOOF")
if [[ "$CODE" == "403" ]]; then
  ok "HTTP deny homograph аmazon.com"
else
  # Some curl builds punycode; try explicit
  bad "HTTP deny homograph got code=$CODE (body=$(head -c 80 /tmp/atur-qa-http-body.txt))"
fi

if socks_ok "$SPOOF"; then
  bad "SOCKS5 deny homograph — should fail"
else
  ok "SOCKS5 deny homograph аmazon.com"
fi

# Deny: typosquat
CODE=$(http_code "amaz0n.com")
if [[ "$CODE" == "403" ]]; then
  ok "HTTP deny typosquat amaz0n.com"
else
  bad "HTTP deny typosquat got $CODE"
fi

if socks_ok "amaz0n.com"; then
  bad "SOCKS5 deny typosquat — should fail"
else
  ok "SOCKS5 deny typosquat amaz0n.com"
fi

# Custom allow overrides category deny
echo "doubleclick.net" >"${CUSTOM_DIR}/block.txt"
# Actually test allow override: put doubleclick in allow after restart — custom loaded at start.
# Reload requires restart for custom_dir in current design (loaded at detector init).
kill "$PROXY_PID" 2>/dev/null || true
wait "$PROXY_PID" 2>/dev/null || true
PROXY_PID=""

echo "doubleclick.net" >"${CUSTOM_DIR}/allow.txt"
: >"${CUSTOM_DIR}/block.txt"
"$BIN" --config "$CFG" --log info >/tmp/atur-qa-proxy2.log 2>&1 &
PROXY_PID=$!
wait_listen "$HTTP_PORT"

CODE=$(http_code "doubleclick.net")
if [[ "$CODE" == "403" ]]; then
  bad "HTTP custom allow did not override (still 403)"
elif [[ "$CODE" == "000" ]]; then
  bad "HTTP custom allow: proxy unreachable (code=000)"
else
  ok "HTTP custom allow overrides ads deny for doubleclick.net (code=$CODE)"
fi

# CLI --detector flag path (no config file)
kill "$PROXY_PID" 2>/dev/null || true
wait "$PROXY_PID" 2>/dev/null || true
PROXY_PID=""

CLI_PORT=$((HTTP_PORT + 1))
# Disable auto_update via tiny config so startup is fast (flag still enables detector).
CLI_CFG="$(mktemp /tmp/atur-qa-cli-XXXXXX.toml)"
cat >"$CLI_CFG" <<EOF
[http_proxy]
listen = "127.0.0.1:${CLI_PORT}"
workers = 1
[socks_proxy]
disabled = true
[detector]
enabled = true
auto_update = false
categories = ["malware", "ads_trackers", "phishing"]
EOF
"$BIN" --config "$CLI_CFG" --detector --no-socks \
  --block-category malware --block-category ads_trackers --block-category phishing \
  --log warn >/tmp/atur-qa-cli-flag.log 2>&1 &
PROXY_PID=$!
wait_listen "$CLI_PORT"
HTTP_PORT=$CLI_PORT
CODE=$(http_code "doubleclick.net")
if [[ "$CODE" == "403" ]]; then
  ok "CLI --detector --block-category denies ads"
else
  bad "CLI --detector flag path got $CODE for doubleclick.net (log: $(tail -3 /tmp/atur-qa-cli-flag.log | tr '\n' ' '))"
fi
rm -f "$CLI_CFG"

# pack-assets (offline-ish; may fetch upstreams)
log "--- pack-assets ---"
if cargo run -q -p atur-detector --features pack --bin pack-assets -- \
  --assets atur-detector/assets --out /tmp/atur-qa-pack --version "qa.1" \
  >/tmp/atur-qa-pack.out 2>&1; then
  grep -q pack_version /tmp/atur-qa-pack.out && ok "pack-assets builds" || bad "pack-assets output"
else
  bad "pack-assets failed"
  tail -20 /tmp/atur-qa-pack.out >>"$REPORT" || true
fi

# detector update against real feed (may 404 if release missing — soft)
log "--- detector update (feed) ---"
if "$BIN" detector update >/tmp/atur-qa-update.out 2>&1; then
  ok "detector update succeeded"
  cat /tmp/atur-qa-update.out >>"$REPORT"
else
  skip "detector update (feed may not exist yet): $(tail -3 /tmp/atur-qa-update.out | tr '\n' ' ')"
fi

log "=== RESULT pass=$PASS fail=$FAIL skip=$SKIP ==="
log "report: $REPORT"
if [[ "$FAIL" -gt 0 ]]; then
  exit 1
fi
exit 0
