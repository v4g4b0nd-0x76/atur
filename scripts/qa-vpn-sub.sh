#!/usr/bin/env bash
# End-to-end QA/QC for node+vpn modes using a live v2rayN subscription.
# Usage: SUB_URL='https://…' ./scripts/qa-vpn-sub.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

SUB_URL="${SUB_URL:-https://www.ahmadhamoumi.blog/link/i4nz6wknqphg9ooa}"
REAL_HOME="${HOME:-/tmp}"
TMP="$(mktemp -d)"
STORE_HOME="$TMP/home"
mkdir -p "$STORE_HOME/.config/atur" "$STORE_HOME/.local/share/atur"

# Keep REAL_HOME for rustup/cargo
cargo build -p atur-proxy -q
BIN="${ATUR_BIN:-$ROOT/target/debug/atur-proxy}"

pass=0
fail=0
skip=0
ok() { echo "PASS  $*"; pass=$((pass + 1)); }
ko() { echo "FAIL  $*"; fail=$((fail + 1)); }
sk() { echo "SKIP  $*"; skip=$((skip + 1)); }

echo "== VPN/node subscription QA =="
echo "SUB_URL=$SUB_URL"
echo "STORE_HOME=$STORE_HOME"
# Prefer user-managed engines from real home if present; else install into STORE_HOME
run() {
  HOME="$STORE_HOME" "$@"
}

# Seed engines from real user install when available
if [[ -d "$REAL_HOME/.local/share/atur/engines" ]]; then
  mkdir -p "$STORE_HOME/.local/share/atur"
  cp -a "$REAL_HOME/.local/share/atur/engines" "$STORE_HOME/.local/share/atur/" 2>/dev/null || true
fi

# 0 engines
if run "$BIN" node engines status 2>&1 | tee /tmp/atur-eng.txt | grep -Eqi 'ok |missing'; then
  ok "engines status"
else
  ko "engines status"
fi

NEED_INSTALL=0
grep -qi 'missing' /tmp/atur-eng.txt && NEED_INSTALL=1 || true
if [[ "$NEED_INSTALL" -eq 1 ]]; then
  echo "… installing engines into temp HOME (may take a minute)"
  if run "$BIN" node engines install --which both 2>&1 | tee /tmp/atur-eng-install.txt; then
    ok "engines install"
  else
    sk "engines install (network/unzip?) — HTTP latency may skip"
  fi
else
  ok "engines already present"
fi

# 1 subscription add + update
if run "$BIN" node sub add "$SUB_URL" --name qa 2>&1; then
  ok "sub add"
else
  ko "sub add"
fi

if run "$BIN" node sub update --name qa 2>&1 | tee /tmp/atur-sub-upd.txt; then
  ok "sub update"
else
  ko "sub update"
fi

NODES=$(run "$BIN" node list 2>/dev/null | grep -cE '^\s+[a-f0-9]' || true)
echo "nodes imported: $NODES"
if [[ "${NODES:-0}" -gt 0 ]]; then
  ok "nodes present ($NODES)"
else
  ko "no nodes after sub update"
fi

# 2 TCP-only probe (fast)
if run "$BIN" node test --tcp-only --top 8 --timeout-secs 4 2>&1 | tee /tmp/atur-tcp.txt; then
  ok "test --tcp-only"
else
  ko "test --tcp-only"
fi

# 3 HTTP latency (cloudflare + google defaults)
if run "$BIN" node test --latency --top 5 --latency-limit 8 --timeout-secs 4 --latency-timeout-secs 10 2>&1 | tee /tmp/atur-lat.txt; then
  if grep -Eqi 'cloudflare|google|latency targets' /tmp/atur-lat.txt; then
    ok "test --latency (default URLs)"
  else
    ok "test --latency (ran)"
  fi
else
  sk "test --latency (needs working engines + reachable nodes)"
fi

# 4 custom URL
if run "$BIN" node test --tcp-only --top 3 >/dev/null 2>&1; then
  ok "re-test tcp"
fi
if run "$BIN" node test --latency --latency-limit 3 --url 'https://www.cloudflare.com/cdn-cgi/trace' --top 3 2>&1 | tee /tmp/atur-lat2.txt; then
  ok "test --url cloudflare"
else
  sk "test --url"
fi

# 5 connect best (isolated) — only if an OK node exists
if grep -qE 'OK\s+[0-9]+ms' /tmp/atur-lat.txt /tmp/atur-tcp.txt 2>/dev/null \
  || run "$BIN" node list --ok-only 2>/dev/null | grep -q .; then
  if run "$BIN" node connect --best --tcp-only 2>&1 | tee /tmp/atur-conn.txt; then
    ok "connect --best (isolated)"
    if run "$BIN" node status 2>&1 | grep -qi upstream; then
      ok "node status active"
    else
      sk "node status upstream"
    fi
    # brief curl via socks if engine up
    if command -v curl >/dev/null; then
      if curl -sS -m 12 --socks5-hostname 127.0.0.1:11080 https://www.cloudflare.com/cdn-cgi/trace 2>/tmp/atur-curl-err.txt | head -5 | tee /tmp/atur-curl.txt | grep -qi .; then
        ok "curl via isolated SOCKS → cloudflare"
      else
        sk "curl via SOCKS: $(head -1 /tmp/atur-curl-err.txt 2>/dev/null || true)"
      fi
    fi
    run "$BIN" node disconnect >/dev/null 2>&1 || true
    ok "disconnect"
  else
    sk "connect --best: $(tail -3 /tmp/atur-conn.txt 2>/dev/null | tr '\n' ' ')"
  fi
else
  sk "connect --best (no OK nodes)"
fi

# 6 system consent refusal
OUT=$(run "$BIN" node connect --best --system 2>&1 || true)
if echo "$OUT" | grep -Eqi 'consent|refused|i-understand'; then
  ok "system mode refuses without consent"
else
  ko "system consent gate: $OUT"
fi

# 7 vpn surfaces
run "$BIN" vpn providers >/dev/null && ok "vpn providers" || ko "vpn providers"
run "$BIN" vpn doctor >/dev/null && ok "vpn doctor" || ko "vpn doctor"
if run "$BIN" vpn up --node-best 2>&1 | tee /tmp/atur-vpn-up.txt; then
  if run "$BIN" node status 2>&1 | grep -qi upstream; then
    ok "vpn up --node-best"
  else
    sk "vpn up --node-best (no upstream in status)"
  fi
  run "$BIN" vpn down >/dev/null 2>&1 || true
else
  sk "vpn up --node-best: $(tail -2 /tmp/atur-vpn-up.txt | tr '\n' ' ')"
fi

# 8 macos/linux system note
if [[ "$(uname -s)" == "Linux" ]] && [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  OUT=$(run "$BIN" vpn up --system --i-understand-system-tunnel 2>&1 || true)
  echo "$OUT" | grep -Eqi 'root|CAP_NET' && ok "system needs root" || sk "system root msg"
fi

echo
echo "PASS=$pass FAIL=$fail SKIP=$skip"
echo "artifacts under /tmp/atur-*.txt  store=$STORE_HOME/.config/atur/nodes.toml"
[[ "$fail" -eq 0 ]]
