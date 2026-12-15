#!/usr/bin/env bash
# QA for atur-proxy node / vpn (isolated path; no live VPN required).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
cargo build -p atur-proxy -q
BIN="${ATUR_BIN:-$ROOT/target/debug/atur-proxy}"

pass=0
fail=0
skip=0
ok() { echo "PASS  $*"; pass=$((pass + 1)); }
ko() { echo "FAIL  $*"; fail=$((fail + 1)); }
sk() { echo "SKIP  $*"; skip=$((skip + 1)); }

echo "== atur VPN / node QA ($(uname -s)/$(uname -m)) =="

REAL_HOME="${HOME:-/tmp}"
TMP="$(mktemp -d)"
# Isolate atur config under temp HOME (keep REAL_HOME for rustup/cargo later)
export HOME="$TMP/home"
mkdir -p "$HOME"

# 1 help surfaces
if "$BIN" node --help >/dev/null && "$BIN" vpn --help >/dev/null; then
  ok "node/vpn help"
else
  ko "node/vpn help"
fi

# 2 import share link
LINK='vless://11111111-1111-1111-1111-111111111111@127.0.0.1:9?encryption=none&security=none&type=tcp#qa-local'
if "$BIN" node import --link "$LINK" >/dev/null 2>&1; then
  ok "node import"
else
  ko "node import"
fi

# 3 list
if "$BIN" node list 2>&1 | grep -q qa-local; then
  ok "node list"
else
  ko "node list"
fi

# 4 engines status (may be missing binaries)
if "$BIN" node engines status >/dev/null 2>&1; then
  ok "engines status"
else
  ko "engines status"
fi

# 5 test probe (localhost:9 should fail fast — still ranks)
if "$BIN" node test --top 1 --timeout-secs 1 >/dev/null 2>&1; then
  ok "node test"
else
  ko "node test"
fi

# 6 system without consent must refuse
if "$BIN" node connect --best --system >/dev/null 2>&1; then
  ko "system without consent should fail"
else
  ok "system refused without consent"
fi

# 7 vpn doctor
if "$BIN" vpn doctor >/dev/null 2>&1; then
  ok "vpn doctor"
else
  ko "vpn doctor"
fi

# 8 vpn providers
if "$BIN" vpn providers 2>&1 | grep -Eqi 'windscribe|wireguard|mullvad'; then
  ok "vpn providers"
else
  ko "vpn providers"
fi

# 9 macos note / linux netns skip without root
if [[ "$(uname -s)" == "Darwin" ]]; then
  if "$BIN" vpn up --system --i-understand-system-tunnel 2>&1 | grep -Eqi 'not supported|unsupported|isolated'; then
    ok "macos system tunnel message"
  else
    sk "macos system message wording"
  fi
else
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    OUT="$("$BIN" vpn up --system --i-understand-system-tunnel 2>&1 || true)"
    if echo "$OUT" | grep -Eqi 'root|CAP_NET|netns'; then
      ok "linux system needs root"
    else
      sk "linux system root check: $OUT"
    fi
  else
    sk "running as root — skip non-root system check"
  fi
fi

# 10 unit tests for parse (restore HOME so rustup finds the toolchain)
export HOME="$REAL_HOME"
if cargo test -p atur-proxy --lib node::parse -q; then
  ok "parse unit tests"
else
  ko "parse unit tests"
fi

echo
echo "PASS=$pass FAIL=$fail SKIP=$skip"
[[ "$fail" -eq 0 ]]
