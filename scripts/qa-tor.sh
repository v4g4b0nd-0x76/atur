#!/usr/bin/env bash
# QA/QC managed Tor modes one by one (process + torrc + SOCKS bind).
# Egress health is soft: under censorship Tor may bind SOCKS but not bootstrap.
#
# Usage:
#   ./scripts/qa-tor.sh
#   ATUR_OBFS4_BRIDGE='obfs4 …' ATUR_WEBTUNNEL_BRIDGE='webtunnel …' ./scripts/qa-tor.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [[ -n "${ATUR_BIN:-}" ]]; then
  ATUR=("$ATUR_BIN")
elif [[ -x "$ROOT/target/debug/atur-proxy" ]]; then
  ATUR=("$ROOT/target/debug/atur-proxy")
elif command -v atur-proxy >/dev/null 2>&1; then
  ATUR=("$(command -v atur-proxy)")
elif [[ -x "$HOME/.local/bin/atur-proxy" ]]; then
  ATUR=("$HOME/.local/bin/atur-proxy")
else
  ATUR=(cargo run -q -p atur-proxy --)
fi

pass=0
fail=0
skip=0
soft=0

ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
ko() { echo "  FAIL  $*"; fail=$((fail + 1)); }
sk() { echo "  SKIP  $*"; skip=$((skip + 1)); }
sf() { echo "  SOFT  $*"; soft=$((soft + 1)); }

section() { echo; echo "== $* =="; }

socks_up() {
  "${ATUR[@]}" tor status 2>/dev/null | grep -q 'socks_listening: yes'
}

mode_is() {
  local want="$1"
  "${ATUR[@]}" tor status 2>/dev/null | grep -q "mode: ${want}"
}

run_mode() {
  local mode="$1"
  shift
  section "mode: $mode"
  "${ATUR[@]}" tor down >/dev/null 2>&1 || true
  if ! "${ATUR[@]}" tor up "$@" --no-check; then
    ko "$mode up"
    "${ATUR[@]}" tor down >/dev/null 2>&1 || true
    return 0
  fi
  if ! mode_is "$mode"; then
    ko "$mode store mode mismatch"
  elif ! socks_up; then
    ko "$mode socks not listening"
  else
    ok "$mode process+socks"
  fi
  # Soft egress probe (may fail under TLS/broker censorship)
  if "${ATUR[@]}" tor check >/dev/null 2>&1; then
    ok "$mode egress health"
  else
    sf "$mode egress (SOCKS up; bootstrap/broker blocked on this network?)"
  fi
  "${ATUR[@]}" tor status || true
  "${ATUR[@]}" tor down >/dev/null 2>&1 || true
  sleep 1
}

section "unit tests (tor module)"
if cargo test -p atur-proxy --lib help::tor -q; then
  ok "cargo test help::tor"
else
  ko "cargo test help::tor"
fi

section "doctor"
"${ATUR[@]}" tor doctor || true

section "binaries"
if command -v tor >/dev/null 2>&1 || [[ -x /usr/bin/tor ]] || [[ -x /usr/sbin/tor ]]; then
  ok "tor binary present"
else
  ko "tor missing — sudo apt install tor"
fi

PT=""
for cand in \
  "$HOME/.local/share/atur/tor/bin/lyrebird" \
  "$(command -v lyrebird 2>/dev/null || true)" \
  "$(command -v snowflake-client 2>/dev/null || true)" \
  "$(command -v obfs4proxy 2>/dev/null || true)"; do
  if [[ -n "$cand" && -x "$cand" ]]; then
    PT="$cand"
    break
  fi
done
if [[ -n "$PT" ]]; then
  ok "PT present: $PT"
else
  sk "PT missing — run: ${ATUR[*]} tor install-pt"
fi

# 1) vanilla
if command -v tor >/dev/null 2>&1 || [[ -x /usr/bin/tor ]] || [[ -x /usr/sbin/tor ]]; then
  run_mode vanilla --vanilla
else
  sk "vanilla (no tor)"
fi

# 2) snowflake
if [[ -n "$PT" ]]; then
  run_mode snowflake --snowflake
else
  sk "snowflake (no PT)"
fi

# 3) obfs4
if [[ -n "${ATUR_OBFS4_BRIDGE:-}" ]]; then
  if [[ -n "$PT" ]]; then
    run_mode obfs4 --obfs4 --bridge "$ATUR_OBFS4_BRIDGE"
  else
    sk "obfs4 (no PT)"
  fi
elif [[ -n "$PT" ]]; then
  # Structural sample (legacy public bridge — may be dead; still validates torrc/PT)
  SAMPLE='obfs4 38.229.1.78:80 C8CBDB2464FC9804A69531437BCF2BE21B55EA2A cert=Hmyfd2ev46gGLYGlVeTVwOu43/4V6ZapAdGj7Yjq5JlTG31BAVrHXNhaUwKxIdCpRJDHDg iat-mode=0'
  section "mode: obfs4 (structural sample bridge)"
  "${ATUR[@]}" tor down >/dev/null 2>&1 || true
  if "${ATUR[@]}" tor up --obfs4 --bridge "$SAMPLE" --no-check \
    && mode_is obfs4 && socks_up \
    && grep -q 'ClientTransportPlugin obfs4' "$HOME/.local/share/atur/tor/torrc"; then
    ok "obfs4 torrc+socks+CTP"
  else
    ko "obfs4 structural"
  fi
  "${ATUR[@]}" tor down >/dev/null 2>&1 || true
else
  sk "obfs4 (no PT)"
fi

# 4) webtunnel
if [[ -n "${ATUR_WEBTUNNEL_BRIDGE:-}" ]]; then
  if [[ -n "$PT" ]]; then
    run_mode webtunnel --webtunnel --bridge "$ATUR_WEBTUNNEL_BRIDGE"
  else
    sk "webtunnel (no PT)"
  fi
elif [[ -n "$PT" ]]; then
  SAMPLE='webtunnel 192.0.2.5:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://example.com/path ver=0.0.1'
  section "mode: webtunnel (structural sample bridge)"
  "${ATUR[@]}" tor down >/dev/null 2>&1 || true
  if "${ATUR[@]}" tor up --webtunnel --bridge "$SAMPLE" --no-check \
    && mode_is webtunnel && socks_up \
    && grep -q 'ClientTransportPlugin webtunnel' "$HOME/.local/share/atur/tor/torrc"; then
    ok "webtunnel torrc+socks+CTP"
  else
    ko "webtunnel structural"
  fi
  "${ATUR[@]}" tor down >/dev/null 2>&1 || true
else
  sk "webtunnel (no PT)"
fi

# 5) CLI validation
section "cli validation"
out="$("${ATUR[@]}" tor up --obfs4 2>&1 || true)"
if echo "$out" | grep -qi 'bridge'; then
  ok "obfs4 rejects missing --bridge"
else
  ko "obfs4 missing-bridge error"
fi
out="$("${ATUR[@]}" tor up --webtunnel 2>&1 || true)"
if echo "$out" | grep -qi 'bridge'; then
  ok "webtunnel rejects missing --bridge"
else
  ko "webtunnel missing-bridge error"
fi

section "summary"
echo "  pass=$pass fail=$fail soft=$soft skip=$skip"
if [[ "$fail" -gt 0 ]]; then
  exit 1
fi
exit 0
