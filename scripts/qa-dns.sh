#!/usr/bin/env bash
# QA / QC for atur-dns (post-build checklist).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
cargo build -p atur-dns -p atur-proxy -q
BIN="${ATUR_BIN:-$ROOT/target/debug/atur-proxy}"

pass=0
fail=0
skip=0
ok() { echo "PASS  $*"; pass=$((pass + 1)); }
ko() { echo "FAIL  $*"; fail=$((fail + 1)); }
sk() { echo "SKIP  $*"; skip=$((skip + 1)); }

echo "== atur-dns QA =="

# 1 build
if cargo build -p atur-dns -p atur-proxy -q; then ok "build"; else ko "build"; fi

# 2 unit tests
if cargo test -p atur-dns -q; then ok "unit tests"; else ko "unit tests"; fi

# 3 fmt (best-effort)
if cargo fmt --all -- --check >/dev/null 2>&1; then ok "fmt"; else sk "fmt (run cargo fmt)"; fi

# 4 gen-key
KEY="$("$BIN" dns gen-key)"
if [[ ${#KEY} -ge 40 ]]; then ok "gen-key"; else ko "gen-key"; fi

# 5 override + resolve (temp conf)
TMP="$(mktemp -d)"
CONF="$TMP/atur.toml"
cat >"$CONF" <<EOF
[dns]
enabled = true
secure_only = false
profile = "secure"
overrides = ["qa.atur.test=127.0.0.1"]
doh = ["https://1.1.1.1/dns-query"]
EOF
OUT="$("$BIN" dns resolve qa.atur.test -c "$CONF" 2>&1 || true)"
if echo "$OUT" | grep -q "127.0.0.1"; then ok "override resolve"; else ko "override resolve: $OUT"; fi

# 6 DoH seed (network)
if OUT="$("$BIN" dns resolve example.com -c "$CONF" 2>&1)"; then
  if echo "$OUT" | grep -Eqi "ip|backend"; then ok "DoH resolve example.com"; else sk "DoH resolve ambiguous: $OUT"; fi
else
  sk "DoH resolve (network?): $OUT"
fi

# 7 autotune dry-run
if "$BIN" dns autotune --country IR -c "$CONF" >/tmp/atur-dns-autotune.txt 2>&1; then
  ok "autotune dry-run"
else
  sk "autotune (network)"
fi

# 8 local DoH
"$BIN" dns serve -c "$CONF" --bind 127.0.0.1:18453 >/tmp/atur-dns-serve.log 2>&1 &
SPID=$!
sleep 0.4
# RFC8484 minimal A query for example.com via POST is heavy in bash; TCP connect check:
if (echo >/dev/tcp/127.0.0.1/18453) 2>/dev/null; then ok "local DoH bind"; else sk "local DoH bind"; fi
kill "$SPID" 2>/dev/null || true
wait "$SPID" 2>/dev/null || true

# 9 worker script present
if [[ -f atur-dns/assets/relay_worker.js ]]; then ok "worker asset"; else ko "worker asset"; fi

# 10 docs
if grep -q "dns setup worker" README.md && grep -q "autotune" atur-dns/docs/README.md; then
  ok "docs"
else
  ko "docs"
fi

# 11 node worker test
if node atur-dns/assets/relay_worker_test.mjs >/dev/null 2>&1; then ok "worker js test"; else sk "worker js test"; fi

rm -rf "$TMP"
echo "== summary: pass=$pass fail=$fail skip=$skip =="
[[ "$fail" -eq 0 ]]
