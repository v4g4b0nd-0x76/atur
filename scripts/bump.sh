#!/usr/bin/env bash
# Semver bump for workspace.package.version in Cargo.toml
#
#   ./scripts/bump.sh patch|minor|major
#   PUSH=1 ./scripts/bump.sh patch    # also git push + push tag (triggers release.yml)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

kind="${1:-}"
[[ "$kind" == "patch" || "$kind" == "minor" || "$kind" == "major" ]] \
  || { echo "usage: $0 patch|minor|major" >&2; exit 1; }

toml="Cargo.toml"
line="$(grep -E '^version\s*=' "$toml" | head -1)"
cur="$(echo "$line" | sed -E 's/.*"([^"]+)".*/\1/')"
IFS=. read -r major minor patch <<<"$cur"

case "$kind" in
  patch) patch=$((patch + 1)) ;;
  minor) minor=$((minor + 1)); patch=0 ;;
  major) major=$((major + 1)); minor=0; patch=0 ;;
esac
next="${major}.${minor}.${patch}"
tag="v${next}"

echo "==> ${cur} → ${next} (${tag})"

# Replace first workspace version = "…" only
python3 - "$toml" "$next" <<'PY'
import re, sys
path, ver = sys.argv[1], sys.argv[2]
text = open(path).read()
new, n = re.subn(r'(?m)^(version\s*=\s*")([^"]+)(")', rf'\g<1>{ver}\g<3>', text, count=1)
if n != 1:
    sys.exit(f"expected 1 version= replacement, got {n}")
open(path, "w").write(new)
PY

git add Cargo.toml
# Cargo.lock may record package versions for workspace members
if grep -q "name = \"atur-proxy\"" Cargo.lock 2>/dev/null; then
  cargo metadata --format-version 1 >/dev/null 2>&1 || true
  git add Cargo.lock 2>/dev/null || true
fi

git commit -m "chore: release ${tag}"
git tag -a "${tag}" -m "release ${tag}"

echo "==> created commit + tag ${tag}"
echo "    push with: git push && git push origin ${tag}"
echo "    or:        PUSH=1 $0 ${kind}"

if [[ "${PUSH:-}" == "1" ]]; then
  git push
  git push origin "${tag}"
  echo "==> pushed; Release workflow should start for ${tag}"
fi
