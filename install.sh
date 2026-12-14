#!/usr/bin/env bash
# Install atur-proxy from GitHub Releases.
#
#   curl -fsSL https://github.com/v4g4b0nd-0x76/atur/releases/latest/download/install.sh | sh
#   wget -qO- https://github.com/v4g4b0nd-0x76/atur/releases/latest/download/install.sh | sh
#
# Env:
#   ATUR_VERSION   tag without requiring leading v match (e.g. 0.0.1 or v0.0.1); default: latest
#   ATUR_REPO      owner/name (default: v4g4b0nd-0x76/atur)
#   ATUR_BIN       binary name (default: atur-proxy)
#   INSTALL_DIR    install directory (default: ~/.local/bin)
#   ATUR_DRY_RUN   if set, print actions only

set -euo pipefail

REPO="${ATUR_REPO:-v4g4b0nd-0x76/atur}"
BIN="${ATUR_BIN:-atur-proxy}"
INSTALL_DIR="${INSTALL_DIR:-${HOME}/.local/bin}"
VERSION_IN="${ATUR_VERSION:-}"
DRY_RUN="${ATUR_DRY_RUN:-}"

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
info() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "need \`$1\` on PATH"
}

download() {
  local url="$1" out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 "$url" -o "$out"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" "$url"
  else
    die "need curl or wget"
  fi
}

http_get() {
  local url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 "$url"
  else
    wget -qO- "$url"
  fi
}

detect_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64 | amd64) echo "x86_64-unknown-linux-gnu" ;;
        aarch64 | arm64) echo "aarch64-unknown-linux-gnu" ;;
        *) die "unsupported Linux arch: $arch" ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        x86_64) echo "x86_64-apple-darwin" ;;
        arm64 | aarch64) echo "aarch64-apple-darwin" ;;
        *) die "unsupported macOS arch: $arch" ;;
      esac
      ;;
    *)
      die "unsupported OS: $os (Linux and macOS only)"
      ;;
  esac
}

resolve_version() {
  if [[ -n "$VERSION_IN" ]]; then
    local v="$VERSION_IN"
    [[ "$v" == v* ]] || v="v${v}"
    echo "$v"
    return
  fi
  # Prefer GitHub API; fall back to redirect from /releases/latest
  local tag
  if tag="$(http_get "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -1)" && [[ -n "$tag" ]]; then
    echo "$tag"
    return
  fi
  # Redirect Location: .../tag/vX.Y.Z
  if command -v curl >/dev/null 2>&1; then
    tag="$(curl -fsSLI -o /dev/null -w '%{url_effective}' \
      "https://github.com/${REPO}/releases/latest" || true)"
    tag="${tag##*/}"
    [[ -n "$tag" && "$tag" != latest ]] || die "could not resolve latest release for ${REPO}"
    echo "$tag"
    return
  fi
  die "could not resolve latest release (install curl, or set ATUR_VERSION)"
}

main() {
  bold "atur installer"
  local target version ver_num asset url tmp
  target="$(detect_target)"
  version="$(resolve_version)"
  ver_num="${version#v}"
  asset="${BIN}-${ver_num}-${target}.tar.gz"
  url="https://github.com/${REPO}/releases/download/${version}/${asset}"

  info "repo:    ${REPO}"
  info "version: ${version}"
  info "target:  ${target}"
  info "asset:   ${asset}"
  info "dest:    ${INSTALL_DIR}/${BIN}"

  if [[ -n "$DRY_RUN" ]]; then
    info "dry-run: would download ${url}"
    exit 0
  fi

  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT

  info "downloading…"
  download "$url" "${tmp}/${asset}"

  # Optional checksum verify when sidecar exists
  if download "${url}.sha256" "${tmp}/${asset}.sha256" 2>/dev/null; then
    info "verifying sha256…"
    if command -v sha256sum >/dev/null 2>&1; then
      (cd "$tmp" && sha256sum -c "${asset}.sha256")
    elif command -v shasum >/dev/null 2>&1; then
      local expect actual
      expect="$(awk '{print $1}' "${tmp}/${asset}.sha256")"
      actual="$(shasum -a 256 "${tmp}/${asset}" | awk '{print $1}')"
      [[ "$expect" == "$actual" ]] || die "sha256 mismatch"
    fi
  else
    info "no .sha256 sidecar (skipping verify)"
  fi

  info "extracting…"
  tar -xzf "${tmp}/${asset}" -C "$tmp"
  local extracted
  extracted="$(find "$tmp" -type f -name "$BIN" | head -1)"
  [[ -n "$extracted" && -f "$extracted" ]] || die "binary ${BIN} not found in archive"

  mkdir -p "$INSTALL_DIR"
  install -m 755 "$extracted" "${INSTALL_DIR}/${BIN}"

  # Sample config next to binary if missing in cwd / config home
  local sample
  sample="$(find "$tmp" -type f -name 'conf.sample.toml' | head -1 || true)"
  if [[ -n "$sample" ]]; then
    local cfg_dir="${XDG_CONFIG_HOME:-$HOME/.config}/atur"
    mkdir -p "$cfg_dir"
    if [[ ! -f "${cfg_dir}/atur.toml" && ! -f "${cfg_dir}/conf.sample.toml" ]]; then
      cp "$sample" "${cfg_dir}/conf.sample.toml"
      info "sample config → ${cfg_dir}/conf.sample.toml"
    fi
  fi

  bold "installed ${INSTALL_DIR}/${BIN}"
  if ! printenv PATH | tr ':' '\n' | grep -qx "$INSTALL_DIR"; then
    info "add to PATH:"
    printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
  fi
  info "try: ${BIN} --help"
  info "     ${BIN} sysproxy app set browser --http http://127.0.0.1:8080"
}

main "$@"

