#!/bin/sh
# Install atur-proxy from GitHub Releases.
# POSIX sh (works with `curl … | sh` on dash).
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

set -eu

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
  _url="$1"
  _out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 "$_url" -o "$_out"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$_out" "$_url"
  else
    die "need curl or wget"
  fi
}

http_get() {
  _url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 "$_url"
  else
    wget -qO- "$_url"
  fi
}

detect_target() {
  _os="$(uname -s)"
  _arch="$(uname -m)"
  case "$_os" in
    Linux)
      case "$_arch" in
        x86_64|amd64) echo "x86_64-unknown-linux-gnu" ;;
        aarch64|arm64) echo "aarch64-unknown-linux-gnu" ;;
        *) die "unsupported Linux arch: $_arch" ;;
      esac
      ;;
    Darwin)
      case "$_arch" in
        x86_64) echo "x86_64-apple-darwin" ;;
        arm64|aarch64) echo "aarch64-apple-darwin" ;;
        *) die "unsupported macOS arch: $_arch" ;;
      esac
      ;;
    *)
      die "unsupported OS: $_os (Linux and macOS only)"
      ;;
  esac
}

resolve_version() {
  if [ -n "$VERSION_IN" ]; then
    _v="$VERSION_IN"
    case "$_v" in
      v*) ;;
      *) _v="v${_v}" ;;
    esac
    echo "$_v"
    return
  fi

  _tag=""
  if _tag="$(http_get "https://api.github.com/repos/${REPO}/releases/latest" 2>/dev/null \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -1)" && [ -n "$_tag" ]; then
    echo "$_tag"
    return
  fi

  if command -v curl >/dev/null 2>&1; then
    _tag="$(curl -fsSLI -o /dev/null -w '%{url_effective}' \
      "https://github.com/${REPO}/releases/latest" || true)"
    _tag="${_tag##*/}"
    if [ -z "$_tag" ] || [ "$_tag" = "latest" ]; then
      die "could not resolve latest release for ${REPO}"
    fi
    echo "$_tag"
    return
  fi
  die "could not resolve latest release (install curl, or set ATUR_VERSION)"
}

main() {
  bold "atur installer"
  _target="$(detect_target)"
  _version="$(resolve_version)"
  _ver_num="${_version#v}"
  _asset="${BIN}-${_ver_num}-${_target}.tar.gz"
  _url="https://github.com/${REPO}/releases/download/${_version}/${_asset}"

  info "repo:    ${REPO}"
  info "version: ${_version}"
  info "target:  ${_target}"
  info "asset:   ${_asset}"
  info "dest:    ${INSTALL_DIR}/${BIN}"

  if [ -n "$DRY_RUN" ]; then
    info "dry-run: would download ${_url}"
    exit 0
  fi

  _tmp="$(mktemp -d)"
  # shellcheck disable=SC2064
  trap 'rm -rf "$_tmp"' EXIT

  info "downloading…"
  download "$_url" "${_tmp}/${_asset}"

  if download "${_url}.sha256" "${_tmp}/${_asset}.sha256" 2>/dev/null; then
    info "verifying sha256…"
    if command -v sha256sum >/dev/null 2>&1; then
      (cd "$_tmp" && sha256sum -c "${_asset}.sha256")
    elif command -v shasum >/dev/null 2>&1; then
      _expect="$(awk '{print $1}' "${_tmp}/${_asset}.sha256")"
      _actual="$(shasum -a 256 "${_tmp}/${_asset}" | awk '{print $1}')"
      [ "$_expect" = "$_actual" ] || die "sha256 mismatch"
    fi
  else
    info "no .sha256 sidecar (skipping verify)"
  fi

  info "extracting…"
  tar -xzf "${_tmp}/${_asset}" -C "$_tmp"
  _extracted="$(find "$_tmp" -type f -name "$BIN" | head -1)"
  [ -n "$_extracted" ] && [ -f "$_extracted" ] || die "binary ${BIN} not found in archive"

  mkdir -p "$INSTALL_DIR"
  install -m 755 "$_extracted" "${INSTALL_DIR}/${BIN}"

  _sample="$(find "$_tmp" -type f -name 'conf.sample.toml' | head -1 || true)"
  if [ -n "$_sample" ]; then
    _cfg_dir="${XDG_CONFIG_HOME:-$HOME/.config}/atur"
    mkdir -p "$_cfg_dir"
    if [ ! -f "${_cfg_dir}/atur.toml" ] && [ ! -f "${_cfg_dir}/conf.sample.toml" ]; then
      cp "$_sample" "${_cfg_dir}/conf.sample.toml"
      info "sample config → ${_cfg_dir}/conf.sample.toml"
    fi
  fi

  bold "installed ${INSTALL_DIR}/${BIN}"
  case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      info "add to PATH:"
      printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
      ;;
  esac
  info "try: ${BIN} --help"
  info "     ${BIN} sysproxy app set browser --http http://127.0.0.1:8080"
}

main "$@"
