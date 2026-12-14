# atur-tracker

Request scan + anti-fingerprint tooling for `atur-proxy scan`.

Think **Wireshark for a chosen NIC**, plus optional **browser companion** and **MITM proxy** for decrypted HTTPS — not WireGuard / TUN.

## Capture sources

| Source | Command | Sees HTTPS paths? |
|--------|---------|-------------------|
| **Interface** (Wireshark-style) | `scan start --mode iface --interface eth0` | SNI / DNS / cleartext HTTP only |
| **Browser companion** | `scan start --mode browser` + extension | Yes (in-browser) |
| **MITM + apps** | `scan start --mode mitm` + CA | Yes (decrypted) |

You can combine: `--interface wlan0` with `--mode browser` or `--mode mitm` merges NIC events into the same session JSONL.

## Interface capture (Wireshark-like)

```bash
atur-proxy scan iface list
sudo atur-proxy scan start --mode iface --interface eth0
# optional port filter:
sudo atur-proxy scan start --mode iface --interface wlan0 --iface-ports 80,443,53
atur-proxy scan view --follow
```

Needs **CAP_NET_RAW** (run with `sudo`, or `setcap cap_net_raw,cap_net_admin+ep $(which atur-proxy)`).

Emits:

- TLS **SNI** → `https://hostname/`
- Cleartext **HTTP** request lines
- **DNS** query names

Tagged `iface:<name>`, `sni` / `cleartext_http` / `dns`. Encrypted HTTP/2 paths still need browser companion or MITM.

## Everyday recipes

```bash
atur-proxy scan howto
atur-proxy scan with list             # every .desktop app on the system
atur-proxy scan with youtube          # Chrome → YouTube (companion; no CA)
atur-proxy scan with vscode           # any app name / id (MITM + env proxy)
atur-proxy scan with slack
atur-proxy scan with code -- ~/proj
atur-proxy scan with cursor
```

`scan with <app>` resolves aliases (`vscode`→`code`), PATH binaries, or desktop entry names. Ctrl+C stops.

## Step A — Browser

```bash
atur-proxy scan start --detach --mode browser
atur-proxy scan browser install
atur-proxy scan browser launch --chrome --url https://www.youtube.com
atur-proxy scan view --follow
atur-proxy scan stop
```

**Recommendation:** Firefox + full uBO/companion for ads forensics; or `scan with youtube` for the fast path.

## Step B — MITM + apps

```bash
atur-proxy scan ca init --install   # generate + trust-store install
# or separately:
atur-proxy scan ca install          # Chrome NSS + Firefox + system (asks sudo)
atur-proxy scan ca install -y       # non-interactive (still prompts sudo password)
atur-proxy scan start --mode mitm --ca ~/.local/share/atur/mitm/ca.pem
atur-proxy sysproxy app set cursor --http http://127.0.0.1:18080
atur-proxy scan app run -- curl -I https://example.com/path
atur-proxy scan identity suggest
```

`ca install` writes into `~/.pki/nssdb` and Firefox profiles via `certutil` (install `libnss3-tools` / `nss-tools`), then asks to elevate with **sudo** for the system CA store (`update-ca-certificates` / `update-ca-trust`).

App-scoped userspace proxy (sysproxy / env), not a tunnel VPN. QUIC/UDP 443 may bypass TCP MITM — block UDP 443 for the target app when needed.

### Threat model

Installing the scan CA means **full decrypt trust** for traffic that trusts that CA. Never ship the CA as a default for normal `serve`. Fail-open: certificate pin failures skip MITM and record `mitm_skipped=pinned`.

### Electron / Cursor limits

Many Electron apps ignore `HTTP_PROXY` / `HTTPS_PROXY` and may pin certificates. Prefer `atur-proxy sysproxy` where supported; expect opaque tunnels when pinning wins.

### Identity profiles

Header packs live in `atur-tracker/profiles/*.toml`. `scan identity suggest` prints packs with rationale. `scan start --identity <name>|random` rewrites MITM request headers only. v1 does **not** mimic JA3/TLS fingerprints.

Streaming scrubber MITM remains a separate detector Phase 3 design — see `atur-detector/docs/streaming-mitm-design.md`.
