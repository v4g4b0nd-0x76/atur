# Tor (managed client)

atur runs a private little-t Tor process and exposes a **loopback SOCKS** hop
(`127.0.0.1:19050` by default). Your HTTP/SOCKS listeners then use the existing
`--upstream` parent path. Host routes are **not** changed.

| Mode | Flag | Pluggable transport | Bridges |
|------|------|---------------------|---------|
| Vanilla | `--vanilla` | none | direct Tor consensus |
| Snowflake | `--snowflake` | lyrebird / snowflake-client | built-in CDN lines (or `--bridge`) |
| obfs4 | `--obfs4` | lyrebird / obfs4proxy | **required** `--bridge` |
| WebTunnel | `--webtunnel` | lyrebird | **required** `--bridge` |

State: `~/.config/atur/tor.toml`  
Runtime: `~/.local/share/atur/tor/` (`torrc`, `data/`, `tor.log`, `bin/lyrebird`)

---

## Installation guide

### 1. Install `tor`

**Debian / Ubuntu**

```bash
sudo apt update
sudo apt install tor
```

atur does **not** use the system daemon’s `/etc/tor/torrc`. You can leave
`tor.service` disabled; atur spawns its own `tor -f …/torrc`.

**Fedora**

```bash
sudo dnf install tor
```

**Arch**

```bash
sudo pacman -S tor
```

**macOS (Homebrew)**

```bash
brew install tor
```

**Windows (Chocolatey)**

```bash
choco install tor
```

Confirm:

```bash
tor --version
# or
atur-proxy tor doctor
```

Override the binary if needed: `--tor-bin /path/to/tor`.

### 2. Install a pluggable transport (Snowflake / obfs4 / WebTunnel)

Vanilla mode needs **no** PT. For the other modes, prefer **lyrebird** (one binary
for snowflake + obfs4 + webtunnel).

#### Option A — recommended: `atur-proxy tor install-pt`

Needs **Go ≥ 1.22** and **git** on `PATH`.

```bash
# Go (example: Debian/Ubuntu)
sudo apt install golang-go git
# or https://go.dev/dl/

atur-proxy tor install-pt
```

This clones a tagged lyrebird release, builds it, and installs:

`~/.local/share/atur/tor/bin/lyrebird`

`tor doctor` should then show snowflake / obfs4 / webtunnel as ok via lyrebird.

#### Option B — distro packages (partial)

```bash
# Debian/Ubuntu — Snowflake + obfs4 only (no WebTunnel)
sudo apt install snowflake-client obfs4proxy
```

atur looks on `PATH` for `lyrebird`, `snowflake-client`, `snowflake-pt-client`,
then `obfs4proxy`. Dedicated snowflake-client cannot run obfs4/webtunnel;
obfs4proxy cannot run snowflake/webtunnel.

#### Option C — Tor Expert Bundle

Download the [Tor Expert Bundle](https://www.torproject.org/download/tor/),
copy `lyrebird` into `~/.local/share/atur/tor/bin/` (or anywhere on `PATH`), or
pass `--pt-bin /path/to/lyrebird`.

### 3. Verify

```bash
atur-proxy tor doctor
```

Expect something like:

```text
tor: ok /usr/sbin/tor
pt: ok lyrebird ~/.local/share/atur/tor/bin/lyrebird
snowflake: ok (via lyrebird)
obfs4: ok (via lyrebird)
webtunnel: ok (via lyrebird)
vanilla: ok (no PT)
```

### 4. Bridges (obfs4 / WebTunnel)

Get lines from [bridges.torproject.org](https://bridges.torproject.org/)
(choose obfs4 or WebTunnel). Pass each line with `--bridge` (optional leading
`Bridge ` is stripped).

```bash
atur-proxy tor up --obfs4 --bridge 'obfs4 IP:PORT FINGERPRINT cert=… iat-mode=0'
atur-proxy tor up --webtunnel --bridge 'webtunnel IP:PORT FINGERPRINT url=https://…'
```

Snowflake ships built-in bridge lines; override with `--bridge` if needed.

---

## Usage

```bash
atur-proxy tor doctor
atur-proxy tor install-pt                 # once

atur-proxy tor up --vanilla
atur-proxy tor up --snowflake
atur-proxy tor up --obfs4 --bridge '…'
atur-proxy tor up --webtunnel --bridge '…'
# same via: --transport vanilla|snowflake|obfs4|webtunnel

atur-proxy --upstream 127.0.0.1:19050 --upstream-kind socks5

atur-proxy tor check                      # Cloudflare trace via SOCKS
atur-proxy tor status
atur-proxy tor down
```

Useful flags on `tor up`:

| Flag | Meaning |
|------|---------|
| `--socks-port N` | Loopback SOCKS port (default `19050`) |
| `--tor-bin PATH` | `tor` binary |
| `--pt-bin PATH` | lyrebird / snowflake-client / obfs4proxy |
| `--bridge LINE` | Repeatable bridge override |
| `--no-check` | Skip post-start egress probe |

Parent `--upstream` skips the Cloudflare traffic relay. Snowflake bootstrap can
take up to ~2 minutes; `tor up` waits for the SOCKS port, then probes egress
unless `--no-check`.

---

## Troubleshooting

| Symptom | Likely cause | What to try |
|---------|--------------|-------------|
| `tor not found` | binary missing | Install tor; or `--tor-bin` |
| `pluggable transport missing` | no lyrebird / PT | `tor install-pt` or apt packages |
| SOCKS up, `tor check` fails | still bootstrapping or censored path | `tor status` log tail; wait and `tor check` again; try snowflake/obfs4/webtunnel |
| Vanilla stuck ~10% TLS | consensus relays blocked | Prefer `--snowflake` / `--obfs4` / `--webtunnel` |
| Snowflake “broker failure” | broker/fronting blocked | Fresh bridges; different mode; check clock/DNS |
| `install-pt` / git clone fails | gitlab.torproject.org unreachable | Use Expert Bundle or apt `snowflake-client`/`obfs4proxy`; retry with working network |
| Port in use | previous managed tor | `atur-proxy tor down` |

Logs: `~/.local/share/atur/tor/tor.log`  
QA: `./scripts/qa-tor.sh`  
Live bridges for QA: `ATUR_OBFS4_BRIDGE=…` / `ATUR_WEBTUNNEL_BRIDGE=…`

---

## What atur does **not** do

- Edit `/etc/tor/torrc` or manage `systemd` Tor
- Change system routes / become a transparent tunnel
- Ship live obfs4/WebTunnel bridges (you must supply `--bridge`)
