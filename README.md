<p align="center">
  <img src="assets/atur-mark.jpg" alt="Atur" width="160" />
</p>

# Atur

HTTP + SOCKS5 forward proxy (`atur-proxy`): thread-per-core workers, keep-alive / CONNECT tunnels, upstream pooling, and per-request policy.

## Sections

| Section | What |
|---------|------|
| [Install](#install) | Prebuilt / source install |
| [Workers](#workers) | Thread-per-core dataplane |
| [Request path](#request-path) | Per-connection pipeline |
| [Policy](#policy) | Host ACL + egress |
| [Detector](#detector-atur-detector) | Category / homograph firewall |
| [Secure DNS](#secure-dns-atur-dns) | DoH / Worker / local DoH |
| [VPN / nodes](#vpn--nodes-isolated-by-default) | v2rayN nodes, Xray/sing-box, providers |
| [Tor](#tor-vanilla--snowflake--obfs4--webtunnel) | Managed Tor + [install guide](atur-proxy/docs/tor.md) |
| [Usage guide](#usage-guide) | Sample commands (proxy, firewall, detector, DNS) |
| [Release](#release) | Version bump + GitHub assets |
| [sysproxy](#point-clients-at-atur-sysproxy) | OS / browser proxy settings |
| [Completions](#shell-tab-completion--colors) | Shell tab-complete |
| [Developing](#developing) | Build, test, where to change things |

### Usage guide map

| Subsection | What |
|------------|------|
| [Proxy dataplane](#proxy-dataplane) | Listen / workers / parent proxy |
| [Host firewall (ACL)](#host-firewall-acl-policy) | `--allow-host` / `--deny-host` |
| [Tune the detector](#tune-the-detector-category-firewall) | Categories, explain, browser companion |
| [Tune the DNS resolver](#tune-the-dns-resolver) | Autotune, Worker, DoH fallback, local DoH |
| [VPN / nodes](#vpn--nodes-cli) | Import, test, connect-best, providers |
| [Tor CLI](#tor-cli) | Install guide + `tor up --vanilla|--snowflake|--obfs4|--webtunnel` |
| [Combined stacks](#combined-stacks) | Detector + DNS together |
| [Point clients](#point-clients-at-atur) | `sysproxy` quick start |
| [Scan](#scan--traffic-journal) | Request journal |
| [Config helpers](#config-helpers) | `config init` / sample |

## Install

Prebuilt binaries (Linux / macOS, x86_64 + aarch64) from GitHub Releases:

```bash
# curl
curl -fsSL https://github.com/v4g4b0nd-0x76/atur/releases/latest/download/install.sh | sh

# wget
wget -qO- https://github.com/v4g4b0nd-0x76/atur/releases/latest/download/install.sh | sh
```

Installs to `~/.local/bin/atur-proxy` by default.

```bash
# pin a version / custom location
ATUR_VERSION=v0.0.2 INSTALL_DIR=/usr/local/bin sudo -E sh -c \
  'curl -fsSL https://github.com/v4g4b0nd-0x76/atur/releases/latest/download/install.sh | sh'

# preview
ATUR_DRY_RUN=1 curl -fsSL https://github.com/v4g4b0nd-0x76/atur/releases/latest/download/install.sh | sh
```

From source:

```bash
cargo install --path atur-proxy
# or
cargo build -p atur-proxy --release
```

**Platforms**

| OS | Accept | Socket / egress tweaks |
|----|--------|------------------------|
| Linux | `io_uring` Accept + eventfd | `SO_REUSEPORT`, `SO_BINDTODEVICE`, `TCP_NODELAY`, larger sockbufs |
| macOS | Tokio `TcpListener` (kqueue) | `SO_REUSEPORT`, `SO_NOSIGPIPE`, `IP_BOUND_IF` / `IPV6_BOUND_IF`, `TCP_NODELAY`, larger sockbufs |

Darwin has no io_uring; the same `socket2` listen path feeds a kqueue-backed accept loop instead.

Update the diagrams below when the dataplane changes.

## Workers

```mermaid
flowchart TB
  subgraph coord [Coordinator]
    CLI[CLI]
    CFG[AturConf ArcSwap]
    SIG[Shutdown token]
  end

  CFG --> Start[start_http_proxy]
  SIG --> Start

  subgraph w0 [Worker 0]
    L0[SO_REUSEPORT listen]
    R0[Accept: io_uring or kqueue]
    P0[UpstreamPool]
    L0 --> R0 --> Tasks0[connection tasks]
    Tasks0 --- P0
  end

  subgraph wN [Worker N]
    LN[SO_REUSEPORT listen]
    RN[Accept: io_uring or kqueue]
    PN[UpstreamPool]
    LN --> RN --> TasksN[connection tasks]
    TasksN --- PN
  end

  Start --> w0
  Start --> wN
  CFG -.->|per request| Tasks0
  CFG -.->|per request| TasksN
```

Shutdown cancels each worker’s accept loop only. In-flight connections are not raced with `CancellationToken`.

## Request path

```mermaid
flowchart TD
  Accept[TcpStream]
  ReadHead[Read request head]
  Ctx[RequestContext]
  Policy[Policy evaluate]
  Action{Action}

  Accept --> ReadHead --> Ctx
  Ctx --> Acl{Host ACL configured?}
  Acl -->|no| Fast[Fast path forward]
  Acl -->|yes| Policy[Policy evaluate]
  Policy --> Action

  Fast --> Up[Upstream]
  Action -->|Allow or Modify| Up
  Action -->|Deny or Local| Local[Local response]

  Up -->|CONNECT| Tunnel[Tunnel]
  Up -->|HTTP| Pool[Pool take or connect]
  Pool --> Rewrite[Rewrite origin-form]
  Rewrite --> Body[Stream body]
  Body --> Relay[Relay response]
  Relay -->|keepalive| PoolPut[Pool put]
  Relay --> Next[Next request or close]
  Local --> Next
  PoolPut --> Next
  Next --> ReadHead
  Tunnel --> Done[Close]
```

## Policy

| Action | Upstream |
|--------|----------|
| `Allow` / `Modify` | Yes |
| `Deny` / `LocalResponse` | No |

`[http_proxy.policy]`:

- `deny_hosts` wins; non-empty `allow_hosts` is an allow-list; both empty allows all
- `outbound_interface` — bind outbound sockets to a NIC (resolved at config load/reload; Linux `SO_BINDTODEVICE`, macOS `IP_BOUND_IF`)
- `upstream_proxy` — optional parent HTTP or SOCKS5 hop (`client → atur → parent → dest`)

## Detector (`atur-detector`)

ROBERT-style host firewall on the HTTP/SOCKS policy path: category lists, UTS #39-style
homograph / brand spoof detection, typosquat heuristics, and a daily GitHub asset pack.
Pack feed: `https://github.com/v4g4b0nd-0x76/atur/releases/download/detector-latest/`

**Limits:** domain blocks stop third-party ads/trackers; same-origin YouTube/Spotify player
ads need the browser companion — see `atur-detector/docs/streaming-ads.md`.

## Secure DNS (`atur-dns`)

Bypass ISP DNS poisoning for **proxy egress** (and optional local DoH for VPN apps). Does **not**
bypass IP/SNI/DPI blocks — pair with a tunnel when needed. Prefer a **custom domain + Orange Cloud**
for Cloudflare Workers (`*.workers.dev` is often filtered in Iran). Details:
[`atur-dns/docs/README.md`](atur-dns/docs/README.md).

```mermaid
flowchart LR
  Client --> Atur
  Atur -->|direct or via iface bind| Dest[Destination]
  Atur -->|optional| Parent[Parent HTTP or SOCKS5]
  Parent --> Dest
```

## VPN / nodes (isolated by default)

Orchestrate **v2rayN-style** share links / subscriptions through **Xray** or **sing-box**, then point
atur at a **localhost SOCKS** upstream. Host clearnet stays untouched unless you opt into
`--system` (Linux, root + explicit consent).

Persist: `~/.config/atur/nodes.toml` · engines: `~/.local/share/atur/engines/`

| Mode | Root? | Host apps | atur |
|------|-------|-----------|------|
| **Isolated** (default) | No | Clearnet | `--upstream 127.0.0.1:11080 --upstream-kind socks5` |
| **System** (`--system`) | Yes + `--i-understand-system-tunnel` | Via TUN/netns (Linux) | Optional `--in-ns` / `--outbound-interface` |

**macOS:** isolated path is fully supported (engine binaries Darwin amd64/arm64). System-wide
tunnel is **unsupported** — use isolated. DNS/proxy can bind egress with `IP_BOUND_IF` via
`--outbound-interface` / `[dns] bind_iface`.

**Conflict with v2rayN / sing-box System TUN:** if `singbox_tun` (or similar) is up, it hijacks
routes and atur’s isolated SOCKS will reset. Turn **off** v2rayN System/TUN mode, or set
`egress_iface = "enp4s0"` under `[engines]` in `~/.config/atur/nodes.toml` (atur auto-binds
to your default LAN NIC when it detects a foreign TUN). Check with `atur-proxy vpn doctor`.

Legacy providers (Windscribe / WireGuard / Mullvad) are **always system-wide** (host TUN).
atur prints a warning; for app-scoped / isolated use **nodes** instead.

```bash
# engines (PATH or managed download)
atur-proxy node engines status
atur-proxy node engines install --which both
atur-proxy node engines set hysteria2 sing-box

# subscription / links — ISOLATED (default)
atur-proxy node sub add 'https://…'
atur-proxy node sub update
atur-proxy node import --link 'vless://…'
atur-proxy node test --top 5            # TCP + HTTP latency (Cloudflare + Google)
atur-proxy node test --tcp-only --top 10
atur-proxy node test --url https://1.1.1.1 --url https://www.google.com/generate_204
atur-proxy node connect --best          # isolated SOCKS on :11080
atur-proxy --upstream 127.0.0.1:11080 --upstream-kind socks5

# system tunnel (Linux only)
atur-proxy node connect --best --system --i-understand-system-tunnel
atur-proxy vpn up --system --i-understand-system-tunnel --in-ns

# providers (whole-host VPN — not isolated; warns on use)
atur-proxy vpn providers
atur-proxy vpn up --provider windscribe --best
atur-proxy vpn up --provider windscribe --location US
atur-proxy vpn up --provider wireguard --conf ~/wg0.conf
atur-proxy vpn doctor
```

QA: `scripts/qa-vpn-node.sh` (Linux + macOS; no live VPN required).

## Tor (vanilla / Snowflake / obfs4 / WebTunnel)

Managed little-t Tor. atur writes a private `torrc`, optionally starts a
pluggable-transport binary (`lyrebird` preferred — covers snowflake+obfs4+webtunnel),
and exposes a loopback SOCKS port (`127.0.0.1:19050` by default). Listeners then use
the existing parent SOCKS path. This does not change host routes.

| Mode | Flag | PT | Bridges |
|------|------|----|---------|
| Vanilla | `--vanilla` | none | direct consensus |
| Snowflake | `--snowflake` | lyrebird / snowflake-client | built-in CDN lines (or `--bridge`) |
| obfs4 | `--obfs4` | lyrebird / obfs4proxy | **required** `--bridge` from [bridges.torproject.org](https://bridges.torproject.org/) |
| WebTunnel | `--webtunnel` | lyrebird | **required** `--bridge` |

```bash
atur-proxy tor doctor
atur-proxy tor install-pt          # go install lyrebird → ~/.local/share/atur/tor/bin
atur-proxy tor up --vanilla
atur-proxy tor up --snowflake
atur-proxy tor up --obfs4 --bridge 'obfs4 …'
atur-proxy tor up --webtunnel --bridge 'webtunnel …'
atur-proxy --upstream 127.0.0.1:19050 --upstream-kind socks5
atur-proxy tor check
atur-proxy tor status
atur-proxy tor down
```

Full install + troubleshooting: [`atur-proxy/docs/tor.md`](atur-proxy/docs/tor.md).

## Usage guide

Sample commands for common modes. Defaults: HTTP `0.0.0.0:8080`, SOCKS5 `0.0.0.0:1080`.
Config: `atur-proxy config init` → edit `atur.toml` (see `conf.sample.toml`).

### Proxy dataplane

```bash
atur-proxy                                    # HTTP + SOCKS, built-in defaults
atur-proxy --listen 127.0.0.1:8080 --socks-listen 127.0.0.1:1080 --workers 4
atur-proxy --socks-workers 2 --socks-cores 0,1
atur-proxy --no-http                          # SOCKS only
atur-proxy --no-socks                         # HTTP only
atur-proxy --config atur.toml --hotreload
atur-proxy --background                       # daemon
atur-proxy --foreground                       # attach to daemon logs

# parent proxy / egress NIC
atur-proxy --upstream 127.0.0.1:9050 --upstream-kind socks5
atur-proxy --outbound-interface eth1
```

| Flag | Default |
|------|---------|
| `--listen` / `-l` | `0.0.0.0:8080` |
| `--socks-listen` | `0.0.0.0:1080` |
| `--workers` / `-w` | `1` |
| `--socks-workers` | same as `--workers` |
| `--cores` / `--socks-cores` | unset |
| `--log` | `info` |

### Host firewall (ACL policy)

Manual allow/deny on CONNECT / HTTP / SOCKS hosts (`deny` wins; non-empty `--allow-host` = allow-list):

```bash
# block specific hosts
atur-proxy --deny-host ads.example --deny-host tracker.example

# allow-list only (everything else denied)
atur-proxy --allow-host api.example --allow-host cdn.example

# same rules via TOML: [http_proxy.policy] / [socks_proxy.policy]
#   deny_hosts = ["evil.example"]
#   allow_hosts = []
atur-proxy --config atur.toml --hotreload
```

### Tune the detector (category firewall)

```bash
# refresh pack from GitHub
atur-proxy detector update
atur-proxy detector status

# explain a verdict (homograph / category / typosquat)
atur-proxy detector explain аmazon.com
atur-proxy detector explain doubleclick.net

# run proxy with detector on
atur-proxy --detector
atur-proxy --detector --block-category malware
atur-proxy --detector --block-category malware --block-category ads_trackers --block-category phishing

# local pack dir (skip feed) + config
atur-proxy --detector --detector-assets /var/lib/atur/detector-pack
# [detector] in atur.toml: enabled, categories, homograph, typosquat, auto_update, on_error

# browser companion (uBO filter / userscripts) — for same-origin ads
atur-proxy detector browser install
atur-proxy detector browser status
atur-proxy detector browser uninstall
```

### Tune the DNS resolver

`atur-proxy dns serve` (and `--dns` on the proxy) use the **same stack** from `atur.toml`
`[dns]`: **relays first** (Cloudflare Worker / Apps Script), then **DoH list** as fallback,
then discovered pack URLs. Order is fixed in code — put the Worker in `[[dns.relays]]`
and keep `doh = [...]` for fallbacks.

```bash
# 1) seed DoH fallbacks (IP-literal — no ISP resolve for the resolver host)
atur-proxy dns setup doh

# 2) attach Worker (writes [[dns.relays]] + key into atur.toml)
atur-proxy dns gen-key
atur-proxy dns setup worker --url https://atur-dns-relay.example.workers.dev/
# prefer custom domain + Orange Cloud in Iran

# optional: Apps Script hop as another relay (tried in list order with Worker)
atur-proxy dns setup apps-script --url 'https://script.google.com/macros/s/.../exec'

# 3) Worker-first profile on censored networks
atur-proxy dns setup profile iran    # or china / secure

# 4) verify which backend won (want backend: worker:relay0)
atur-proxy dns resolve example.com
atur-proxy dns status

# 5) local DoH for VPN apps — uses that same Worker→DoH stack
atur-proxy dns setup doh-bind
atur-proxy dns serve                 # http://127.0.0.1:8453/dns-query
atur-proxy dns serve -c ~/.config/atur/atur.toml --bind 127.0.0.1:8453
```

### Traffic relay Worker

Separate from DNS. The proxy Worker tunnels TCP on WebSocket `/ws` (no base64) and
answers encrypted `POST /fetch` for an Apps Script hop. Safe GETs are cached at the
edge; tunnel bytes are not. Same `RELAY_KEY` as DNS is fine.

`relay.example.com` in older notes is a sample name. It does not deploy anything.

```bash
# publish the Worker, store RELAY_KEY, save the workers.dev URL, then check it
# needs: npm i -g wrangler && wrangler login
atur-proxy relay setup worker --deploy

# already deployed on your own domain
atur-proxy relay setup worker --url https://relay.yourdomain.com --mode auto

# Worker only, or script hop only
atur-proxy relay setup worker --mode cf
atur-proxy relay setup worker --mode chain

# YouTube/Google stay on the Google frontend unless you turn that off
atur-proxy relay setup worker --front-ip 216.239.38.120 --front-sni www.google.com
atur-proxy relay setup worker --direct example.org --no-sni-front

# health, rejected anonymous socket, TCP open to 1.1.1.1:443, encrypted fetch
atur-proxy relay check
atur-proxy relay qa --url https://relay.yourdomain.com

# one-shot override, same flags the listener accepts
atur-proxy --relay cf --relay-worker-url https://relay.yourdomain.com --relay-key "$RELAY_KEY"
atur-proxy --relay chain --relay-script-url 'https://script.google.com/macros/s/.../exec'
atur-proxy --relay-direct example.org --relay-no-sni-front
```

`--mode` / `--relay` complete as `auto`, `cf`, or `chain`. `relay check`, `relay qa`, and `relay qc` are the same probe. Setup runs that probe unless you pass `--no-check`.

| Flag | What it does |
| --- | --- |
| `--deploy` | `wrangler deploy`, store `RELAY_KEY`, save the URL, then check |
| `--url` | Worker origin to save |
| `--key` | AES-256-GCM key (reuses the saved one, or generates one) |
| `--mode auto\|cf\|chain` | Worker, then script / Worker only / script only |
| `--front-ip` `--front-sni` | Google frontend for YouTube and the script hop |
| `--direct HOST` | Repeatable. That host dials clearnet |
| `--no-sni-front` | Send Google and YouTube through the relay |
| `--no-check` | Save without probing |
| `--print-script` | Print the Worker or Apps Script source |
| `-c, --config FILE` | Config file (default `atur.toml` / `$ATUR_CONFIG`) |

```bash
# optional hop when the Worker hostname is blocked (ISP sees Google)
atur-proxy relay setup apps-script --print-script
# Script property CF_PROXY_URL = https://relay.yourdomain.com/fetch
atur-proxy relay setup apps-script --url 'https://script.google.com/macros/s/.../exec'
```

The Apps Script only forwards one encrypted blob. It does not fetch the target site,
so it does not spend a cache slot on bytes that never repeat.

Listeners leave the relay idle until you pass `--relay auto`, `--relay cf`, or `--relay chain`. Saved `worker_url` and `key` are not used on their own. `auto` opens a
WebSocket to the Worker and falls back to the script hop if that dial fails.
`cf` stays on the Worker. `chain` always uses the script. Google and YouTube on
port 443 dial `front_ip` directly (the client TLS SNI is unchanged) so video does
not go through the hop. A parent proxy (`--upstream`) skips the relay.

Example `[dns]` after setup (Worker first, DoH fallback):

```toml
[dns]
enabled = true
secure_only = true
profile = "iran"
doh = [
  "https://1.1.1.1/dns-query",
  "https://8.8.8.8/dns-query",
  "https://9.9.9.9/dns-query",
]

[[dns.relays]]
transport = "direct"
url = "https://atur-dns-relay.example.workers.dev/"
key = "<base64 RELAY_KEY — same as Worker secret>"
resolve_manual = true
```

Other DNS commands:

```bash
# status / debug / compare to system
atur-proxy dns status
atur-proxy dns test --host youtube.com
atur-proxy dns test --autotune

# country-aware auto-tune (writes profile + doh; keeps relays)
atur-proxy dns autotune --country IR --apply

# custom host → IP / drop
atur-proxy dns override set 'dev.local=127.0.0.1'
atur-proxy dns override set '*.ads.test=drop'
atur-proxy dns override list

# refresh obscure DoH pack from GitHub
atur-proxy dns update
atur-proxy dns resolvers list

# enable same stack on proxy egress
atur-proxy --dns --dns-profile iran
atur-proxy --config atur.toml --dns --detector

./scripts/qa-dns.sh
```

### VPN / nodes CLI

```bash
atur-proxy node sub add 'https://example.com/sub'
atur-proxy node sub update
atur-proxy node test --top 5              # TCP + HTTP via SOCKS → Cloudflare + Google
atur-proxy node test --tcp-only --top 10
atur-proxy node connect --best
atur-proxy --upstream 127.0.0.1:11080 --upstream-kind socks5 --dns --dns-profile iran

# host curl still uses ISP; browser via atur uses the node
atur-proxy vpn up --node-best
atur-proxy vpn doctor
```

Isolated by default. System mode needs Linux root and `--i-understand-system-tunnel`.

### Tor CLI

Installation and modes are documented in
[`atur-proxy/docs/tor.md`](atur-proxy/docs/tor.md). Short path:

#### Tor installation guide

1. **Install `tor`** (atur spawns its own process; system `/etc/tor/torrc` is unused):

```bash
# Debian/Ubuntu
sudo apt install tor
# macOS: brew install tor
```

2. **Install a pluggable transport** (needed for snowflake / obfs4 / webtunnel; not for vanilla):

```bash
# Recommended — lyrebird → ~/.local/share/atur/tor/bin (needs Go ≥ 1.22 + git)
atur-proxy tor install-pt

# Or partial apt packages (no WebTunnel):
# sudo apt install snowflake-client obfs4proxy

# Or copy lyrebird from the Tor Expert Bundle:
# https://www.torproject.org/download/tor/
```

3. **Verify**, then bring Tor up and point atur at the SOCKS hop:

```bash
atur-proxy tor doctor
atur-proxy tor up --vanilla                   # no PT
atur-proxy tor up --snowflake                 # SOCKS on 127.0.0.1:19050
atur-proxy tor up --obfs4 --bridge 'obfs4 …'  # bridges: https://bridges.torproject.org/
atur-proxy tor up --webtunnel --bridge 'webtunnel …'
atur-proxy tor up --snowflake --no-check      # skip egress probe while bootstrapping
atur-proxy --upstream 127.0.0.1:19050 --upstream-kind socks5
atur-proxy tor check
atur-proxy tor down
```

Parent `--upstream` skips the Cloudflare traffic relay. Snowflake bootstrap can take
up to about two minutes; `tor up` waits for the SOCKS port then runs a health check.
QA script: `./scripts/qa-tor.sh` (vanilla → snowflake; obfs4/webtunnel need `ATUR_OBFS4_BRIDGE` /
`ATUR_WEBTUNNEL_BRIDGE`). Override binaries with `--tor-bin` / `--pt-bin`.

### Combined stacks

```bash
# detector + secure DNS + loopback listeners
atur-proxy --listen 127.0.0.1:8080 --socks-listen 127.0.0.1:1080 \
  --detector --block-category malware --block-category ads_trackers \
  --dns --dns-profile iran

# full config file
atur-proxy --config ~/.config/atur/atur.toml --hotreload
```

### Point clients at atur

```bash
atur-proxy sysproxy status
atur-proxy sysproxy set --http http://127.0.0.1:8080
atur-proxy sysproxy app set browser --http http://127.0.0.1:8080
atur-proxy sysproxy unset
```

### Scan / traffic journal

```bash
atur-proxy scan start --browser chrome
atur-proxy scan view
atur-proxy scan stop
```

### Config helpers

```bash
atur-proxy config init                 # → ./atur.toml
atur-proxy config init -o ~/.config/atur/atur.toml
atur-proxy config sample               # print commented sample
```

## Release

CI runs tests + release builds on Linux/macOS (`ci.yml`). Pushing a `v*.*.*` tag builds archives and publishes a GitHub Release (`release.yml`):

```bash
make patch          # bump workspace version, commit, tag
PUSH=1 make patch   # also push commit + tag → auto release
```

Assets: `atur-proxy-<ver>-<target>.tar.gz` + `.sha256` / `SHA256SUMS` for:

- `x86_64-unknown-linux-gnu`
- `aarch64-unknown-linux-gnu`
- `x86_64-apple-darwin`
- `aarch64-apple-darwin`

## Point clients at atur (`sysproxy`)

More `sysproxy` options beyond the [Usage guide](#point-clients-at-atur):

```bash
atur-proxy sysproxy set --also-env --dry-run                  # preview env export
atur-proxy sysproxy services                                  # macOS NIC names
atur-proxy sysproxy app list
atur-proxy sysproxy app show browser
atur-proxy sysproxy app set firefox --http http://127.0.0.1:8080
atur-proxy sysproxy app set chrome --http http://127.0.0.1:8080
atur-proxy sysproxy app set cursor --http http://127.0.0.1:8080   # app-only; no OS default
atur-proxy sysproxy app unset browser
```

If `--http` is omitted, the URL is derived from `http_proxy.listen` in `--config` / `atur.toml` (`0.0.0.0:8080` → `http://127.0.0.1:8080`).

## Shell tab completion + colors

Completions cover **all** subcommands including `dns`, `node`, `vpn`, `relay`, and `tor` (flags + value enums such as `--relay` / `--mode` → `auto` `cf` `chain`, `tor up --transport` → `vanilla` `snowflake` `obfs4` `webtunnel`).

```bash
# one-shot install (auto-detects $SHELL → zsh/bash/fish/…)
atur-proxy completions --install

# or generate explicitly
atur-proxy completions zsh > ~/.local/share/zsh/site-functions/_atur-proxy
# ensure fpath includes that dir, then: exec zsh

# bash
atur-proxy completions --install --shell bash
# or: eval "$(atur-proxy completions bash)"

# fish
atur-proxy completions --install --shell fish
```

After install, tab-complete e.g. `atur-proxy node <TAB>`, `atur-proxy vpn up --provider <TAB>`,
`atur-proxy dns setup profile <TAB>`, `--dns-profile <TAB>`, `atur-proxy relay <TAB>`,
`atur-proxy relay setup worker --mode <TAB>`, `atur-proxy --relay <TAB>`,
`atur-proxy tor <TAB>`, `atur-proxy tor up --transport <TAB>`.
Re-run `atur-proxy completions --install` after upgrading the binary so new flags show up.

`--help` uses colored clap styles; `sysproxy` output uses ANSI colors (honors `NO_COLOR`).

## Developing

Workspace crates: `atur-proxy` (binary and dataplane), `atur-dns` (resolver + Worker/Apps Script assets), `atur-detector` (category firewall), `atur-tracker` (scan / MITM). Rust 1.85. Release builds are size-optimized (`opt-level = z`, LTO, stripped). Use `release-perf` when you need symbols.

```bash
cargo build -p atur-proxy
cargo test -p atur-proxy
cargo test -p atur-dns
# install the binary you just built
cp -f target/debug/atur-proxy "$HOME/.local/bin/atur-proxy"
```

New user-facing commands go through clap in `atur-proxy` (`help/cli.rs` and the matching `help/*_cmd.rs`). Persist settings in `atur.toml` via `help/config.rs` so CLI flags and the file stay the same shape. Shell completions are generated from that clap tree — add a `ValueEnum` instead of a free-form string when the set of values is fixed, then reinstall completions.

Dataplane changes belong in `atur-proxy/src/net`: accept loop, HTTP/SOCKS handling, upstream pool. Do not block a worker thread on DNS or a provider CLI. Resolve names through `atur-dns` when `--dns` is on; never fall back to the system resolver for relay or node traffic. Isolated mode is the default: a new tunnel must not change host routes unless the user passed `--system` (Linux, root). Windscribe, Mullvad, and WireGuard are host VPNs — warn, do not pretend they are isolated.

Worker and Apps Script sources live under `atur-dns/assets`. `dns setup` prints the DNS relay. `relay setup` prints the traffic Worker (`relay_proxy_worker.js`) and the thin Apps Script hop. Prefer a custom domain; `*.workers.dev` is often filtered. Share one `RELAY_KEY`. Do not commit keys, subscription URLs, or `nodes.toml`.

Traffic relay runtime is `help/traffic_relay`: one WebSocket to the Worker (`/ws`, binary frames), an encrypted `POST` hop through Apps Script when that socket fails, and a direct dial to `front_ip` for Google/YouTube on port 443. `net/pipe.rs` is the upstream (real TCP or an in-process pipe). HTTP CONNECT, plain HTTP, and SOCKS call `egress::open_pipe`. Idle TCP is pooled; relay pipes are not. A parent proxy skips the relay so the hop is not tunneled through itself.

Managed Tor (`help/tor`, `tor_cmd`) mirrors the node engine pattern: private torrc under `~/.local/share/atur/tor/`, PID in `~/.config/atur/tor.toml`, lyrebird in `…/tor/bin` (or PATH), loopback SOCKS only. Modes: vanilla / snowflake / obfs4 / webtunnel. Listeners attach with `--upstream … --upstream-kind socks5`.

Slow-path CLI (vpn connect, node probe, dns autotune) should use the rainbow-cat wait helper in `help/wait_anim.rs`. Benign client cancels (`Broken pipe` on CDN tunnels) log at debug, not warn.

Before calling a change done, exercise the command you touched (`--help`, the happy path, and the error path) and run the crate tests. UI or `sysproxy` changes need a browser check of the app you configured.
