<p align="center">
  <img src="assets/atur-mark.jpg" alt="Atur" width="160" />
</p>

# Atur

HTTP + SOCKS5 forward proxy (`atur-proxy`): thread-per-core workers, keep-alive / CONNECT tunnels, upstream pooling, and per-request policy.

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

```bash
atur-proxy --detector --block-category malware --block-category ads_trackers
atur-proxy detector update
atur-proxy detector status
atur-proxy detector explain аmazon.com
atur-proxy detector browser install    # uBO filter + userscripts
```

Config: `[detector]` in `atur.toml` (see `conf.sample.toml`). Pack feed (rolling):

`https://github.com/v4g4b0nd-0x76/atur/releases/download/detector-latest/`

**Limits:** domain blocks stop third-party ads/trackers; same-origin YouTube/Spotify player
ads need the browser companion (L1) or optional Phase 3 MITM — see
`atur-detector/docs/streaming-ads.md` and `streaming-mitm-design.md`.

```mermaid
flowchart LR
  Client --> Atur
  Atur -->|direct or via iface bind| Dest[Destination]
  Atur -->|optional| Parent[Parent HTTP or SOCKS5]
  Parent --> Dest
```

## Run

No config file required — defaults listen on `0.0.0.0:8080` (HTTP) and `0.0.0.0:1080` (SOCKS5):

```bash
atur-proxy
atur-proxy --listen 127.0.0.1:8080 --socks-listen 127.0.0.1:1080 --workers 4
atur-proxy --socks-workers 2 --socks-cores 0,1
atur-proxy --no-http          # SOCKS5 only
atur-proxy --no-socks         # HTTP only
atur-proxy --deny-host evil.example --outbound-interface eth1
atur-proxy --upstream 127.0.0.1:9050 --upstream-kind socks5

# commented sample config
atur-proxy config init                 # → ./atur.toml
atur-proxy config init -o ~/.config/atur/atur.toml
atur-proxy config sample               # print to stdout
atur-proxy --config atur.toml --hotreload

# from source
cargo run -p atur-proxy --release
cargo run -p atur-proxy --release -- --listen 0.0.0.0:8080 --workers 2

cargo run -p atur-proxy --release --example bench_http_proxy -- 64 8 1
cargo run -p atur-proxy --release --example bench_socks_proxy -- 64 8 1
# CONCURRENCY DURATION_SECS WORKERS
```

| Flag | Default |
|------|---------|
| `--listen` / `-l` | `0.0.0.0:8080` |
| `--socks-listen` | `0.0.0.0:1080` |
| `--workers` / `-w` | `1` (also SOCKS unless `--socks-workers`) |
| `--socks-workers` | same as `--workers` |
| `--cores` / `--socks-cores` | unset (worker index) |
| `--no-http` / `--no-socks` | both listeners on |
| `--allow-host` / `--deny-host` | empty (allow all; applies to HTTP + SOCKS) |
| `--log` | `info` |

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

Configure the OS desktop proxy or a known app without starting the dataplane:

```bash
atur-proxy sysproxy status
atur-proxy sysproxy set --http http://127.0.0.1:8080          # GNOME / macOS
atur-proxy sysproxy set --also-env --dry-run                  # preview
atur-proxy sysproxy unset
atur-proxy sysproxy services                                  # macOS NIC names

atur-proxy sysproxy app list
atur-proxy sysproxy app set browser --http http://127.0.0.1:8080   # Chrome/Firefox/Safari via system+files
atur-proxy sysproxy app show browser
atur-proxy sysproxy app set firefox --http http://127.0.0.1:8080
atur-proxy sysproxy app set chrome --http http://127.0.0.1:8080
atur-proxy sysproxy app unset browser
```


If `--http` is omitted, the URL is derived from `http_proxy.listen` in `--config` / `atur.toml` (`0.0.0.0:8080` → `http://127.0.0.1:8080`).

## Shell tab completion + colors

```bash
# zsh
mkdir -p ~/.local/share/zsh/site-functions
atur-proxy completions zsh > ~/.local/share/zsh/site-functions/_atur-proxy
# ensure fpath includes that dir, then: exec zsh

# bash
eval "$(atur-proxy completions bash)"

# fish
atur-proxy completions fish > ~/.config/fish/completions/atur-proxy.fish
```

`--help` uses colored clap styles; `sysproxy` output uses ANSI colors (honors `NO_COLOR`).

## Layout

| Path | Role |
|------|------|
| `atur-proxy/src/main.rs` | Entry: serve / sysproxy / completions |
| `atur-proxy/src/help/cli.rs` | Clap tree, colors, shell completions |
| `atur-proxy/src/help/sysproxy.rs` | OS + app/browser proxy configuration |
| `atur-proxy/src/help/config.rs` | TOML + hot-reload |
| `atur-proxy/src/help/system/` | CPU pick, thread pin, outbound egress |
| `atur-proxy/src/net/listen.rs` | Accept loop (`io_uring` / kqueue) |
| `atur-proxy/src/net/socket_opts.rs` | OS-specific socket2 tweaks |
| `atur-proxy/src/net/proxy.rs` | Parse, pool, relay |
| `atur-proxy/src/net/policy.rs` | Policy / `RequestContext` |
