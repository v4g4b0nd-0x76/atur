# Atur

HTTP forward proxy (`atur-proxy`): thread-per-core workers, keep-alive, upstream pooling, and per-request policy.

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

```mermaid
flowchart LR
  Client --> Atur
  Atur -->|direct or via iface bind| Dest[Destination]
  Atur -->|optional| Parent[Parent HTTP or SOCKS5]
  Parent --> Dest
```

## Run

```bash
cp atur-proxy/conf.sample.toml atur.toml
cargo run -p atur-proxy --release -- --config atur.toml

cargo run -p atur-proxy --release --example bench_http_proxy -- 64 8 1
# CONCURRENCY DURATION_SECS WORKERS
```

## Layout

| Path | Role |
|------|------|
| `atur-proxy/src/main.rs` | CLI, daemonize, start workers |
| `atur-proxy/src/net/listen.rs` | Accept loop (`io_uring` / kqueue) |
| `atur-proxy/src/net/socket_opts.rs` | OS-specific socket2 tweaks |
| `atur-proxy/src/net/proxy.rs` | Parse, pool, relay |
| `atur-proxy/src/net/policy.rs` | Policy / `RequestContext` |
| `atur-proxy/src/net/egress.rs` | Interface bind + parent proxy |
| `atur-proxy/src/net/runtime.rs` | CPU pin + runtimes |
| `atur-proxy/src/help/config.rs` | TOML + hot-reload |
