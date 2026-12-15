# atur-dns

Secure DNS for **atur-proxy** egress (and optional local DoH for VPN apps).

## What it does

- Resolves hostnames for the proxy without trusting ISP DNS
- DoH (prefer IP-literal URLs), encrypted **Cloudflare Worker** relay, **Google Apps Script** hop
- Custom host → IP overrides
- GitHub-fed discovery of less-blocked DoH resolvers
- Country-aware `dns autotune`
- Local DoH on a high port (not `:53`) for Windscribe-style custom DNS

## What it does **not** do

DNS-only bypass. IP blocks, SNI/DPI filtering, and TLS resets still need a proxy/VPN tunnel.

## Cloudflare Worker

1. `atur-proxy dns gen-key` → set Worker secret `RELAY_KEY`
2. Deploy `assets/relay_worker.js`
3. **Use a custom domain + Orange Cloud** — `*.workers.dev` is often filtered in Iran
4. `atur-proxy dns setup worker --url https://dns.example.com/`

## Local DoH for VPNs

```bash
atur-proxy dns setup doh-bind
# paste http://127.0.0.1:8453/dns-query into Windscribe custom DoH
atur-proxy dns serve
```

`atur-dns.local` is forced to `127.0.0.1` so the DoH hostname never hits ISP DNS.

## Autotune

```bash
atur-proxy dns autotune
atur-proxy dns autotune --country IR --apply
```
