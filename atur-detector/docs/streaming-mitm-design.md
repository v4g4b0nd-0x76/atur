# Phase 3 design: optional streaming MITM scrubber

**Status:** design only — not required for detector MVP.  
**Threat model:** explicit user-installed CA; fail-open on parse errors; never default-on.

## Goals

Strip same-origin YouTube ad schedules and selected Spotify ad/telemetry requests
after TLS decryption, without breaking media CDNs.

## Non-goals

- Silent CA install
- Cert-pinned Google/Spotify mobile apps (document as unsupported)
- Replacing L1 browser companion for web users

## Proposed surface

```text
atur-proxy --mitm-hosts=youtube.com,googlevideo.com,spotify.com
# or [mitm] in atur.toml with ca_cert / ca_key paths
```

Separate crate or feature: `atur-mitm` consumed by proxy only when enabled.

## Modules

1. **Innertube JSON prune** — data-driven field list (from pack `mitm/yt-prune-fields.txt`),
   rewrite `/youtubei/v1/player` and HTML-embedded `ytInitialPlayerResponse`.
2. **DASH/HLS ad periods** — strip SSAI periods/timeline when distinguishable.
3. **Path denylist** — `/ptracking`, `/pagead/`, `/get_midroll_info`, Spotify adevent URLs.
4. **Force-TCP** — deny QUIC/UDP for MITM hosts so CONNECT/MITM sees YT (gomitm lesson).

## Integration with detector

Detector stays host/URL verdict. MITM asks: “is this host on the mitm allowlist?”
Pack may ship `streaming_ads_cdn` for L0 third-party CDNs only.

## References (external)

- Privaxy (Rust MITM + EasyList/scriptlets)
- YTScrubGateway (mitmproxy Innertube + DASH)
- gomitm (force TCP / kill QUIC)
- abba23/spotify-adblock (desktop LD_PRELOAD companion)
