# YouTube / Spotify ads: what host blocklists can and cannot do

## Layers

| Layer | Mechanism | YT mid-rolls | Spotify audio ads | Third-party trackers |
|-------|-----------|--------------|-------------------|----------------------|
| **L0** `atur-detector` | Host/URL verdict in HTTP/SOCKS policy | No | No | Yes |
| **L1** browser companion | uBO scriptlets / userscripts | Yes (web) | Partial (web) | Yes |
| **L2** MITM scrubber (Phase 3) | Decrypt + JSON/manifest rewrite | Yes | Yes (with CA) | Yes |
| **L3** frontends | Spoof → Invidious/Piped | N/A (no ads) | N/A | N/A |

## Why DNS / CONNECT host blocks fail for YT

Player ads are scheduled inside the **same-origin** Innertube JSON
(`adPlacements`, `playerAds`, `adSlots`). Media still comes from `*.googlevideo.com`.
Blocking that host breaks video. Browser blockers prune JSON via scriptlets before
the player reads it.

## Spotify

Ads often share audio CDNs with songs. Safe L0 targets: telemetry hosts such as
`adeventtracker.spotify.com`. Desktop apps may need LD_PRELOAD or MITM (documented
in Phase 3 design) — not the core detector.

## Explain CLI

```bash
atur-proxy detector explain www.youtube.com
```

Expect **allow** at L0 for `youtube.com` / `googlevideo.com`. Use
`detector browser install` for L1, or wait for optional L2 MITM.
