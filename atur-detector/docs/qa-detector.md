# QA/QC: atur-detector

Automated runner: `./scripts/qa-detector.sh` (writes `/tmp/atur-detector-qa-report.txt`).

## Matrix

| # | Feature | HTTP | SOCKS5 | CLI | Pass criteria |
|---|---------|------|--------|-----|---------------|
| 1 | Clean host allow | ✓ | ✓ | `explain example.com` | Not 403 / not REP_NOT_ALLOWED; explain → Allow |
| 2 | Ads category deny | ✓ | ✓ | `explain doubleclick.net` | HTTP 403 + Forbidden; SOCKS connect fails |
| 3 | Malware stub deny | ✓ | ✓ | `explain evil.example` | Same as ads |
| 4 | Homograph deny | ✓ | ✓ | `explain аmazon.com` | Deny + brand=amazon |
| 5 | Typosquat deny | ✓ | ✓ | `explain amaz0n.com` | Deny + typosquat |
| 6 | Custom allow overlay | ✓ | — | custom_dir allow.txt | Previously denied host allowed |
| 7 | `--detector` + `--block-category` | ✓ | — | serve flags | Ads denied without TOML |
| 8 | `detector status` | — | — | ✓ | pack_version / categories |
| 9 | `detector browser status/install --dry-run` | — | — | ✓ | subscribe URL printed |
| 10 | `pack-assets` | — | — | bin | tarball + manifest |
| 11 | `detector update` | — | — | ✓ | Pulls `manifest.json` + pack from `detector-latest` |
| 12 | Filter subscribe URL | — | — | ✓ | `…/detector-latest/atur-ads.txt` (flat release asset) |
| 13 | Assets CI | — | — | GH Actions | Workflow builds pack, publishes rolling release |

## Deploy checklist

1. Commit detector + QA script.
2. `PUSH=1 make patch` (or minor) → release binaries via `release.yml`.
3. `gh workflow run detector-assets.yml` → confirm `detector-latest` assets.
4. Re-run `./scripts/qa-detector.sh` (update step should pass).

## Layer honesty

YouTube/Spotify **player** ads are not blocked by L0 host verdict — covered in `streaming-ads.md`. Browser companion is L1; MITM is Phase 3.
