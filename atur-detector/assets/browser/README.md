# Browser companion assets

Same-origin YouTube/Spotify ads cannot be removed by DNS or CONNECT-host blocklists.
These files are the **L1** layer: filter lists + userscripts installed via
`atur-proxy detector browser install`.

## Contents

| Path | Purpose |
|------|---------|
| `filters/atur-ads.txt` | ABP/uBO network + scriptlet rules |
| `userscripts/*.user.js` | Tampermonkey/Violentmonkey fallback |
| `install/*.template` | Chromium managed JSON / Firefox policy hints |

## Subscribe URL (stable)

After the daily pack publish:

`https://github.com/v4g4b0nd-0x76/atur/releases/download/detector-latest/atur-ads.txt`

(GitHub Releases flatten paths; the file lives at the tag root as `atur-ads.txt`.)

## Install

```bash
atur-proxy detector update
atur-proxy detector browser install
atur-proxy detector browser status
atur-proxy detector browser uninstall
```

Honesty: Chrome will not silently force-install extensions. The CLI deploys filters,
opens the ABP subscribe link, drops userscripts when a manager folder exists, and
writes a marked managed JSON note under `~/.config/*/policies/managed/`.
