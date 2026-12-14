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
atur-proxy detector browser install --open   # opens local helper (abp: protocol)
atur-proxy detector browser status
atur-proxy detector browser uninstall
```

### Subscribe the filter (required for YT DOM/scriptlet ads)

1. Install **uBlock Origin**.
2. Open **Dashboard → Filter lists → Import** (or “Import from URL”).
3. Paste:
   `https://github.com/v4g4b0nd-0x76/atur/releases/download/detector-latest/atur-ads.txt`
4. Apply changes.

Do **not** rely on `subscribe.adblockplus.org` — that bounce host is often NXDOMAIN.
Prefer the `abp:subscribe?…` link from `subscribe.html` or manual Import.

Honesty: Chrome will not silently force-install extensions. The CLI deploys the
filter file, userscripts (when a manager folder exists), a local subscribe helper,
and a marked managed JSON note under `~/.config/*/policies/managed/`.
