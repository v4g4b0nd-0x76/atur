# atur-detector assets

Human-editable source of truth for the published pack.

```
assets/
  sources.toml          # upstream URLs → category
  brands/brands.toml    # homograph / typosquat watchlist
  stub/*.txt            # embedded offline seeds
  overlays/*.txt        # !domain removals / additions after fetch
  browser/              # L1 companion (filters + userscripts)
```

Build locally:

```bash
cargo run -p atur-detector --features pack --bin pack-assets -- \
  --assets atur-detector/assets --out /tmp/atur-pack
```

Daily CI publishes to the rolling `detector-latest` release.
