.PHONY: build build-gnu build-musl build-mac gui-linux gui-linux-install gui-linux-test gui-mac gui-mac-install gui-mac-install-test gui-install test run caps patch minor major \
	perf-setup analytics analytics-record analytics-report analytics-flame analytics-alloc analytics-clean

# Which workspace binary to operate on. Override per-invocation, e.g.:
#   make build bin=atur-proxy
bin ?= atur-proxy

# Perf analytics knobs (override: make analytics CONCURRENCY=128 DURATION=8)
CONCURRENCY ?= 64
DURATION ?= 6
PERF_FREQ ?= 997
ALLOC_ITERS ?= 3000

build:
	@./scripts/build.sh auto $(bin)
build-gnu:
	@./scripts/build.sh gnu $(bin)
build-musl:
	@./scripts/build.sh musl $(bin)
build-mac:
	@./scripts/build.sh mac $(bin)


test:
	@cargo test --bin $(bin)
# Linux: allow binding :53 without root (alternative to systemd AmbientCapabilities)
caps:
	@sudo setcap cap_net_bind_service=+ep ./target/release/$(bin)

# --- perf / analytics -------------------------------------------------------
# One-time host setup (prompts for sudo). Lowers perf_event_paranoid and persists it.
perf-setup:
	@sudo ./scripts/perf-setup.sh

# Full analytics: build release-perf → perf record → text report under target/perf/
analytics:
	@CONCURRENCY="$(CONCURRENCY)" DURATION="$(DURATION)" PERF_FREQ="$(PERF_FREQ)" \
		./scripts/perf-analytics.sh all

analytics-record:
	@CONCURRENCY="$(CONCURRENCY)" DURATION="$(DURATION)" PERF_FREQ="$(PERF_FREQ)" \
		./scripts/perf-analytics.sh record

analytics-report:
	@./scripts/perf-analytics.sh report

# Requires ~/FlameGraph (Brendan Gregg's scripts).
analytics-flame:
	@./scripts/perf-analytics.sh flame

# Counting-allocator hot-path profile (no kernel perf needed).
analytics-alloc:
	@ALLOC_ITERS="$(ALLOC_ITERS)" ./scripts/perf-analytics.sh alloc

analytics-clean:
	@rm -rf ./target/perf
	@echo "removed ./target/perf"

# Semver bump: updates Cargo.toml, commits "chore: release vX.Y.Z" (triggers release.yml), tags vX.Y.Z
# Optional: PUSH=1 make patch  (also pushes commit + tag)
patch:
	@PUSH="$(PUSH)" ./scripts/bump.sh patch
minor:
	@PUSH="$(PUSH)" ./scripts/bump.sh minor
major:
	@PUSH="$(PUSH)" ./scripts/bump.sh major

