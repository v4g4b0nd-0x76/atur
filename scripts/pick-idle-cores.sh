#!/usr/bin/env bash
# Rank Linux CPU cores by idle time and print a TOML-ready `cores = [...]` line
# for atur-proxy http_proxy config.
#
# Usage:
#   ./scripts/pick-idle-cores.sh [COUNT] [SAMPLE_MS]
#
# Examples:
#   ./scripts/pick-idle-cores.sh          # pick 1 least-busy core
#   ./scripts/pick-idle-cores.sh 4 250    # pick 4 cores, 250ms sample window
#
# Then in atur.toml:
#   [http_proxy]
#   workers = 4
#   cores = [2, 5, 0, 1]   # from this script
set -euo pipefail

COUNT="${1:-1}"
SAMPLE_MS="${2:-200}"

if [[ ! "$COUNT" =~ ^[0-9]+$ ]] || [[ "$COUNT" -lt 1 ]]; then
  echo "error: COUNT must be a positive integer (got: $COUNT)" >&2
  echo "usage: $0 [COUNT] [SAMPLE_MS]" >&2
  exit 1
fi

if [[ ! -r /proc/stat ]]; then
  echo "error: /proc/stat is not readable (Linux only)" >&2
  exit 1
fi

# Emit: core_id idle total  (idle = idle+iowait; total = first 8 fields)
snapshot_cpus() {
  awk '
    /^cpu[0-9]/ {
      core = substr($1, 4)
      idle = $5 + $6
      total = 0
      for (i = 2; i <= 9; i++) total += $i
      print core, idle, total
    }
  ' /proc/stat
}

rank_cores() {
  local before_file="$1"
  local after_file="$2"
  awk -v count="$COUNT" '
    FNR == NR {
      idle1[$1] = $2
      total1[$1] = $3
      next
    }
    {
      id = $1
      di = $2 - idle1[id]
      dt = $3 - total1[id]
      if (dt <= 0) ratio = 1.0
      else ratio = di / dt
      printf "%.10f %d\n", ratio, id
    }
  ' "$before_file" "$after_file" \
    | sort -nr \
    | awk -v count="$COUNT" '
        {
          cores[n++] = $2
        }
        END {
          if (n < 1) {
            print "error: no cpuN lines in /proc/stat" > "/dev/stderr"
            exit 1
          }
          limit = (count < n) ? count : n
          printf "cores = ["
          for (i = 0; i < limit; i++) {
            if (i) printf ", "
            printf "%d", cores[i]
          }
          printf "]\n"
          printf "# ranked least-busy → busiest (top %d of %d)\n", limit, n > "/dev/stderr"
          for (i = 0; i < limit; i++) {
            printf "#   core %d\n", cores[i] > "/dev/stderr"
          }
        }
      '
}

tmp_a="$(mktemp)"
tmp_b="$(mktemp)"
cleanup() { rm -f "$tmp_a" "$tmp_b"; }
trap cleanup EXIT

snapshot_cpus >"$tmp_a"
sleep_secs="$(awk -v ms="$SAMPLE_MS" 'BEGIN { printf "%.3f", ms / 1000 }')"
sleep "$sleep_secs"
snapshot_cpus >"$tmp_b"

rank_cores "$tmp_a" "$tmp_b"
echo "# paste under [http_proxy] with workers = ${COUNT}" >&2
