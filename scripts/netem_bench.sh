#!/usr/bin/env bash
# MiniServe v2.0 Reproducible Linux tc/netem Transport Experiment Harness
# Supports --dry-run (safe preview without root) or live kernel netem sweeps on loopback `lo`.
set -euo pipefail

DRY_RUN=0
if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
fi

BIN="./bin/miniserve"
UDP_PORT=18091
HTTP_PORT=18090
SRV_PID=""
CHANGED=0

cleanup() {
  if [[ -n "$SRV_PID" ]]; then
    kill -INT "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
  fi
  if [[ "$CHANGED" -eq 1 ]]; then
    sudo -n tc qdisc del dev lo root 2>/dev/null || tc qdisc del dev lo root 2>/dev/null || true
  fi
}
trap cleanup EXIT

run_tc() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[DRY-RUN] tc $*"
  else
    if ! tc "$@"; then
      sudo tc "$@"
    fi
  fi
}

echo "=== MiniServe tc netem Reproducible Transport Profiles ==="
if [[ "$DRY_RUN" -eq 0 && ! -x "$BIN" ]]; then
  echo "Building release binary..."
  make release
fi

PROFILES=(
  "delay_20ms:root netem delay 20ms"
  "jitter_20ms_5ms:root netem delay 20ms 5ms distribution normal"
  "reorder_25pct:root netem delay 10ms reorder 25% 50%"
  "burst_loss_15pct:root netem loss gemodel 10% 50% 90% 0%"
)

if [[ "$DRY_RUN" -eq 1 ]]; then
  for p in "${PROFILES[@]}"; do
    name="${p%%:*}"
    args="${p#*:}"
    echo "--- Profile: $name ---"
    run_tc qdisc replace dev lo $args
    echo "[DRY-RUN] $BIN --rudp-client 127.0.0.1 $UDP_PORT --count 60 --loss 0 --rudp-mode {stopwait,sr-arq,hybrid-fec}"
  done
  echo "[DRY-RUN] Complete."
  exit 0
fi

if tc qdisc show dev lo | grep ' root ' | grep -qv ' noqueue '; then
  echo "Use an isolated network namespace with an unconfigured loopback." >&2
  exit 1
fi
mkdir -p benchmarks
out=$(mktemp -d benchmarks/netem.XXXXXX)
"$BIN" -p "$HTTP_PORT" -u "$UDP_PORT" -r ./www -q &
SRV_PID=$!
sleep 0.4

for p in "${PROFILES[@]}"; do
  name="${p%%:*}"
  args="${p#*:}"
  echo "--- Profile: $name ---"
  run_tc qdisc replace dev lo $args
  CHANGED=1
  for mode in stopwait sr-arq hybrid-fec; do
    for trial in 1 2 3; do
      result=$("$BIN" --rudp-client 127.0.0.1 "$UDP_PORT" --count 60 --loss 0 --rudp-mode "$mode") || test -n "$result"
      printf '%s\t%s\t%s\n' "$name" "$trial" "$result" >> "$out/raw.tsv"
    done
  done
done
python3 - "$out" <<'PY'
import csv, json, sys
from pathlib import Path
out = Path(sys.argv[1])
rows = []
for line in (out / 'raw.tsv').read_text().splitlines():
    profile, trial, result = line.split('\t', 2)
    rows.append(dict(profile=profile, trial=int(trial), **json.loads(result)))
(out / 'results.json').write_text(json.dumps(rows, indent=2))
with (out / 'results.csv').open('w', newline='') as f:
    writer = csv.DictWriter(f, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
print(out)
PY
