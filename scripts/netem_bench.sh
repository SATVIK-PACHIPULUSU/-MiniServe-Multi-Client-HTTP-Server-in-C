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

cleanup() {
  if [[ -n "$SRV_PID" ]]; then
    kill -INT "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
  fi
  if [[ "$DRY_RUN" -eq 0 ]]; then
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
if [[ ! -x "$BIN" ]]; then
  echo "Building release binary..."
  make release
fi

PROFILES=(
  "delay_20ms:root netem delay 20ms"
  "jitter_20ms_5ms:root netem delay 20ms 5ms distribution normal"
  "reorder_25pct:root netem delay 10ms reorder 25% 50%"
  "burst_loss_15pct:root netem loss gemodel 15% 50% 0% 0%"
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

"$BIN" -p "$HTTP_PORT" -u "$UDP_PORT" -r ./www -q &
SRV_PID=$!
sleep 0.4

for p in "${PROFILES[@]}"; do
  name="${p%%:*}"
  args="${p#*:}"
  echo "--- Profile: $name ---"
  run_tc qdisc replace dev lo $args
  for mode in stopwait sr-arq hybrid-fec; do
    "$BIN" --rudp-client 127.0.0.1 "$UDP_PORT" --count 60 --loss 0 --rudp-mode "$mode"
  done
done
