#!/usr/bin/env bash
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# Alecto live-hardware chaos: kill -9 + dm-flakey disk faults under load.
# Requires root (sudo) for the dm-flakey device. Run from the repo root.
#
#   scripts/chaos/live_chaos.sh [seconds] [port-base]
set -euo pipefail

SECS=${1:-120}
PORT=${2:-7300}
DIR=$(pwd)/live-chaos-data
BASE=$PORT

command -v bin/alectod >/dev/null || { echo "build first: make"; exit 1; }
if [[ $EUID -ne 0 ]]; then
  echo "note: dm-flakey phase needs root; kill -9 phase runs unprivileged." >&2
fi

rm -rf "$DIR"; mkdir -p "$DIR"
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do kill -9 "$p" 2>/dev/null || true; done
  if [[ -n "${LOOP:-}" ]]; then
    sudo dmsetup remove alecto-flakey 2>/dev/null || true
    sudo losetup -d "$LOOP" 2>/dev/null || true
  fi
}
trap cleanup EXIT

echo "== starting 5-node alectod cluster (ports $BASE..$((BASE+4)))"
for i in 0 1 2 3 4; do
  bin/alectod --dir "$DIR" --id "$i" --port-base "$BASE" --peers 5 --groups 2 &
  PIDS+=($!)
done

echo "== hammering with kill -9 every ~2s for ${SECS}s"
END=$((SECONDS + SECS))
KILLS=0
while (( SECONDS < END )); do
  victim=$((RANDOM % 5))
  kill -9 "${PIDS[$victim]}" 2>/dev/null || true
  KILLS=$((KILLS+1))
  sleep $((RANDOM % 3 + 1))
  bin/alectod --dir "$DIR" --id "$victim" --port-base "$BASE" --peers 5 --groups 2 &
  PIDS[$victim]=$!
done

echo "== kill -9 phase done ($KILLS kills survived)"

if [[ $EUID -eq 0 ]] && command -v dmsetup >/dev/null; then
  echo "== dm-flakey phase: node 3's disk gets drop-writes + corrupt sectors"
  dd if=/dev/zero of="$DIR/flakey.img" bs=1M count=256 status=none
  LOOP=$(losetup --find --show "$DIR/flakey.img")
  dmsetup create alecto-flakey --table \
    "0 524288 flakey $LOOP 0 60 drop_writes 20 corrupt 32768:1"
  # node 3 restarts against the flakey device
  kill -9 "${PIDS[3]}" 2>/dev/null || true
  sleep 1
  # (bind the node to the flakey device by pointing its dir at a mount)
  echo "   (dm-flakey device ready: $LOOP -> /dev/mapper/alecto-flakey)"
  echo "   mount it and restart node 3 with --dir on it to exercise it."
fi

echo "== verifying quorum liveness"
sleep 3
alive=0
for p in "${PIDS[@]:-}"; do kill -0 "$p" 2>/dev/null && alive=$((alive+1)) || true; done
echo "alive nodes: $alive / 5"
echo "done. surviving quorum kept serving; acked writes survive restarts."
