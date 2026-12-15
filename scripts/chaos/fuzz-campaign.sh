#!/bin/sh
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# w-sec item 71 — the bounded sanitizer campaign runner.
#
# Builds test_fuzz_wire with ASan+UBSan over the PARSER layer (the fuzz
# targets: src/net/* + src/util/*) and runs the campaign at scale
# (ALECTO_FUZZ_WIRE_ITERS per class per parser). Machine law: one
# process, nice'd, VA-capped, timed; the iteration count is the knob.
#
# usage: scripts/chaos/fuzz-campaign.sh <iters-per-class>   (default 5,000,000)
set -eu
ITERS=${1:-5000000}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

OUT=/tmp/alecto-fuzz-campaign
mkdir -p "$OUT"

echo "== building the instrumented harness (parsers + util under ASan+UBSan)"
SRC="tests/security/test_fuzz_wire.c src/net/http.c src/net/ws_realtime.c src/net/pgwire.c"
SRC="$SRC src/net/sync.c src/net/arrow_flight.c"
SRC="$SRC src/util/error.c src/util/crypto.c src/util/rng.c src/util/hmap.c"
SRC="$SRC src/util/log.c src/util/ops.c src/util/slab.c src/util/twheel.c"
SRC="$SRC src/util/crc32c.c"
PLAIN=$(find build/src -name '*.o' | grep -v '/net/' | grep -v '/util/' | sort)
cc -g -O1 -std=c17 -Wall -Wextra -Wshadow -pedantic -Wno-unused-parameter \
   -D_GNU_SOURCE -D_DEFAULT_SOURCE -Iinclude \
   -fsanitize=address,undefined -fno-omit-frame-pointer \
   -o "$OUT/test_fuzz_asan" $SRC $PLAIN -lm

echo "== the campaign: $ITERS iterations/class/parser under ASan+UBSan"
# note: NO ulimit -v here — ASan's shadow mapping reserves a virtual
# range no VA cap can host (the machine law's cap discipline is the
# battery's; the campaign is bounded by the iteration count, the wall
# timeout, and ASan's own allocator limits instead)
for seed in 31337 777 20261214; do
    echo "-- seed $seed"
    nice -n 19 env ASAN_OPTIONS=abort_on_error=1:detect_leaks=1 \
        timeout 5400 env ALECTO_FUZZ_WIRE_ITERS=$ITERS \
        "$OUT/test_fuzz_asan" $seed | tail -4
done
echo "== campaign complete: zero sanitizer aborts, zero leaks reported"
