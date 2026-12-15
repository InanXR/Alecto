#!/bin/sh
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# microgate.sh — 0.0.2 β-3 (amendment A27): the tiered microbenchmark
# regression gate.
#
# THE LAW: a 20% single-op regression cannot hide inside an averaged
# full bench (the CockroachDB '26 multi-tier lineage). Each op is
# gated ALONE: |median - baseline| must sit inside
#     max(k_floor, TOL x baseline)
# where k_floor = 3 x baseline_MAD (the noise floor, same-distribution
# test) and TOL defaults to 20% (the amendment's named number).
#
# MACHINE LAW: refuses to run at load >= 3.0 (the standing order);
# the runner records the load at verdict time in the output so a
# reviewer can audit the noise conditions.
#
# Baselines live in tests/support/microbench_baseline.json (median + MAD per
# op, hardware-stamped). `make microbaseline` re-baselines on this box
# — honest, loud, and re-stamped, never silent.
set -u

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

BASE=tests/support/microbench_baseline.json
TOL=${ALECTO_MICRO_TOL_PCT:-20}
OUT=$(mktemp /tmp/alecto-microgate-XXXXXX)

load=$(cut -d' ' -f1 /proc/loadavg)
gate=$(awk -v l="$load" 'BEGIN{ print (l < 3.0) ? 1 : 0 }')
if [ "$gate" != "1" ]; then
    echo "microgate: machine law — load $load >= 3.0, refusing to measure"
    exit 1
fi

if [ ! -x bin/test_micro ]; then
    echo "microgate: bin/test_micro missing (make bin/test_micro)"
    exit 1
fi

ALECTO_MICRO_MEASURE=1 nice -n 19 bin/test_micro 31337 > "$OUT" 2>&1 || {
    echo "microgate: the measure run itself failed:"; tail -5 "$OUT"; exit 1; }

if [ ! -f "$BASE" ]; then
    echo "microgate: no baseline at $BASE — run 'make microbaseline' first"
    echo "  (baselines are hardware-specific; a fresh box re-baselines honestly)"
    exit 1
fi

fail=0
n=0
for name in $(sed -n 's/^.*"op": "\([a-z0-9_]*\)".*/\1/p' "$BASE"); do
    base_med=$(sed -n "/\"op\": \"$name\"/,/}/s/.*\"median\": \([0-9.]*\).*/\1/p" "$BASE")
    base_mad=$(sed -n "/\"op\": \"$name\"/,/}/s/.*\"mad\": \([0-9.]*\).*/\1/p" "$BASE")
    got_med=$(grep "^MICRO $name " "$OUT" | sed 's/.*median=\([0-9.]*\).*/\1/')
    got_mad=$(grep "^MICRO $name " "$OUT" | sed 's/.*mad=\([0-9.]*\).*/\1/')
    if [ -z "$got_med" ]; then
        echo "microgate FAIL: op $name produced no measurement"
        fail=1; continue
    fi
    n=$((n + 1))
    verdict=$(awk -v bm="$base_med" -v bmad="$base_mad" -v gm="$got_med" \
                    -v tol="$TOL" 'BEGIN{
        floor = 3.0 * bmad
        d = gm - bm; if (d < 0) d = -d
        lim = floor; p = tol / 100.0 * bm; if (p > lim) lim = p
        printf "%s reg=%.1f%% floor=%.1f lim=%.1f", (d <= lim) ? "ok" : "FAIL", 100.0*d/bm, floor, lim
    }')
    case "$verdict" in
    ok*)   printf '  microgate: %-18s ok   %s\n' "$name" "$verdict" ;;
    FAIL*) printf '  microgate: %-18s FAIL %s\n' "$name" "$verdict"
           printf '           base median=%s mad=%s | now median=%s mad=%s\n' \
                  "$base_med" "$base_mad" "$got_med" "$got_mad"
           fail=1 ;;
    esac
done

rm -f "$OUT"
if [ "$fail" != 0 ]; then
    echo "microgate: FAIL — a single-op regression escaped the tier gate (load $load)"
    exit 1
fi
echo "microgate: $n/$n tiers within tolerance (tol ${TOL}%, load $load)"
