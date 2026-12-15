#!/bin/sh
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# static-analysis.sh — 0.0.2 W5 item 50: the static analysis battery.
#
# DEV-TOOLS ONLY, zero runtime dependency: Coccinelle (spatch) and
# sparse run per-file over src/; neither is ever a compile or link
# input of any product binary. THE GATE (plan W5/50): the rule set is
# committed, and every finding is fixed or dispositioned — the live
# census is held by scripts/gates/static-analysis-census.txt (the exact
# finding lines, post-fix residuals), and `--check` fails on any line
# not in that census: a NEW finding cannot appear silently; it must be
# fixed (dropping the census to match) or dispositioned (the census
# gains a line AND the report gains its rationale). The dispositions
# live in docs/reports/h2-static-analysis.md.
#
# MACHINE LAW: refuses to run at load >= 3.0 like every gate runner.
#
# usage: scripts/static-analysis.sh [--check]
set -u

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

load=$(cut -d' ' -f1 /proc/loadavg)
gate=$(awk -v l="$load" 'BEGIN{ print (l < 3.0) ? 1 : 0 }')
if [ "$gate" != "1" ]; then
    echo "static-analysis: machine law — load $load >= 3.0, refusing"
    exit 1
fi

OUT=build/static
CENSUS=scripts/gates/static-analysis-census.txt
mkdir -p "$OUT"
FIND="$OUT/findings.txt"
: > "$FIND"

# ---- Coccinelle: the semantic patches -----------------------------------
# Rules report via python callbacks (ALLOC-UNCHECKED / FREE-USE /
# DOUBLE-FREE / SNPRINTF-FIT) or by emitting a transformation diff
# (memcpy_sizeof_ptr): for the diff channel a hunk header plus at
# least one minus line is the finding. Per-file, nice'd.
if command -v spatch >/dev/null 2>&1; then
    for rule in scripts/coccinelle/*.cocci; do
        for f in $(find src -name '*.c' | sort); do
            nice -n 19 spatch --sp-file "$rule" "$f" 2>/dev/null > "$OUT/.sp" || true
            if [ -s "$OUT/.sp" ]; then
                if grep -qE '^(ALLOC-|FREE-|DOUBLE-|SNPRINTF-)' "$OUT/.sp"; then
                    grep -E '^(ALLOC-|FREE-|DOUBLE-|SNPRINTF-)' "$OUT/.sp" >> "$FIND"
                fi
                if grep -q '^---' "$OUT/.sp"; then
                    echo "SPATCH-HIT: $(basename "$rule") $f" >> "$FIND"
                fi
            fi
        done
    done
    echo "-- coccinelle: $(grep -c '^SPATCH-HIT\|^ALLOC-\|^FREE-\|^DOUBLE-\|^SNPRINTF-' "$FIND" || true) semantic findings"
else
    echo "static-analysis: spatch not found — coccinelle class SKIPPED loudly"
fi

# ---- sparse: the type checker -------------------------------------------
# No class is silenced by flag: the internal-test-surface decl class
# (~80 externs, the a_realtime_conn_test_conn pattern) and the
# constant-byte-store truncation class (the LE serializers splitting
# constant fourccs — the narrowing IS the operation) are DISPOSITIONED
# in the census + report, not suppressed — so a new member of either
# class still shows up in a census diff instead of hiding behind a
# -Wno- flag.
if command -v sparse >/dev/null 2>&1; then
    for f in $(find src -name '*.c' | sort); do
        nice -n 19 sparse -std=c17 -D_GNU_SOURCE -D_DEFAULT_SOURCE \
            -Iinclude "$f" 2>&1 | grep -v "^ " >> "$FIND" || true
    done
    echo "-- sparse: $(grep -c 'warning:' "$FIND" || true) warnings"
else
    echo "static-analysis: sparse not found — sparse class SKIPPED loudly"
fi

LC_ALL=C sort -u -o "$FIND" "$FIND"
n=$(grep -c . "$FIND" || true)
echo "static-analysis: $n finding lines -> $FIND (census: $CENSUS)"

if [ "${1:-}" = "--check" ]; then
    if [ ! -f "$CENSUS" ]; then
        echo "static-analysis --check: no census committed — record the post-fix state first"
        exit 1
    fi
    # every live finding must be in the census; the census must not
    # carry findings the tree no longer produces (stale dispositions
    # are removed with their code)
    new=$(LC_ALL=C comm -23 "$FIND" "$CENSUS" | grep -c . || true)
    gone=$(LC_ALL=C comm -13 "$FIND" "$CENSUS" | grep -c . || true)
    if [ "$new" != "0" ]; then
        echo "static-analysis --check: FAIL — $new undispositioned new finding(s):"
        LC_ALL=C comm -23 "$FIND" "$CENSUS" | head -10
        exit 1
    fi
    if [ "$gone" != "0" ]; then
        echo "static-analysis --check: FAIL — $gone census line(s) no longer produced (prune them + the report):"
        comm -13 "$FIND" "$CENSUS" | head -5
        exit 1
    fi
    echo "static-analysis --check: census exact — every finding dispositioned (load $load)"
fi
exit 0
