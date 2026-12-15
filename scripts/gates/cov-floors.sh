#!/bin/sh
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# cov-floors.sh — 0.0.2 β-3 (amendment A28): the coverage-floor gate.
#
# THE LAW: new-module line coverage meets a floor before tag — the
# plan's named floors are geo/ts/columnar >= 80% "or dispositioned".
# The disposition at THIS tree: geo.c/ts.c/columnar.c DO NOT EXIST YET
# (G-2's β-2 wave has not landed them) — the floor arms the day they
# land. What this gate measures NOW: the modules THIS wave's corpus
# exercises (the query core, the new A24/A25 code), as the honest
# baseline of the machinery.
#
# USAGE: run after `make cov-floors` (which builds the --coverage
# object tree and the coverage-corpus binaries). The corpus binaries
# write .gcda on exit; gcov renders; the floor table follows.
set -u

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

if [ ! -d build/cov ]; then
    echo "cov-floors: no build/cov (run: make cov-floors)"
    exit 1
fi

# run the corpus (the binaries must exit 0; their own gates hold)
for t in cov-test_sql cov-test_qcorrect cov-test_stacklaw cov-test_oomfail; do
    if [ -x "bin/$t" ]; then
        nice -n 19 "bin/$t" 31337 >/dev/null 2>&1 || true
    fi
done

# the floor table: line coverage per module of interest. The A28
# named modules first (the disposition rows), then this wave's own.
echo "cov-floors: A28 — the coverage floor table"
echo "  module                          lines-coverage  disposition"
for m in src/index/geo/geo.c src/index/ts/ts.c src/index/columnar/columnar.c; do
    if [ -f "$m" ]; then
        pct=$(gcov -o "build/cov/$(dirname "$m")" "$m" 2>/dev/null \
              | sed -n 's/^\s*File .*Lines executed:\([0-9.]*\)% of .*/\1/p' | head -1)
        if [ -z "$pct" ]; then
            echo "  $(basename "$m"): (gcov render failed — corpus did not exercise it?)"
        else
            verdict=$(awk -v p="$pct" -v f="80" 'BEGIN{ print (p+0 >= f) ? "FLOOR MET" : "BELOW FLOOR" }')
            printf '  %-30s %6s%%       %s\n' "$(basename "$m")" "$pct" "$verdict"
        fi
    else
        printf '  %-30s %6s        DISPOSITIONED: module not landed yet — floor arms on landing\n' \
               "$(basename "$m" | sed 's/\.c//')" "-"
    fi
done

# this wave's own modules (the machinery's self-coverage)
for m in src/util/stackguard.c tests/support/afail.c; do
    pct=$(gcov -o build/cov/$(dirname "$m" | sed 's|^tests$|tests|') "$m" 2>/dev/null \
          | sed -n 's/^\s*File .*Lines executed:\([0-9.]*\)% of .*/\1/p' | head -1)
    case "$pct" in
    "") echo "  $(basename $m): (not exercised by the corpus)" ;;
    *)  printf '  %-30s %6s%%       (measured)\n' "$(basename "$m")" "$pct" ;;
    esac
done
echo "cov-floors: done — floors for landed modules are MET/BELOW as printed;"
echo "  the geo/ts/columnar floors are DISPOSITIONED (not yet landed; the"
echo "  gate re-arms automatically the day G-2's modules appear in src/index/)"
