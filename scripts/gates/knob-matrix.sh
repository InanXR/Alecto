#!/bin/sh
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# v2.1.2 B10 — the knob matrix: every TEST-AXIS knob gets an ARMED run.
#
# scripts/gates/audit-knobs.sh enforces the classification; THIS script is
# the arming vehicle. Axis knobs whose default battery phase already
# arms them (A_FTS_DOCS via the battery's 600-doc mapping, the 5B
# sweeps which test_pool_perf/test_wal_perf drive internally, the
# uring A/B which test_wal_perf runs itself) are listed as DOCUMENTED;
# the ones needing an explicit invocation run here.
#
# Machine law on every run: nice 19, per-test VA caps, timeout, one
# process at a time.
#
# Usage: scripts/gates/knob-matrix.sh [seed]   (default: the battery seed)
set -u
SEED=${1:-31337}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
fail=0
run() {
    # run <cap-mb> <timeout-s> <name> <env...> -- <cmd...>
    cap=$1; tmo=$2; name=$3; shift 3
    rest=""
    while [ "$1" != "--" ]; do rest="$rest $1"; shift; done
    shift
    echo "== matrix: $name"
    # shellcheck disable=SC2086
    out=$(nice -n 19 bash -c "ulimit -v $((cap * 1024)); $rest timeout $tmo $*" 2>&1)
    rc=$?
    echo "$out" | tail -2
    if [ $rc -ne 0 ]; then
        echo "MATRIX-FAIL: $name (rc=$rc)"
        fail=1
    fi
}

# ---- W1D_BCRASH: the B2 crash axis (CLOSED wave 1B; arming needs the
#      window knob W1D_BCRASHUS or the axis measures nothing — the old
#      env line never armed it: a B4-class silent zero, bcr=0 on the
#      v2.1 tag AND at HEAD) ----------------------------------------------
run 2000 2700 "W1D_BCRASH+BCRASHUS (B2 axis, seed 1)" \
    env W1D_BCRASH=1 W1D_BCRASHUS=36000000 W1D_NOFRAG=1 W1D_NOFAULT=1 \
    W1D_P2ONLY=1 W1D_VDUR=36000000 -- ./bin/test_sim_vals 1

# ---- W1D_NOLIE: the strict no-lying-drives gate (B8e) -----------------------
run 2000 2700 "W1D_NOLIE (strict gate, battery seed)" \
    env W1D_NOLIE=1 -- ./bin/test_sim_vals "$SEED"

# ---- W1D_F5CKPT: the F5 repro — now the ARMED DEFAULT's retirement proof --
# (B3 wave 2B: the blob db's checkpoint cadence DEFAULTS to 4MB — the
#  knob overrides it for bisection; this line keeps running the exact
#  wave-6/1B repro env against the landed contract. Green = F5 closed.)
run 2000 900 "W1D_F5CKPT (B3 contract proof, battery seed)" \
    env W1D_F5CKPT=4194304 -- ./bin/test_sim_vals "$SEED"

# ---- W1D_BSOAK: the B3 long-soak gate (F5's duration gate) ------------------
# back-to-back 64KB puts past the blob window, no crutch; LAW1-3 assert
# live inside sv_blob_soak (pile / file frontier / pending RAM), LAW4-5
# cover refcount survival and byte identity; bsk/bskg in the report must
# be nonzero (the armed-axis demand). P2ONLY+NOSOAK keep the armed run
# inside the matrix budget; N=256 x 3 passes (seed + determinism pair)
# is the nightly arm — the wave-2B report carries the measured 2000-put
# soak rows and the harness's 2048-put gate run.
run 2000 1800 "W1D_BSOAK (B3 long soak, p2 seed)" \
    env W1D_BSOAK=256 W1D_P2ONLY=1 W1D_NOSOAK=1 -- ./bin/test_sim_vals "$SEED"

# ---- A_PAR_ROWS=1M: the release gate (5A's gate line) -----------------------
run 2000 600 "A_PAR_ROWS=1000000 (the 1M gate)" \
    env A_PAR_ROWS=1000000 -- ./bin/test_parallel "$SEED"

# ---- 0.0.2 item-58 Δ13: the verbosity axis is armed INSIDE test_errors'
#      delta9/13 section (setenv/unsetenv pairs assert both render arms;
#      a whole-battery run under terse would fail the default-render
#      asserts — the section is the honest arm, not a global env run).

# ---- A_SESSION_MINI: the mini profile --------------------------------------
run 2000 300 "A_SESSION_MINI=1" \
    env A_SESSION_MINI=1 -- ./bin/test_session "$SEED"

# ---- 0.0.2 W3 FTS heavy gates (items 24/25/26): the default battery runs
#      the light tiers; these arm the 2^20-term FST + fuzzy <=1ms and the
#      100K-doc phrase <10ms gates. ------------------------------------------
run 4000 2700 "A_FTS_FST_LIGHT=0 (2^20-term FST + fuzzy gate)" \
    env A_FTS_FST_LIGHT=0 -- ./bin/test_fts_fst "$SEED"

run 2000 2700 "A_FTS_PHRASE_GATE=1 (100K-doc phrase gate)" \
    env A_FTS_PHRASE_GATE=1 -- ./bin/test_fts_fst "$SEED"

run 4000 2700 "A_FTS_CAP_FULL=1 (2^21-term gord boundary)" \
    env A_FTS_CAP_FULL=1 A_FTS_DOCS=200 -- ./bin/test_fts_hybrid "$SEED"

# ---- W4C_SCALE: the dbsp corpus scale sweep point (release-time) ------------
run 4800 2700 "W4C_SCALE=2 (dbsp scale, battery seed)" \
    env W4C_SCALE=2 -- ./bin/test_sim_dbsp "$SEED"

# DOCUMENTED (armed by their default battery phase; listed for the audit):
#   A_FTS_DOCS         — the battery maps ALECTO_FTS_DOCS=600 onto it
#   ALECTO_ERR_VERBOSITY — 0.0.2 item-58 Δ13: test_errors' delta9/13
#                        section arms terse + default internally
#                        (setenv/unsetenv pairs); a global env run would
#                        fail the default-render asserts by design
#   ALECTO_POOL_KIN_FRAC / ALECTO_POOL_READAHEAD_DEPTH — test_pool_perf
#                        sweeps its own knobs internally
#   ALECTO_WAL_BATCH_TGT / ALECTO_WALBATCH / ALECTO_WAL_URING — test_wal_perf
#                        runs the A/B arms internally
#   ALECTO_WAL_GROUP_OPS — ALPHA B1 (alpha wave-1): test_wal_perf [4c] sweeps
#                        32/64/128 internally (tmpfs + the backing-disk arm)
#   ALECTO_POOL_VERIFY — check-v2-debug (the census battery)

echo "knob-matrix: $([ $fail -eq 0 ] && echo PASS || echo FAIL)"
exit $fail
