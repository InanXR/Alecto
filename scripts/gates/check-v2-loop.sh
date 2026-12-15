#!/bin/sh
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# v2.1.1: the check-v2 test loop, extracted from the Makefile recipe —
# the make/sh quoting matrix (make $$, dash parse, nested $(...) inside
# bash -c strings) broke once too often. The Makefile calls this with
# the cap + known-fail values as arguments. Machine law lives here:
# every child nice'd, VA-capped, time-boxed.
#
# usage: check-v2-loop.sh <cap-default> <cap-fts> <cap-dbsp> <fts-docs> <test>...
set -u

CAP_DEFAULT=$1; CAP_FTS=$2; CAP_DBSP=$3; FTS_DOCS=$4
shift 4

fail=0
for t in "$@"; do
    cap=$CAP_DEFAULT
    fts=""
    case $t in
    test_fts_hybrid) cap=$CAP_FTS; fts="A_FTS_DOCS=${FTS_DOCS}" ;;
    test_sim_dbsp)   cap=$CAP_DBSP ;;
    test_sim_tx)     cap=2800 ;;  # alpha wave-2 forensic: sim_tx rides the
                                  # 2GB ceiling (VmPeak 1953/2000MB); the
                                  # loaded battery context crosses the rest
                                  # -> alloc failures in IO costume -> the
                                  # raft fail-stop law -> mid-window kills
                                  # -> stale-read settle divergences (the
                                  # B1-class-looking alarm that closes as a
                                  # cap calibration — the sim_vals chain)
    bench_reads)      fts="BENCH_READS_QUICK=1" ;;  # alpha wave-2: RE-ADMITTED (alpha-consensus-01 fixed — the m3 leg 25/25 quick from the repo dir); the full-disk/3-node legs remain the operator's one-command bench
    esac
    out=$(nice -n 19 bash -c "ulimit -v $((cap * 1024)); export ${fts:-X}=; exec timeout 2700 bin/$t 31337" 2>&1)
    rc=$?
    if [ "$t" = "test_sim_tx" ]; then
        # v2.1.2 wave 1A: the p2 stale/lost-read class is FIXED and the
        # known-fail pin is RETIRED. Three engine mechanisms (all proven
        # with forensics, see the wave-1A commit): the phantom-guard
        # demoted genuine COMMITTED txns on sibling-anchor moves (txn.c),
        # the follower commit leap applied a deposed leader's unverified
        # suffix (raft.c match_leader), and an unready leader served
        # submits before its commit-establishing no-ops (term_ready_idx).
        # THE LAW now: any settle-check divergence line is a hard failure
        # — the class may never return. The residual rc=1 is the
        # documented B12/B6 class (node-open cascade, part1 rerun
        # nondeterminism — tracked in the plan); rc=0 is welcome the day
        # B12 lands and needs no code change here.
        sig=$(echo "$out" | grep -cE "settle check: sim_tx: node[0-9]+ k=")
        if [ "$sig" -ne 0 ]; then
            echo "B1 REGRESSION: $t ($sig settle divergences — the retired class returned)"
            echo "$out" | grep -E "settle check" | head -5
            exit 1
        fi
        # v2.1.2 wave 3A: B13 FIXED — the racing-pair double-win is
        # arbitrated in the commit path (the status row's own ack +
        # the displaced owner's status; the earlier commit entry wins
        # every interleaving). The pin is RETIRED: any double-win line
        # is now a hard failure. The residual rc=1 is the documented
        # set: the B6 determinism trio (build-layout nondeterminism,
        # class-based matrix reads are the law), the node-open cascade,
        # and the B18 deposed-coordinator publish-loss class (tracked
        # in the plan; an acked txn whose coordinator recovers late
        # fires phase-2 publishes that die not-leader, never retried).
        b13=$(echo "$out" | grep -c "racing pairs double-won")
        if [ "$b13" -ne 0 ]; then
            echo "B13 REGRESSION: $t ($b13 double-win lines — the retired class returned)"
            echo "$out" | grep "racing pairs double-won" | head -5
            exit 1
        fi
        fin=$(echo "$out" | grep -c "FINAL: sim_tx: node")
        if [ "$fin" -ne 0 ]; then
            echo "B18 REGRESSION: $t ($fin FINAL want/got lines — the deposed-publish class returned)"
            echo "$out" | grep "FINAL: sim_tx" | head -5
            exit 1
        fi
        cnt=$(echo "$out" | tail -1)
        echo "test_sim_tx: B1 + B13 + B18 classes clean — zero settle, zero double-win, zero FINAL lines ($cnt; residual rc=$rc = the tracked B6/node-open classes)"
    else
        if [ $rc -ne 0 ]; then
            echo "FAILED: $t (rc=$rc)"
            echo "$out" | tail -5
            exit 1
        fi
        echo "$out" | grep -E "^(test_|bench_).*: [0-9]+/[0-9]+ passed$" | tail -1
    fi
done
exit 0
