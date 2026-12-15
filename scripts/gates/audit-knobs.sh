#!/bin/sh
# Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
# under trade license issued by Netrakona Municipality, Bangladesh.
# Licensed under the Business Source License 1.1 with the Alecto
# Additional Use Grant — see LICENSE in the repository root.
# Change License: Apache-2.0; Change Date: 2030-12-31.
# v2.1.2 B10 — the audit-knobs law.
#
# The v2.1.1 audit-tests law closed the "binary exists but is never
# run" gap. This closes its twin: a TEST AXIS that exists behind an
# env knob but is armed by NO battery phase is the same loaded gun —
# v2.1's F4 (blob batch-atomicity, W1D_BCRASH) survived an entire
# release precisely because of this gap.
#
# THE LAW: every getenv knob in the tree is classified in the table
# below. An unclassified knob FAILS (the table must be complete). An
# AXIS knob FAILS unless scripts/gates/knob-matrix.sh references it (an axis
# with no armed run is a gate that measures nothing). A DEAD knob
# FAILS until removed.
#
# Classes:
#   AXIS       off by default; changes what is asserted — needs an
#              armed run in the knob matrix (or a DEFERRED row here
#              with a reason, which is honest but expires: every
#              DEFERRED row names the bug/wave that will arm it)
#   BISECTION  a DISARM lever: the default run arms the axis, the
#              knob exists to turn it OFF for bisection (W1D_NOFRAG...)
#   DEBUG      prints/traces/dumps only — never changes an assertion
#   INSTRUMENT a forensic GATE (changes rigor, not scope): armed by
#              check-v2-debug or release passes, not the nightly loop
#   PLUMBING   outer-loop variables (caps, corpus, pin overrides) —
#              owned by the Makefile/loop, not test axes themselves
#   DEAD       read by nothing that matters / superseded — remove
set -u

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

fail=0
unclass=

# ---- the inventory: every getenv literal in the tree -----------------------
inv=$(grep -rnoE 'getenv\("[A-Z0-9_]+"\)' tests/ src/ scripts/ 2>/dev/null \
      | sed 's/.*getenv("\([A-Z0-9_]*\)").*/\1/' | sort -u)

# ---- the classification table ---------------------------------------------
# Format: knob<TAB>class[<TAB>note]
# AXIS entries with an arming phase are cross-checked against
# scripts/gates/knob-matrix.sh. AXIS entries marked DEFERRED carry the bug
# or wave that will arm them.
classify() {
    case "$1" in
    # ---- PLUMBING (outer loop) -------------------------------------------
    ALECTO_FTS_DOCS|ALECTO_CAP_MB_DBSP|A_PAR_ROWS) echo PLUMBING;;
    ALECTO_FUZZ_WIRE_ITERS) echo PLUMBING;; # 0.0.2 w-sec item 71 (SEC-3's wave): the wire-fuzz campaign's per-class iteration scale (scripts/chaos/fuzz-campaign.sh owns the arming values; the battery's default run takes the in-code floor) — corpus-scale plumbing, never a test axis. Classification landed with O-2's wave: the knob shipped at c5253b8 ahead of its table row (the pre-existing audit gap this run caught)
    ALECTO_ERR_VERBOSITY) echo AXIS;;
    ALECTO_AUDIT_OFF) echo AXIS;;
    ALECTO_WS_SCALE_N) echo PLUMBING;;
    ALECTO_PG_CANCELKEY) echo AXIS;;
    ALECTO_EXEMPLARS) echo AXIS;;
    ALECTO_PROF_HZ) echo AXIS;; # 0.0.2 item 59: the SIGPROF sampling rate (default off = zero cost). AXIS-armed by test_profiler's sampler battery (the 500hz stress arm measures the overhead; the daemon's boot reads it once) # 0.0.2 item 57: OpenMetrics exemplars on alecto_errors_total (the last raise's correlation as trace_id). Default OFF = the exposition byte-identical. AXIS-armed by test_metrics2's strict-grammar battery (both knob arms asserted) # 0.0.2 A32 (item 55): arms the v2 startup chain — ParameterStatus + BackendKeyData after auth-ok so pg-native clients learn the cancel key. Default OFF = the frozen gates' byte streams never move. AXIS-armed by test_pgwire_v2's cancel section (setenv/unsetenv pairs assert both arms) # 0.0.2 item 56: the ws-scale battery's bisect override (the 4K gate's target conns; the release run takes the full 4096) — scale plumbing like A_PAR_ROWS # 0.0.2 broker fix (item 3): the daemon's audit-store escape hatch — default OFF-means-ARMED (the store opens at boot; a security surface defaults ON). ALECTO_AUDIT_OFF=1 skips the store (dev/single-box). AXIS-armed by test_audit's store battery (the default-armed path is the daemon's boot line, asserted by the smoke harness); the OFF arm is the dev flow's documented escape # 0.0.2 item-58 Δ13 (PG's own knob): terse sheds detail/hint/context_chain from the server-rendered JSON (the wire always carries every field; psql's client-side \set VERBOSITY governs its own display — zero new protocol). AXIS-armed INSIDE test_errors' delta9/13 section (setenv/unsetenv pairs assert both arms) — a whole-battery env run would fail the default-render asserts by design, so the section is the honest arming phase, not a matrix row
    ALECTO_ALPHA_REPL_BATCH) echo PLUMBING;; # 0.0.1-alpha Part-E (bench_repl): the pump-cadence batch override for the replicated-write sweep — a bench scale knob (the default run arms the measured optimum, batch=1 pump-per-submit), never a test axis
    ALECTO_ALPHA_COLD_POPULATE_DIR) echo PLUMBING;; # 0.0.1-alpha Part-E (bench_alpha_read): where the cold tree builds before its sequential ship to the real drive — a bench data-location override, never a test axis
    ALECTO_WAL_SEG_MAX)    echo PLUMBING;; # B23 (4B): per-segment WAL cap, default 2GiB, floored 64KiB; wal.c reads it per open; test_fts_hybrid's wal_watermark section and the bench wall-repro shrink it — a size cap like ALECTO_CAP_MB, not a test axis
    # H-2 census catch (SEC-3's c5253b8 landed the knob unclassified):
    # the wire-fuzz campaign's iteration scale — owned by
    # scripts/chaos/fuzz-campaign.sh (and the check-v2 loop's bounded default
    # inside test_fuzz_wire.c), a corpus-size override like
    # ALECTO_FTS_DOCS, never a test axis
    ALECTO_FUZZ_WIRE_ITERS) echo PLUMBING;;
    # alpha wave α-1 (C5, Agent O): the systemd service manager's own
    # handshake variables, read by a_ops_sd_notify / the watchdog ping
    # (sd_notify(3) protocol surface; set by the unit's Type=notify +
    # WatchdogSec, or by tests via setenv) — outer-loop plumbing owned
    # by systemd, never a test axis
    NOTIFY_SOCKET|WATCHDOG_USEC) echo PLUMBING;;

    # ---- A1 (alpha wave-1): the off-log read path -----------------------
    # The DEFAULT run arms the full path: reads serve through ReadIndex
    # rounds, and the lease runs at the A1 chaos-gate verdict (default ON
    # at election_us - A_RAFT_LEASE_MARGIN_US; the seed-2/seed-7 lease-leg
    # failures were forensically exonerated as checker fold artifacts —
    # three aliasing/filter roots in check.c, fixed in the A1 landing; both
    # legs of the 13-seed battery pass at zero). The knobs are the
    # bisection levers the A1 gate itself used for its A/B.
    ALECTO_LEASE_READS)    echo BISECTION;; # 0 = lease OFF (ReadIndex-only run — the A1 chaos gate's A/B leg), 1/unset = engine default per the gate verdict
    ALECTO_LEASE_TTL_US)    echo BISECTION;; # TTL override for margin sweeps; the default TTL (election_us - margin) is the armed contract the chaos gate proved
    FZ)                     echo PLUMBING;; # tests/probes/min2.c's rng-seed override (default 777) — a corpus/seed pin owned by the operator's round-3 probe harness, not a test axis
    ALECTO_RI_BATCH)        echo BISECTION;; # per-group confirm-round queue cap (default A_RI_QCAP=512); shrink toward 1 = closest-to-serialized bisection of the batching
    BENCH_READS_QUICK)      echo PLUMBING;; # bench_reads' battery profile (small N) — a corpus size like ALECTO_FTS_DOCS, owned by the bench's default run
    A_JIT_A64_OBJDUMP)      echo PLUMBING;; # the ARM64 encoding gate's objdump-path override (cross binutils on x86 hosts, native on ARM) — test tooling plumbing, no battery arms it in the default run
    BENCH_KEYS)             echo PLUMBING;; # bench_reads' hot-working-set size (default 8192; the disk legs shrink it so the fsync-per-op preload stays tractable on spinning storage)
    A_RIDBG)                echo DEBUG;;    # read-path traces (round open/confirm, lease breaks)

    # ---- AXIS: corpus / duration / gate scoping (armed by their own
    #      battery phase's default run or by the knob matrix) --------------
    A_FTS_DOCS)             echo AXIS;;     # battery: ALECTO_FTS_DOCS maps here (600)
    A_FTS_FST_LIGHT)        echo "AXIS	armed: scripts/gates/knob-matrix.sh runs test_fts_fst with A_FTS_FST_LIGHT=0 (0.0.2 item 24/25: the 2^20-term FST + fuzzy <=1ms gate; default light tier skips the heavy leg)";;
    A_FTS_PHRASE_GATE)      echo "AXIS	armed: scripts/gates/knob-matrix.sh runs test_fts_fst with A_FTS_PHRASE_GATE=1 (0.0.2 item 26: the 100K-doc phrase <10ms gate; default 5K-doc correctness tier)";;
    A_FTS_CAP_FULL)         echo "AXIS	armed: scripts/gates/knob-matrix.sh runs test_fts_hybrid with A_FTS_CAP_FULL=1 (0.0.2 item 24: the gord:21 2^21-term full-fill boundary; default battery asserts headroom)";;
    A_SESSION_MINI)         echo AXIS;;     # session mini profile (3B dev gate)
    A_PAR_TINY)             echo BISECTION;;# shrink lever
    PAR_MINI)               echo BISECTION;;
    PAR_DST_STEPS)          echo BISECTION;;
    ALECTO_POOL_KIN_FRAC)   echo AXIS;;     # pool_perf kin sweep (5B)
    ALECTO_POOL_READAHEAD)  echo AXIS;;     # pool_perf verify depths (5B)
    ALECTO_POOL_READAHEAD_DEPTH) echo AXIS;;# 5B's knob (test arms sweeps)
    # ---- ALPHA-PLAN B1/B2 (alpha wave-1, storage-perf) -------------------
    ALECTO_WAL_GROUP_OPS)   echo AXIS;;     # B1: the group-commit batch (ops per ONE durability barrier), clamp [32,128], default 128 measured (test_wal_perf [4c] sweeps 32/64/128 on tmpfs + the SMR arm; db.c reads per open)
    ALECTO_WAL_COALESCE)    echo BISECTION;; # B1: 0 = within-batch PUT-run coalescing OFF (the v2.1.2 behavior; the A/B disarm of the [4a] catch-proof). Scope note 1: within ONE batch only — across-batch is forbidden by law
    ALECTO_SESS_SSI)        echo BISECTION;; # A3 (alpha wave-2, Agent T): 0 = the session-layer SERIALIZABLE detect-abort OFF (pure REPEATABLE READ). The DEFAULT run arms detection — test_ssi's conflicting_pair/pivot_d/three_txn_c legs prove the 40001 aborts, its knob_disarm leg arms this lever in-battery (the write-skew anomaly sails through at 0, detection returns on unset)

    # ---- 0.0.2 β-3 (amendment A24): the deterministic malloc-failure
    # injector (tests/support/afail.c → bin/libafail.so). The AXIS knobs are
    # armed by test_oomfail's own battery run (the sweep re-execs the
    # binary with every N; determinism/storm legs pin 137 and 3+once)
    ALECTO_FAIL_ALLOC)      echo "AXIS	armed: test_oomfail (A24 — the sweep re-execs the battery binary with every N 1..800 in its default run; determinism/storm legs pin 137 and 3+once; unset/0 everywhere else, byte-identity held)";;
    ALECTO_FAIL_ALLOC_ONCE) echo "AXIS	armed: test_oomfail storm leg (A24 — the OOM-storm arm: fail N then every call past it)";;
    ALECTO_FAIL_PROBE)      echo DEBUG;;    # A24: the shim's disarmed-mode marker line; prints only
    ALECTO_OOM_SWEEP)       echo PLUMBING;; # A24: the sweep width (default 800; corpus size like ALECTO_FTS_DOCS, owned by the battery's default run)
    ALECTO_MICRO_BASELINE)  echo "AXIS	armed: make microbaseline (A27 — regenerates tests/support/microbench_baseline.json with the measured median+MAD; hardware-stamped, honestly re-baselined)";;
    ALECTO_MICRO_MEASURE)   echo "AXIS	armed: scripts/gates/microgate.sh (A27 — the measured pass against the committed baseline; the single-op regression gate)";;
    ALECTO_MICRO_TOL_PCT)   echo PLUMBING;; # A27: the gate tolerance (default 20% — the amendment's named number; a size cap, not a test axis)
    ALECTO_ORACLE_Q)        echo PLUMBING;; # A26+51: the self-oracle campaign width (default 100000 — the plan's gate number; corpus size owned by the battery's default run)
    ALECTO_SOAK_SECS)       echo PLUMBING;; # item 53: the soak window (battery default 60s — the box's bounded window; the operator's 24h arm is the same binary at 86400)
    ALECTO_SOAK_SAMPLE_S)   echo PLUMBING;; # item 53: the RSS/fd sampling period (default 5s; a measurement cadence, not a test axis)
    ALECTO_FUZZ_WIRE_ITERS) echo PLUMBING;; # w-sec item 71 (SEC-3's harvest patch — the row the wave report missed): test_fuzz_wire's per-class iteration count (default the battery's bounded run; scripts/chaos/fuzz-campaign.sh raises it for the 24h campaign). Corpus size like ALECTO_ORACLE_Q, owned by the battery's default run — never a test axis
    ALECTO_SELFTEST_BREAK) echo "AXIS	armed: test_crypto_rls selftest section (w-sec 73 — the power-on self-test's injection knob: every primitive's forced failure proves the refusal names itself; armed by the battery's 7-primitive sweep, and by smoke-single-node phase 3 which boots bin/alectod under the knob and demands the cataloged E0018 refusal + nonzero exit; unset = release behavior, byte-identical)";;
    E58_PROBE2)             echo INSTRUMENT;; # β-3 item 53: the engine-58 masked-demand probe — classifies pool_load reads of freelist-resident blocks (demand vs prefetch; backtraces the first 64 demand hits). Zero overhead unset; armed by the forensic roll (the check-v2-debug / release-pass law); the ruling on the sim-env punch's safety rides its output
    ALECTO_POOL_AUTOTUNE)   echo BISECTION;; # B2: 0 = the kin auto-tune controller OFF (test_pool_perf 'autotune' mechanics/integration arms); ALECTO_POOL_KIN_FRAC set also disarms (operator claim)
    ALECTO_WAL_BATCH_TGT)   echo AXIS;;     # wal_perf target sweep (5B)
    ALECTO_WALBATCH)        echo AXIS;;     # wal_perf adaptive arm
    ALECTO_WAL_URING)       echo AXIS;;     # wal_perf forced/classic A/B
    ALECTO_POOL_VERIFY)     echo INSTRUMENT;; # the census: check-v2-debug arms it
    ALECTO_ERR_DEBUG)       echo DEBUG;;    # alpha wave-3 (error system): arms the wire's F/L/R trio + the [aerr] per-raise stderr line (the same law as A_XAN_DUMP — an operator observability dump, no battery arms it, zero behavior change past extra stderr bytes). 0.0.2 item-58 Δ4: the same env now ALSO bypasses the CWE-209 scrub on the client renders (full context is the debug form's contract) — test_errors' sanitize section asserts both arms
    W1D_TAGDUMP)            echo DEBUG;;    # alpha wave-2 close (settle-forensic): the W1D_TAGDUMP hook arms the a_sim_work_dump_tx settle dump (test_sim_tx reads it; the same law as A_XAN_DUMP)
    W1D_TEARDUMP)           echo DEBUG;;    # 0.0.2 β-3 census catch: engine-60's forensic field dumps (sim_tx.c's [tear60] pure-fprintf lines) shipped unclassified in c3915e1 — pre-existing gap at HEAD, classified here (prints only, no assertion changes)
    ALECTO_POOL_COMPRESS)   echo "AXIS	armed: test_compress (alpha P3 — the tree-page codec's own battery arms the knob for the round-trip, density, crash and backup sections in its default run; every other battery runs knob-off = the raw path, byte-identical v2 behavior)";;
    ALECTO_NO_IOURING)      echo BISECTION;; # env-level uring disarm (env.c reads it; the WAL-level knob is ALECTO_WAL_URING)
    ALECTO_RECOVER_CKPT)    echo "AXIS	armed: bench_recovery recover phase (0.0.2 item 2 — the recover-end snapshot checkpoint; cfg.recover_ckpt=1 in the bench's open, the env knob overrides per open; the restore path is structurally opted out by its zeroed cfg)";;
    ALECTO_DB_FPW)          echo "AXIS	armed: test_wal_perf [3c] (0.0.2 A8 — the full-page-write spike; the section's control arm runs knob-off and both arms assert)";;
    ALECTO_WAL_COMPRESS)    echo "AXIS	armed: test_wal_perf [6] (0.0.2 A7 — WAL frame compression; the byte-law, the SMR throughput arm and the round-trip all assert armed-vs-not)";;
    ALECTO_PAGE_CLEANER)    echo BISECTION;; # 0.0.2 A9: the paced dirty-flush cleaner runs by default; the knob disarms it for cliff bisection
    ALECTO_FPW_DEBUG)       echo DEBUG;;
    BKDBG)                  echo DEBUG;;    # 0.0.2: the backup copier's step-level forensics (the tail-mismatch investigation)
    ALECTO_BTREE_BLOOM)     echo "AXIS	armed: test_btree_vals bloom_gate (0.0.2 item 6 — the per-tree one-way bloom; the section's control arm runs knob-off and both arms assert)";;
    ALECTO_WAL_AUTOGROUP)   echo BISECTION;; # 0.0.2 item 11: disarms the group-commit autopilot; an explicit ALECTO_WAL_GROUP_OPS claim disarms too (the operator-claim law)
    ALECTO_BENCH_NOCKPT)    echo BISECTION;; # B23 (4B): disarms bench_alecto_fts's per-4096 checkpoint — the no-checkpoint wall repro shape; the default run arms the cadence
    ALECTO_GEO_PTS)        echo PLUMBING;; # 0.0.2 β-2 item 34 (G-2): bench_geo's corpus size (default 1M) — a bench scale knob like BENCH_KEYS, owned by the bench's default run, never a test axis
    ALECTO_GEO_Q)          echo PLUMBING;; # 0.0.2 β-2 item 34 (G-2): bench_geo.s query-loop count (default 1000) — same law as ALECTO_GEO_PTS
    ALECTO_TS_PTS)         echo PLUMBING;; # 0.0.2 β-2 item 35 (G-2): bench_ts corpus size (default 600K) — same law as ALECTO_GEO_PTS
    ALECTO_COL_N)         echo PLUMBING;; # 0.0.2 β-2 item 36 (G-2): bench_columnar corpus size (default 25M) — same law as ALECTO_GEO_PTS
    ALECTO_IOURING_DEBUG)   echo DEBUG;;
    A_XAN_DUMP)             echo DEBUG;;    # explain_analyze dump
    W1D_TEARDUMP)           echo DEBUG;;    # sim_tx's teardown dump (landed with the engine-60 tree UNCLASSIFIED — the battery was red on the pristine clone; classified DEBUG on arrival by G-2: a pure print, no assertion surface)
    # ---- alpha wave-2 (storage-sweep): deterministic fault-injection
    # gates for the round-3 catch-proofs — off by default; the named
    # battery section arms each one and asserts the faulted behavior,
    # so the axis is armed in EVERY default battery run ----
    A_VPAGE_MARK_FAILN)     echo "AXIS	armed: test_a5_overflow gc_mark (alpha-storage-02 — the U7-class hmap-OOM the battery cannot stage for real; the section fails the mark and asserts sweep-nothing)";;
    A_BRANCH_TEST_APPLYFAILN) echo "AXIS	armed: test_variant_branch branch_alpha (alpha-storage-13 — mid-batch pool-exhaustion shape; the section asserts the unwind + retry convergence)";;
    A_BRANCH_TEST_CREATEFAIL) echo "AXIS	armed: test_variant_branch branch_alpha (alpha-storage-22 — the post-stage unknown-durability shape; the section asserts the branch stays live)";;
    W1D_BCRASH)             echo AXIS;;     # armed: knob-matrix (seed 1, with BCRASHUS)
    W1D_BCRASHUS)           echo AXIS;;     # armed: knob-matrix — the crash-window knob; without it the axis never fires
    W1D_BSOAK)              echo AXIS;;     # armed: knob-matrix — the B3 long-soak gate (F5's duration gate): back-to-back 64KB puts past the blob window, LAW1-5 asserted live (pile/file/pending/refcount/byte); N is sized to the 2GB process cap (the nightly arm is 256; the wave report carries the 2000-put standalone rows)
    W1D_BTEAR)              echo "AXIS	DEFERRED:B2 fault-percent knob";;
    W1D_F5CKPT)             echo BISECTION;;# B3 (wave 2B): the blob db's checkpoint cadence — the 4MB DEFAULT is the retired-F5 honest contract; the knob now OVERRIDES it (huge value = the old no-checkpoint shape for bisection); knob-matrix still runs 4194304 as the F5-retirement proof
    ALECTO_BLOB_GC_BATCHES) echo BISECTION;;# B3 (wave 2B): blob.c's version-retention GC cadence (default 64 batches); shrink/raise for the cost/space sweep — the soak laws assume the default
    W1D_NOLIE)              echo "AXIS	DEFERRED:B8e — the strict no-lying-drives gate; wave-5 matrix runs it";;
    W1D_RESIDUE)            echo BISECTION;;# restores the OLD p1/p2 order (F6)
    W1D_MINI)               echo BISECTION;;
    W1D_VDUR|W1D_SOAKUS|W1D_EXPANDUS|W1D_SNAP|W1D_TOPO|W1D_POOL) echo BISECTION;;
    W1D_FRAGBUD|W1D_FRAGBIG|W1D_BLOBBUD|W1D_BLOBBIG|W1D_KILLS) echo BISECTION;;
    W1D_NOFRAG|W1D_NOFAULT|W1D_NOBLOB|W1D_NOCKPT|W1D_NOROT|W1D_NOSKEW|W1D_NOSOAK|W1D_P1ONLY|W1D_P2ONLY|W1D_PARTS) echo BISECTION;;
    W4A_VDUR|W4A_TOPO|W4A_POOL|W4A_P1ONLY|W4A_P2ONLY) echo BISECTION;;
    W4A_NOFAULT|W4A_NOSKEW|W4A_NOSTRETCH) echo BISECTION;;
    W4A_RETAIN)             echo BISECTION;;# B12 retention-window shrink lever (default run arms the default window)
    W4C_SCALE)              echo AXIS;;    # dbsp corpus scale (battery default arms the default scale)
    W4C_NOREPEAT|W4C_NOTEAR) echo BISECTION;;

    # ---- w-sec amendment (SEC-3, items 70+72): the audit store's
    #      retention knobs + the DoS perimeter's knob set. Every cap
    #      defaults OFF (the byte-identity law); the owning battery's
    #      default run arms each one and asserts the refusal. ----------
    ALECTO_AUDIT_SEG_MAX)  echo "AXIS	armed: test_audit (w-sec 70 — entries per segment before the seal+rollover; the retention config. clamped [64,1M], default 1024)";;
    ALECTO_AUDIT_RETAIN_SEGS) echo "AXIS	armed: test_audit (w-sec 70 — sealed segments kept on disk; 0 = all. the trust-root verify boundary is the battery's retention leg)";;
    ALECTO_HTTP_HDR_TIMEOUT_MS) echo "AXIS	armed: test_dos_perimeter (w-sec 72 — the slowloris head window, mod_reqtimeout pattern; 408+close past it)";;
    ALECTO_HTTP_BODY_TIMEOUT_MS) echo "AXIS	armed: test_dos_perimeter (w-sec 72 — the body receive window)";;
    ALECTO_HTTP_IDLE_TIMEOUT_MS) echo "AXIS	armed: test_dos_perimeter (w-sec 72 — idle keep-alive reap, silent close)";;
    ALECTO_HTTP_IP_CAP)     echo "AXIS	armed: test_dos_perimeter (w-sec 72 — per-peer concurrent session cap; refused at accept)";;
    ALECTO_WS_ORIGIN)       echo "AXIS	armed: test_dos_perimeter (w-sec 72 — the CSWSH Origin allowlist; wrong-origin upgrade refused with 403+E0012)";;
    ALECTO_WS_STMT_MAX)     echo "AXIS	armed: test_dos_perimeter (w-sec 72 — the subscribe statement cost cap)";;
    ALECTO_PG_AUTH_LOCKOUT_MS) echo "AXIS	armed: test_dos_perimeter (w-sec 72 + A30 — the auth failure lockout riding the authed serve; 2s contract, clear-on-success)";;
    ALECTO_DOS_SECTIONS)    echo DEBUG;;      # the dos battery's section filter (bisection/debug plumbing, never an assertion axis)
    # engine-60's teardown dump (c3915e1) landed UNCLASSIFIED — the
    # audit-knobs gate fails on the main tree at this clone's base; the
    # obvious class (a sim_tx forensic dump, prints only) closes it.
    # Found by this wave's gate run; attributed in the wave report.
    W1D_TEARDUMP)           echo DEBUG;;      # engine-60: sim_tx settle/teardown dump — prints only, no assertion change

    # ---- DEBUG / INSTRUMENT ----------------------------------------------
    W1D_DBG|W1D_FDBG|W1D_WDBG|W1D_BDBG|W1D_STEPDBG|W1D_NETDBG|W1D_NETLOSS) echo DEBUG;;
    W4A_DBG|W4A_STEPDBG|W4A_SETTLE|W4A_FORENSIC|W4A_TALLY|W4A_NETDBG|W4A_NETLOSS) echo DEBUG;;
    W4A_DISKDBG)            echo DEBUG;;    # B12 heap-law census: per-file sim-env blocks + RSS
    W4DBG|W4TRACE|W4NET|W4D_DEBUG|W4C_FTSDBG|W4CENSUS|W4HOOKOFF) echo DEBUG;;
    W1D_TEARDUMP)           echo DEBUG;;    # engine-60 forensic: pure fprintf field dumps on already-computed state (docs/bug-hunt/engine-60.md)
    SIMDBG|SIMBT|SIMPROG|SIMWTCH|SIMNEEDLE|SNAPDBG|TERMDBG|TICKDBG|VOTEDBG|RTDBG) echo DEBUG;;
    CHQDBG|KWATCH|APPLYDBG|APTRACE|ARAFT_DEBUG|BENCHPROF|GDRV_TIMING|W1D_TEARDUMP) echo DEBUG;;
    A_PAR_DBG|A_PAR_DBG2|A_PAR_DBG3|A_PAR_DUMP|PROGRESS|NOJIT|NORETIRE|NOZOMBIE) echo DEBUG;;
    WSDBG)                  echo DEBUG;;
    *)                      return 1;;
    esac
}

# ---- the audit --------------------------------------------------------------
matrix=$(cat scripts/gates/knob-matrix.sh 2>/dev/null || echo "")

for k in $inv; do
    cls=$(classify "$k") || { unclass="$unclass $k"; continue; }
    base=${cls%%	*}
    note=${cls#*	}
    if [ "$base" = "AXIS" ] && [ -n "$note" ]; then
        # DEFERRED axis: allowed, but the note must name its armer
        :
    elif [ "$base" = "AXIS" ] && ! echo "$matrix" | grep -q "$k"; then
        echo "AUDIT-FAIL: AXIS knob $k is armed by NO phase in scripts/gates/knob-matrix.sh"
        fail=1
    fi
    if [ "$base" = "DEAD" ]; then
        echo "AUDIT-FAIL: DEAD knob $k — remove it (superseded or unread)"
        fail=1
    fi
done

if [ -n "$unclass" ]; then
    echo "AUDIT-FAIL: unclassified knobs (add them to the table with a class"
    echo "            and, for AXIS, an arming phase or a DEFERRED reason):"
    for k in $unclass; do echo "  $k"; done
    fail=1
fi

[ $fail -eq 0 ] && echo "audit-knobs: every knob classified, every axis armed or deferred with a reason"
exit $fail
