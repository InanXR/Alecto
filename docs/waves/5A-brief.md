WAVE 5A BRIEF — the query-correctness cluster (Q-bugs: the product-facing half of the 136)

You are the v2.1.2 query-correctness agent for Alecto at
the repository root (git; HEAD — check the log; the
criticals are all landed. The parallel agents own scripts/gauntlet_v2.sh
(B4+B5), src/index/vector.c + include/vector.h (B19, wave 4A), and the
queue behind you: wave 4B owns src/index/fts.c + wal.c/db.c's segment
law — coordinate via the orchestrator if a fix you own crosses those).

SCOPE — the product-level query bugs from docs/bug-hunt/ (read each
entry's file for the exact code, line, trigger, and suggested fix):
1. BUG-Q1 — AVG returns SUM: no division in the interpreter (interp),
   the JIT, or the parallel executor. Every AVG in the product is
   wrong. THE FLAGSHIP. Fix all three paths; the differential gate:
   AVG(x) == SUM(x)/COUNT(x) against the brute-force reference over
   randomized datasets (the house differential style), for every
   executor path (serial interp, JIT-compiled, parallel-sharded).
2. net-query-36/41 — VBLENDVPD/VBLENDVPS JIT encoders swap reg/rm:
   MIN/MAX aggregation and AVX2 vector kernels produce garbage. The
   sim's differential CANNOT catch these (no AVX2 in the sim; same
   code both sides) — your gates are: the encoding tables audited
   against the ISA manual, a native-only unit test that executes the
   encoded instructions against known inputs (guarded by __AVX2__),
   and the correct-output proof on this box.
3. net-query-31 — name IN ('a','b','c') silently becomes name='c':
   only the last equality survives. The plan encodes one slot for
   the IN-list. Fix the planner/interp path; the differential: the
   full IN semantics against brute-force membership.
4. net-query-44 — parallel LIKE queries return 0 rows: the pev clone
   omits SOP_LIKE. Fix the clone; gate: parallel LIKE == serial LIKE
   (ts_equal-class differential, both orders).
5. net-query-35 — x % 2^k for k >= 32 compiles to a no-op in the JIT.
   Fix the encoding; gate: mod against the interpreter's result.
6. The remaining JIT encoding-layer bugs from the catalog (the 8 the
   sim cannot catch — enumerate from the INDEX: the audit names the
   class; every entry gets the same three-part gate: table audit vs
   the ISA manual, a native unit test under __AVX2__/__AVX512__ guards,
   and the correct-output proof).

METHOD (industry standard, per the operator's directive): each bug
lands as fix + regression test (the catalog's trigger conditions are
the test's shape); every fix cites its catalog file in the commit;
the battery's existing binaries stay byte-identical (the fixes are
in dead-wrong paths — their tests are new, the old outputs unchanged);
where a fix changes an existing green output, that output was WRONG —
document it in the commit with the before/after.

OWNED FILES: src/query/{interp.c,jit.c,plan.c,parallel.c,exec.c} and
their headers; tests/ (new test_qcorrect.c — one battery binary for
the cluster, wired into WAVE_TESTS; classify any new knobs).
MACHINE LAW + THE AGGREGATE-LOAD COORDINATION LAW (absolute): nice 19,
ulimit -v 2000000, ONE process; check ps for the parallel agents'
processes before every run/build; free -m < 2500MB -> wait; single-job
builds while theirs live.

REPORT: the cluster table (each catalog id: root cause, fix, the gate
that catches it, the byte-identity verdict), the AVG differential
numbers, the native-test coverage of the encoding layer, caps +
coordination compliance, deferrals with reasons.
