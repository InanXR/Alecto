WAVE 3B BRIEF — Session DST harness (tests/test_session.c)

You are the v2.1.1 wave-3B agent for Alecto at the repository root.
CONTRACT (frozen): include/session.h — read it first. The session
implementation (src/query/session.c) is written in parallel against
the same contract; your harness codes to the CONTRACT.

OWNED FILE: tests/test_session.c — standalone main, house style
(deterministic from argv[1], CK macros, SEC tags, last line
"test_session: N/N passed").

THE TWO LAWS YOUR HARNESS GATES:

1. THE ISOLATION LAW (REPEATABLE READ):
   A session's reads inside a tx == a serial execution's reads at the
   pinned tx, WHILE A CONCURRENT WRITER pounds the same keys.
   Shape: live db + population; session A: BEGIN; read the probe set;
   writer workload: 2000 commits over the SAME keys (changing values);
   session A reads the probe set again — every value must equal the
   FIRST read (the pin held) and equal a live AS OF(pinned-tx) read
   (the oracle). Repeat across 10 BEGIN points and 3 seeds.

2. THE BUFFER LAW (savepoints):
   a. buffered COMMIT == the same ops committed one at a time:
      two dbs, same seed; db1: session with 500 buffered ops across
      nested savepoints (RELEASE + ROLLBACK-TO permutations —
      enumerate bracket orders like the frag script enumerates
      alloc/free orders); db2: the SURVIVING op sequence applied
      directly via a_db_commit one op per call. Post-state of every
      probe key byte-identical.
   b. crash-mid-buffer: a session with buffered ops, NO commit, db
      closed (the buffer never touched disk) → reopen → the durable
      state is exactly pre-BEGIN.
   c. read-your-writes INSIDE the tx: after sess_put(k), a_sess_get(k)
      sees the new value; after sess_del(k), NOTFOUND — while the
      LIVE db (outside the session) still sees the old value (the
      overlay is private until commit).
   d. the overlay-aware scan: a tx with buffered puts/dels in the
      scan range returns the merged, key-ascending stream == the
      reference merge computed by the harness from the AS OF reads +
      the buffer list.

BOUNDARIES to probe (each its own section): TOOBIG at the buffer
ceiling; savepoint name exhaustion (LRU clobber rule — read the
contract); BEGIN inside a tx (what does the contract say? it says
nothing — pick the loud error, document it in the harness header);
COMMIT/ROLLBACK with no BEGIN in autocommit (state machine errors);
get/scan on a NULL/failed session.

GATES: exit 0, N >= 40 assertion groups, < 30s at the default seed,
determinism rerun byte-identical, machine law on every run.

INTEGRATION: when session.c lands, make bin/test_session via the
generic rule; the orchestrator wires WAVE_TESTS. Report: the
differential counts, the bracket-permutation coverage, boundary
verdicts, determinism, caps.
