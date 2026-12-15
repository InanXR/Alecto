WAVE 3A BRIEF — Session read-side: REPEATABLE READ + overlay reads (src/query/session.c)

You are the v2.1.1 wave-3A agent for Alecto at the repository root
(git; HEAD: the wave-2 freeze + whatever the battery landed — check git log).
The battery is green at 30+ binaries; your work must not disturb it.

CONTRACT (frozen, do not amend): include/session.h — read it first.

OWNED FILES:
  - src/query/session.c     (new — the session implementation)
You share tests/test_session.c with NOBODY yet (the 3B harness is a
parallel agent: tests/test_session.c is THEIRS — code to the contract).

THE READ SIDE, precisely:
- a_sess_open(db): autocommit state; a_sess_get/scan run at head
  (asof_tx = 0) exactly like a_db_get/a_db_scan.
- a_sess_begin(s): pin the CURRENT head tx (db->last_tx... use the
  public surface: a_debug_head_tx(db) or the snap-list head — check
  include/db.h for the forensic accessors; the pin is one u64).
- a_sess_get inside a tx: check the overlay FIRST (newest buffered
  write wins; a buffered delete is a NOTFOUND), else a_db_get at the
  pinned asof. Read-your-writes over the pin.
- a_sess_scan inside a tx: the overlay-aware merge — walk the pinned
  snapshot range via a_db_scan(asof), suppress keys the overlay
  deleted/replaced, emit overlay replacements and buffered inserts
  in range, key-ascending (the contract's ordering law). The merge
  is O(scan + overlay), NOT O(overlay × scan).
- a_sess_rollback: drop the buffer, release the pin. a_sess_commit is
  3B's side? NO — the contract has commit in the shared file; build
  the buffer data structure + the read side + the state machine; the
  write side (put/del/savepoint bracket logic + the commit flush)
  is ALSO yours — you own ALL of session.c. 3B owns only the test.
  COMMIT: flush the whole buffer as ONE a_db_commit(db, n, ops, &tx);
  ROLLBACK-TO: drop brackets after the savepoint (their ops vanish);
  RELEASE: splice the bracket's ops into the parent.
- BUFFER LAW: the buffer is an op ARRAY with bracket index marks
  (A_SESS_MAX_OPS ceiling; TOOBIG loudly beyond). The overlay view is
  DERIVED (newest op per key wins; scan-time materialization into a
  small hash — do NOT re-scan the buffer per read at 10K ops).
  Savepoint names: A_SESS_MAX_SAVEPOINTS slots, LRU-clobber with the
  oldest-name-wins rule of pgwire's statement cache.

GATES (machine law: nice 19, ulimit -v 2000000, timeout 120, one process):
  - Scratch verification in /tmp/alecto (NOT tests/): the isolation
    differential — a session tx's reads vs a serial execution at the
    pinned tx under a concurrent writer — run it yourself before
    reporting; the 3B harness will gate it harder.
  - make bin/test_tx + test_pgwire stay green (you touch nothing they
    use, but prove it).

REPORT: the overlay data structure, the bracket algebra, what your
scratch differential showed (counts), caps compliance, deferrals.
