/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_SESSION_H
#define A_SESSION_H

/* ALECTO v2.1.1 — server-side transaction sessions.
 *
 * THE DESIGN (MVCC read forwards, WAL write backwards):
 * REPEATABLE READ is the MVCC primitive already in the engine: a
 * session in a transaction pins one snapshot (the head tx at BEGIN)
 * and every read runs at that asof. Read-your-writes rides a per-
 * session overlay of buffered writes (newest write wins; a delete is
 * a tombstone in the overlay).
 *
 * Savepoints are a SESSION WRITE BUFFER: ops accumulate per bracket;
 * COMMIT flushes the whole buffer as ONE a_db_commit (the group-commit
 * API takes op arrays — a session commit is a single group). ROLLBACK
 * drops the buffer; ROLLBACK-TO drops the brackets after the named
 * savepoint; RELEASE collapses a bracket into its parent. A crash (or
 * any failure) between savepoints leaves exactly the pre-BEGIN durable
 * state — the buffer is never partial on disk.
 *
 * ISOLATION LAW (tests/test_session.c gates this):
 *   a session's reads inside a tx  ==  a serial execution's reads at
 *   the pinned tx, while a concurrent writer pounds the same keys
 *   from a second workload. The serial execution is the reference.
 *
 * SERIALIZABLE / SSI (0.0.1-alpha A3, single-node session scope —
 * ALPHA-PLAN scope note 2; distributed SSI is the beta boundary):
 *   REPEATABLE READ stays the read mechanism; SSI ADDS DETECTION at
 *   COMMIT. The session tracks its read set (the keys the pinned
 *   snapshot served — gets and scan rows alike; a NOTFOUND is a read;
 *   own-overlay reads never count) and its write set (the buffered
 *   puts AND dels). At COMMIT the session checks itself against every
 *   concurrent committed session txn of the same db (a per-db ring of
 *   recent commits, tracked through the session API — buffered txns,
 *   their commit chunks, and autocommit single-op writes): a
 *   write-write overlap, or a read-write dependency cycle (Cahill's
 *   dangerous-structure check, PostgreSQL's SSI model), aborts THE
 *   COMMITTING TXN with A_ERR_BUSY — pgwire maps it to SQLSTATE 40001
 *   serialization_failure. The abort drops the buffer and releases
 *   the pin exactly like ROLLBACK: nothing touched the log; the client
 *   re-BEGINs and replays (the retry signal is the contract). SSI
 *   never prevents conflicts — it detects and aborts one side. A
 *   READ-ONLY session never aborts (every predicate needs its write
 *   set) — PostgreSQL's read-only-aborts-last rule, by construction.
 *   Knob: ALECTO_SESS_SSI=0 disarms detection entirely (pure
 *   REPEATABLE READ; the bisection lever, read at open/BEGIN).
 *   Documented boundaries: raw a_db_commit writers are not tracked
 *   (the tracked world is the session API), autocommit reads are not
 *   tracked (head reads are real-time ordered by construction), range
 *   reads record the rows the snapshot yielded — no predicate/gap
 *   locks, and a read-only txn whose LATE read forms a dangerous
 *   structure after the writers committed is the one shape the
 *   read-only rule lets escape. Detection recency is bounded by the
 *   1024-entry per-db commit ring.
 *
 * BUFFER LAW:
 *   buffered COMMIT == the same ops committed one at a time,
 *   byte-exact downstream. Bracket permutations (RELEASE/ROLLBACK-TO
 *   orders, like the frag script enumerates alloc/free orders) all
 *   satisfy it. Crash-mid-buffer leaves pre-BEGIN state.
 */

#include "alecto.h"
#include "db.h"

typedef struct ASession ASession;

typedef enum {
    A_SESS_AUTOCOMMIT = 0,   /* every op commits immediately         */
    A_SESS_TX          = 1,  /* inside BEGIN..COMMIT/ROLLBACK        */
} ASessState;

#define A_SESS_MAX_SAVEPOINTS 64
#define A_SESS_MAX_OPS        (32 * 1024)   /* session buffer ceiling;
                                             * TOOBIG beyond, loudly */

/* Open a session over a db (autocommit until BEGIN). */
ASession* a_sess_open(ADb* db);
void      a_sess_close(ASession* s);

ASessState a_sess_state(const ASession* s);
u64        a_sess_asof(const ASession* s);   /* the pinned tx (0 = head) */

/* lifecycle */
int a_sess_begin(ASession* s);       /* pin the head tx (REPEATABLE READ) */
int a_sess_commit(ASession* s);      /* one group commit of the buffer;
                                      * A_ERR_BUSY = the SSI detect-abort
                                      * (SQLSTATE 40001): rolled back,
                                      * retry with a fresh BEGIN        */
int a_sess_rollback(ASession* s);    /* drop the buffer, release the pin  */

/* reads (autocommit reads run at head; tx reads at the pin + overlay) */
int a_sess_get(ASession* s, u64 k, u64* v);
int a_sess_scan(ASession* s, u64 lo, u64 hi,
                int (*fn)(void* ctx, u64 k, u64 v), void* ctx);
/* the overlay-aware scan: pinned-snapshot rows, overwritten or
 * deleted by the buffer are suppressed/replaced, buffered inserts
 * in range are delivered. Ordering: key-ascending like a_db_scan. */

/* writes (buffered inside a tx; immediate in autocommit) */
int a_sess_put(ASession* s, u64 k, u64 v);
int a_sess_del(ASession* s, u64 k);

/* savepoints (brackets over the buffer; named; nested <= 64) */
int a_sess_savepoint  (ASession* s, const char* name);
int a_sess_rollback_to (ASession* s, const char* name);
int a_sess_release     (ASession* s, const char* name);

#endif /* A_SESSION_H */
