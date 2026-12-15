# BUG-alpha-storage-22: a_branch_create's rollback assumes "commit failed = nothing happened" — an engine-15-class unknown-durability failure leaves a durable phantom branch descriptor behind
**Area:** storage | **File:** src/storage/branch.c:421-430 (rollback) × src/storage/db.c:813-823 (the flush-failure law) | **Severity:** medium

## Code
```c
// src/storage/branch.c:416-430 — create's error path:
    AWalOp ops[B_DESC_LANES];
    b_desc_ops(&bi, AWAL_PUT, ops);
    rc = b_commit(db, B_DESC_LANES, ops);
    if (rc){
        /* durable write failed: roll the in-memory branch back */
        b_unpin(base);
        a_tree_drop_snap(t, base);
        memset(s, 0, sizeof *s);
        return rc;
    }

// src/storage/db.c:813-823 — the engine's own law about that failure:
    /* v2.1.2 (bug-hunt engine-15): a flush failure is a DURABILITY
     * UNKNOWN, not a "nothing happened" — the pwrite already staged the
     * record in the OS page cache and it typically reaches disk anyway.
     * ... The id is BURNED here ... */
    if (a_wal_flush(db->wal)!=A_OK){ db->last_tx = tx; return A_ERR_IO; }
```

## Why this is a bug
Engine-15 fixed the engine's own view of a failed commit: a flush failure
means the WAL record *may well be durable anyway* ("the pwrite already
staged the record in the OS page cache and it typically reaches disk
anyway"), so ids are burned and callers must never assume "rc != A_OK ⇒
nothing landed". `a_branch_create`'s rollback does exactly what
engine-15's fix removed from the engine: on any `b_commit` error it
deletes the in-memory branch and returns, treating the failure as
"nothing happened".

The interaction chain on a standalone db:

1. `b_commit` stages the 17 descriptor-lane PUTs into the WAL; the flush
   fails (ENOSPC flushback, fsync EIO) — `a_db_commit` burns the id and
   returns A_ERR_IO.
2. The rollback unpins and drops the base snap and clears the registry
   slot: the branch "does not exist".
3. The staged record — as engine-15 documents — typically reaches the
   platter anyway. On the next restart, `a_db_recover` replays it: **17
   durable rows describing a branch that no code has ever known** — its
   name, parent, base_tx, root, depth — land in the mainline.
4. Consequences after the restart:
   * the phantom name is *taken*: a later `a_branch_create` with the same
     name succeeds (the registry is empty; `b_find_name` finds nothing)
     and writes a **second** descriptor at the same 17 lane keys — the
     two creates' rows are the same keys, so the second create silently
     overwrites the phantom (healing the data, but only if the same name
     is reused);
   * a different name reuses a different id; the phantom rows for the
     dead name linger in the band forever (nothing sweeps them — the
     recovery-hook gap branch.c:66-69 documents is exactly this class,
     but the *creation* side of the garbage is this bug, not the
     documented crash-window);
   * any future descriptor-scanning tooling (the "durable interchange
     format", branch.h:87) reads a branch that never existed.

The raft-mode twin is the documented engine-18 deferral (local-only
a_db_apply), so this is specifically the standalone path — where the
WAL-replay law makes "failed means absent" false.

## Reproduction / trigger
1. Standalone db, `a_branch_init_mainline`, then `a_branch_create` with a
   name; fail the WAL fsync on that commit (ENOSPC-injection on the env's
   flush hook, or a real full disk).
2. create returns A_ERR_IO; the branch is absent in-process (lookup
   NOTFOUND — correct so far).
3. Close and reopen the db (the staged record flushed by the OS on
   close/exit): `a_db_recover` applies the 17 rows — the descriptor now
   exists durably; `a_branch_lookup` still says NOTFOUND (registry
   empty) while the band rows are readable via `a_db_get`.

## Suggested fix
Honor the engine's durability-unknown law instead of assuming absence:
on `b_commit` failure, keep the in-memory branch (or at minimum do not
pretend the rows are gone) and return the error — the caller retries the
*same* create and `b_desc_ops`'s idempotent PUT lanes heal the leftover;
alternatively burn the branch id the way the engine burns tx ids (never
reuse the id; leave the rows; document them as retryable-orphan the way
catalog.c does for torn creates, catalog.c:34-38). The minimal honest
change is the comment plus the retry discipline: re-running the same
`a_branch_create` must be the documented recovery, which today it is not
(the rollback invites the caller to forget the branch ever existed).
