# BUG-alpha-storage-24: A mainline merge lands in fixed 32-op chunks — mid-merge readers see a half-merged mainline and a crash leaves it there, with the atomicity claim silently narrowed to "chunks are durable"
**Area:** storage | **File:** src/storage/branch.c:809-826 (× branch.h:113-115, db.c:741-754's group_ops) | **Severity:** medium

## Code
```c
// src/storage/branch.c:808-826 — the mainline landing:
    /* pass 2: apply. P is a parallel-array vector: P.n puts, P.k[i]/P.v[i] */
    if (ds->id == A_BRANCH_MAINLINE){
        /* durable path: chunked WAL commits */
        u32 pi = 0, xi = 0;
        while ((pi < P.n || xi < X.n) && rc == A_OK){
            AWalOp ops[A_MAX_OPS];                 // ← fixed 32, not db->group_ops
            u32 n = 0;
            while (n < A_MAX_OPS && pi < P.n){ ... ops[n++] ...; pi++; }
            while (n < A_MAX_OPS && xi < X.n){ ... ops[n++] ...; xi++; }
            if (n) rc = b_commit(db, n, ops);      // ← one tx PER chunk
        }
    }

// branch.h:113-115 — the contract, with the asymmetry visible in one line:
 * Applies to a named dst land as one equal-tx batch (v1 commit
 * semantics); applies to the mainline dst go through a_db_commit in
 * <=A_MAX_OPS chunks and are durable.
```

## Why this is a bug
The named-branch landing is one equal-tx batch; the **mainline** landing —
the one that actually publishes into the user's durable database — is a
sequence of independent 32-op commits with **no atomicity across them
and no recovery protocol**:

1. **Visibility:** any reader between chunk k and chunk k+1 observes a
   partially merged mainline. For a merge touching one table's key range
   that is a torn intermediate state of the merge's own output — the
   header's merge semantics ("keys changed only on src apply to dst")
   are violated for every reader in the window, and the window scales
   with the merge size (a 100K-key merge is ~3.3K commits — easily
   seconds).
2. **Crash:** a process death mid-merge leaves the first k chunks
   durable and the rest gone. Unlike the named path (alpha-storage-13's
   fix domain) a retry *does* eventually converge — the three-way merge
   recomputed against the half-merged state treats the applied chunks as
   "changed on both/identical" or "already applied" and finishes — but
   nothing drives that retry automatically, and the interim state is a
   durable, replicated half-merge with no marker of being one (no
   journal, no in-progress flag, nothing a tool could detect).
3. **The 32 is stale engineering, not a law:** a_db_commit's B1 group
   path accepts up to `db->group_ops` ops in ONE tx (default 128, env
   knob up to `A_WAL_GROUP_MAX`); the merge chunks at the historical
   `A_MAX_OPS` because it was written before the knob existed. Every
   4x-larger chunk would cut the window and the crash-exposure by 4x with
   a one-line change — the atomicity gap only fully closes with a
   different mechanism, but the current code does not even take the free
   reduction.

## Reproduction / trigger
1. Mainline + branch; write ~5K differing keys on the branch.
2. Start `a_branch_merge(db, branch, 0, NULL, NULL)`; from the same
   thread's harness, snapshot reads between the chunk commits (or crash
   the process at chunk ~50).
3. Pre-crash: readers observe a prefix of the merged rows (a half table).
   Post-crash: the durable mainline holds exactly the first ~50×32
   merged keys with no indication the merge is unfinished.

## Suggested fix
Two independent repairs:
* chunk at the engine's real capacity — `a_db_commit`'s group knob
  (expose `db->group_ops` via a db.h accessor, or at minimum use
  `A_WAL_GROUP_MAX` when the header unfreezes) so each commit carries
  128 ops, quartering the window;
* give the mainline landing a journal-or-retry protocol: e.g. land P/X
  through one `equal-tx`-staged batch using the same discipline B1 built
  for group commit (multiple WAL records under one tx id are already the
  engine's documented shape — "ops beyond the WAL record cap ride
  MULTIPLE records under ONE tx id, then one a_wal_flush", db.c:52-57 —
  so the merge can simply loop `a_wal_append` + one flush + one apply
  pass, making the whole merge one atomic group under the existing
  engine law).
