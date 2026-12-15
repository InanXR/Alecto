# BUG-R2: a_db_commit — WAL durable before btree apply; failure creates phantom commit + duplicate tx ID
**Area:** storage/db | **File:** src/storage/db.c:496-513 | **Severity:** high

## Code
```c
int a_db_commit(ADb* db, u32 n_ops, const AWalOp* ops, u64* tx_out){
    ...
    u64 tx = db->last_tx + 1;
    if (a_wal_append(db->wal, tx, ops, n_ops)!=A_OK) return A_ERR_IO;
    // WAL entry is now durable
    if (a_wal_flush(db->wal)!=A_OK) return A_ERR_IO;
    // fsync completed — the commit IS on disk
    int rc = db_apply_ops(db, tx, n_ops, ops);
    if (rc) return rc;              // ← but we tell the caller it FAILED
    db->last_tx = tx;               // ← only updated on success
    if (tx_out) *tx_out = tx;
```

## Why this is a bug
The commit path has a **WAL-then-apply ordering** with a fatal gap:

1. `a_wal_append` + `a_wal_flush` — the entry is fsynced to the WAL. It is **durable**.
2. `db_apply_ops` — applies the ops to the btree. If this fails (A_ERR_BUSY from pool exhaustion, OOM from page allocation):
3. `return rc` — the caller is told the commit **failed**.
4. `db->last_tx` is NOT updated.

**Consequence A — phantom commit:** The caller retries the operation. On crash, recovery replays the WAL and applies the "failed" entry. The caller's "failed" commit actually took effect after recovery. The caller's error handling (compensating transaction, retry with different data) is now wrong — the original data is in the database.

**Consequence B — duplicate tx ID:** `db->last_tx` was not incremented. The next `a_db_commit` computes `tx = db->last_tx + 1` — the **same tx number**. The WAL now has two entries with the same tx. MVCC version chains keyed on tx see two versions with identical tx IDs — undefined behavior in the version ordering (AS OF reads can return either version; GC's version sweeping can misidentify which is older).

**Trigger:** Pool exhaustion (all slots pinned during a scan) or OOM during `btr_ins` inside `db_apply_ops`. Any transient apply failure.

## Suggested fix
The commit is durable before the apply — it MUST be reported as committed (or the WAL entry must be compensated). Options:
- (a) Don't return error after the flush — the commit is durable; report it. The apply failure becomes a recovery-time problem (the replay will apply it).
- (b) Truncate the WAL tail on apply failure (write a compensating record).
- (c) Always update `db->last_tx` after the flush, regardless of apply result — preventing the duplicate-tx issue. Return the apply error separately.

Option (c) is minimal and prevents the duplicate-tx corruption. The phantom-commit issue (a) is the honest fix.
