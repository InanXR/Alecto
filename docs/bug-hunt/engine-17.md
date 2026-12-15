# BUG-17: b_commit's "raft fallback" applies non-durable in-memory ops after a standalone flush failure
**Area:** storage | **File:** src/storage/branch.c:272-276 | **Severity:** medium

## Code
```c
269: /* standalone: WAL commit (durable). raft (wal==NULL): a_db_apply. The
270:  * fallback only fires in raft mode, so standalone never mixes ver_seq
271:  * tags with commit tags. */
272: static int b_commit(ADb* db, u32 n, const AWalOp* ops){
273:     int rc = a_db_commit(db, n, ops, NULL);
274:     if (rc == A_ERR_IO) rc = a_db_apply(db, 0, n, ops);
275:     return rc;
276: }
```

## Why this is a bug
The comment claims the fallback "only fires in raft mode", but in standalone
mode a_db_commit returns A_ERR_IO on ANY append/flush/apply failure
(db.c:504/507: append and flush failures return A_ERR_IO) — not just when
wal==NULL. So a real durability failure (disk full, fdatasync error, WAL
append failure) in a standalone db makes b_commit silently re-apply the ops
through a_db_apply: the changes become visible in memory WITHOUT any WAL
record, violating write-ahead logging; on restart they vanish, and the failed
record staged in the WAL (append succeeded, flush failed) may partially replay
beside the in-memory apply — divergent states. Branch descriptor writes
(a_branch_create/drop/put on mainline) go through b_commit, so the durable
"registry interchange format" rows hit this.

## Reproduction / trigger
Standalone db + branch create while a_wal_flush fails once (sim lie/crash
flags or an injected IO error): b_commit reports A_OK after a_db_apply, the
branch exists in memory, no WAL record covers it, restart loses it.

## Suggested fix
Restrict the fallback to the actual raft condition:
`if (rc == A_ERR_IO && db->wal == NULL) rc = a_db_apply(...);` — and fail
loudly otherwise.
