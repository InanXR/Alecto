# BUG-15: failed flush still leaves a durable WAL record — next commit reuses the tx id, duplicating records
**Area:** storage | **File:** src/storage/db.c:496-513 | **Severity:** medium

## Code
```c
502:     u64 tx = db->last_tx + 1;
503:     if (n_ops==0){ ... }
504:     if (a_wal_append(db->wal, tx, ops, n_ops)!=A_OK) return A_ERR_IO;
...
507:     if (a_wal_flush(db->wal)!=A_OK) return A_ERR_IO;
...
509:     int rc = db_apply_ops(db, tx, n_ops, ops);
...
511:     if (rc) return rc;
512:     db->last_tx = tx;
```

## Why this is a bug
`tx` is derived from `db->last_tx + 1` and only advanced at line 512 after
everything succeeded. a_wal_flush (classic path) does pwrite of the staging
block (wal.c:371-373) and then fdatasync (wal.c:377); if the fdatasync fails,
the record's bytes are already in the OS page cache and typically reach disk
anyway, but the commit returns A_ERR_IO with `db->last_tx` NOT advanced. The
caller's retry re-enters a_db_commit with the SAME tx id: the staging block
still holds the failed record (tail_closed was not set), the retry's ops are
appended beside it, and one flush makes BOTH records durable under one tx id.
At recovery both replay (a_wal_replay applies every record with tx > ckpt_tx;
there is no per-tx dedup in wal_replay_cb), so if the retry carried different
ops (client resubmitted a changed batch) the recovered state diverges from the
live one — two different record bodies share one tx id, and a_db_recover
applies both.

## Reproduction / trigger
Make file_flush fail once (sim lie_pct / real fsync error) between pwrite and
fdatasync completion, then retry the commit with modified ops; restart and
replay.

## Suggested fix
On flush failure, either mark the WAL handle poisoned (fail-stop, the B12
discipline) or advance/persist a durable tx floor so a retry cannot reuse an
id whose record may already be durable.
