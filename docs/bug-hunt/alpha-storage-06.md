# BUG-alpha-storage-06: a_backup_online on a raft-mode source silently skips the WAL export — the "backup" is a stale checkpoint copy that returns A_OK
**Area:** backup | **File:** src/storage/backup.c:309-323 (export gate) × backup.h:52-57 (contract) | **Severity:** high

## Code
```c
// src/storage/backup.c:309-323 — step 4, the durable-tail export:
    u64 tail_tx = 0;
    {
        u32 ids[16];
        if (bk_list_wal(v.env, v.dir, ids, 16)){          // ← lists "wal-%u.alog" files only
            AWal* w = a_wal_open(v.env, v.dir);
            ...
            rc = a_wal_export(w, dst_env, dst_dir);
            ...
        }
        // no else: a raft-mode source (raftlog-g*, never "wal-*") has zero
        // segments → tail_tx stays 0, nothing is exported, no error, no warning
    }

// src/storage/backup.c:334-338 — the verify then blesses the stale copy:
        rc = (back == ckpt_tx) ? A_OK : A_ERR_CORRUPT;
        if (rc==A_OK && tail_tx){ /* skipped: tail_tx == 0 */ }
```

## Why this is a bug
The entire backup design (backup.h:6-14, backup.c:3-28) is
"checkpoint-state + durable WAL tail": the copy of `[0, ckpt_top)` is only
the crash-consistent *base*, and everything committed since
(`(ckpt_tx, last_tx]`) lives in "the WAL segments" — which the module
defines as the standalone engine's `wal-<id>.alog` files, discovered by
name pattern.

A **raft-mode** source db has `db->wal == NULL` — its durable tail is the
**raft log** (`raftlog-g<N>` files, owned by consensus), not `wal-*.alog`.
`bk_list_wal` finds zero segments, the export block is skipped entirely,
`tail_tx` stays 0, and the verify step reduces to "the copied meta reads
back" — which it trivially does. `a_backup_online` returns **A_OK** with a
backup whose frontier is the *last node checkpoint* — silently missing
every raft-committed apply since (on a busy node, hours of committed
writes), while the API contract promises "the dst_dir receives ... the WAL
segment(s) covering (ckpt_tx, last_tx]" and `a_backup_frontier` reports
the stale value as "the largest tx the backup can restore".

This is the production shape, not an edge case: every `alectod` node's
`a_node_db` is a raft-mode db (db.h:14-15: "Raft mode (cluster): the raft
log IS the WAL"), and `a_db_checkpoint` on such a node runs only when the
cluster's snapshot cadence fires — so an operator backing up a node db
gets a confidently-successful, quietly-stale backup. The sim harness never
catches it because `test_backup.c`'s source is always a standalone db
with a real WAL. The interaction is precisely cross-module: backup.c's
file-name-based discovery cannot see consensus's log files, and nothing
in the backup path consults `a_db_has_wal(src)` to notice the mismatch.

## Reproduction / trigger
1. Open a 3-node cluster; write a few thousand rows through the client
   path (raft-committed, applied).
2. `a_backup_online(a_node_db(node), benv, "/bk", NULL)` → A_OK.
3. `a_backup_frontier(benv, "/bk")` returns the node's last *checkpoint*
   tx, not `a_db_latest_tx`; `a_backup_restore` of any target tx in the
   gap fails or restores the pre-write state while the live node serves
   the writes.

## Suggested fix
Refuse loudly instead of silently degrading — one line at the top of
`a_backup_online`:

```c
    if (!a_db_has_wal(src)){
        /* raft-mode source: the durable tail is the raft log, which this
         * module does not export; the copy would be a stale checkpoint
         * image. Refuse until raft-log export lands. */
        return A_ERR_IO;
    }
```
(Longer term: export the group raft logs alongside db.alog, or force a
node checkpoint before the copy and document that raft-mode backups are
checkpoint-only with an explicit out-parameter/flag so the caller can see
the truncation.)
