# BUG-alpha-storage-17: bk_open_cfg pins retention at 4096 versions — a_backup_restore silently breaks the documented AS OF law for any backup window longer than 4096 txs
**Area:** backup | **File:** src/storage/backup.c:80-83 (cfg) × 363-378 (restore) × backup.h:63-68 (contract) | **Severity:** medium

## Code
```c
// src/storage/backup.c:80-83 — the one cfg every restore/verify/frontier uses:
static const ADbCfg* bk_open_cfg(void){
    static const ADbCfg c = { .pool_pages = 65536, .retain_versions = 4096 };
    return &c;
}

// src/storage/backup.c:366-378 — restore then runs the retention pruner over
// the replayed window:
    if (target_tx){
        rc = a_db_replay_prefix(db, target_tx);
        if (rc==A_OK){
            ...
            a_db_gc(db);                 /* mid-run GC: db_gc_internal(db,0)
                                          * step 1 DROPS unpinned snaps
                                          * beyond retain_versions */
        }
    } else {
        rc = a_db_recover(db);           /* full tail + db_gc_internal(db,1) —
                                          * same step-1 pruning, full range */
    }

// include/backup.h:63-68 — the contract:
 * Restore + replay to target_tx in one call. ... Reads then satisfy the
 * AS OF law for any tx <= target.
```

## Why this is a bug
The restore pipeline is internally consistent for small windows and wrong
past one constant: `a_db_replay_prefix`/`a_db_recover` insert one MVCC
snapshot per replayed record, *all* of which the AS OF law promises to
keep ("for any tx <= target"); both restore paths then immediately run a
GC whose step 1 prunes the mainline snap list down to
`retain_versions = 4096` (db.c's `if (kept >= db->cfg.retain_versions)
a_tree_drop_snap(...)`, newest-first).

For a backup whose durable tail spans more than 4096 committed txs — a
few hours of traffic on a busy standalone db, i.e. the normal reason an
operator takes a backup before inspecting history — the restored db serves
`A_ERR_NOTFOUND` for every `a_db_get(k, asof_tx)` below the pruned window:
`a_tree_snap_at` walks the tx-descending list, falls off the retained
4096, and returns NULL. The INVARIANT LAW in backup.h:28-32 ("for every
tx T in the backup window ... restore+replay(T) read of k == live AS OF T
read of k") is violated *silently*: restore returns A_OK, the frontier
report is correct, and the first AS OF probe below the window just says
NOTFOUND — indistinguishable from "the key didn't exist then".

The sizing comment at backup.c:71-79 shows the assumption ("MAXTX-scale
windows (400 txs x 32 ops ...) stay well under 64K slots") — the cfg was
sized for the *harness's* 400-tx window, not for the contract's "any tx
<= target". The config comment even claims "Retention keeps the whole
replayed window" — true only while the window is under 4096.

## Reproduction / trigger
1. Standalone db; take one checkpoint; commit > 4096 further txs (small
   batches are fine — the count is of records/txs, not ops).
2. `a_backup_online` → `a_backup_restore(env, dir, 0, &db)` (or any
   target near the frontier).
3. `a_db_get(restored, k, &v, ckpt_tx + 100)` → A_ERR_NOTFOUND, while the
   live db's `a_db_get(live, k, &v, ckpt_tx + 100)` returns the row —
   byte-exact differential failure, with A_OK from restore.

## Suggested fix
Size retention from the window being replayed instead of a constant — the
restore path knows the target exactly:

```c
    ADbCfg cfg = *bk_open_cfg();
    cfg.retain_versions = (u32)(target_tx ? target_tx : last_tx_of_tail)
                          - ckpt_tx + 2;      /* the whole window, + head */
```
(or simply set `retain_versions = 0xFFFFFFF`-class for the restored
handle and let the embedder tighten it — the comment's stated intent,
"keeps the whole replayed window", made structural).
