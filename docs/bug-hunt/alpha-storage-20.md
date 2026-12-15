# BUG-alpha-storage-20: a_backup_restore hands back a live db rooted INSIDE the backup image — the first checkpoint or WAL-writing use of the returned handle rotates (deletes) the backup's exported tail
**Area:** backup | **File:** src/storage/backup.c:350-382 (restore), 334-341 (verify's read-only discipline) × src/storage/wal.c:513-557 (a_wal_rotate's unlink) | **Severity:** medium

## Code
```c
// src/storage/backup.c:350-382 — restore returns a LIVE handle on the backup dir:
int a_backup_restore(AEnv* env, const char* dst_dir, u64 target_tx,
                     ADb** out){
    ...
    if (!bk_dbfile_exists(env, dst_dir)) return A_ERR_NOTFOUND;
    ...
    ADb* db = a_db_open(env, dst_dir, bk_open_cfg());   // raft_mode=0 ⇒ a_wal_open(dst_dir)
    ...
    if (target_tx){ ... a_db_replay_prefix(db, target_tx); ... a_db_gc(db); }
    else          { rc = a_db_recover(db); }
    ...
    *out = db;                                            // ← the caller now owns a WRITABLE db
    return A_OK;                                          //    whose WAL/data files ARE the backup

// src/storage/wal.c:513-546 — what the first checkpoint through that
// handle does to the backup image:
int a_wal_rotate(AWal* w){
    /* checkpoint committed: drop all segments, start a fresh higher one */
    ...
    /* unlink every wal segment ... */
    /* keep the PREVIOUS generation: ... */
    if (sscanf(de->d_name, "wal-%u.alog", &id)==1 && id + 1 < w->seg){
        ...
        unlink(path);
    }
    ...
}
// and a_db_checkpoint (db.c) calls a_wal_rotate — every checkpoint rotates.
```

## Why this is a bug
`a_backup_restore` is documented as "Restore + replay to target_tx in one
call. Opens the backup at dst_dir" — it returns a fully live, standalone
db *whose on-disk footprint is the backup itself*. The harness only ever
reads through restored handles ("The same dir is restored repeatedly ...
restore must not mutate the backup" — tests/test_backup.c), so the
read-only usage is safe; but the API's natural reading — "restore my
database and let me use it" — is a data-loss trap:

1. Any **write** through the returned handle lands in the backup dir's
   `db.alog`/WAL — the operator's restored working database and their
   only backup image are now the same files.
2. The first **checkpoint** through the handle (auto at the WAL
   watermark — B23's `a_db_checkpoint` inside `a_db_commit` — so nothing
   exotic) calls `a_wal_rotate`, which **unlinks the exported WAL
   segments** and rewrites the meta slots. The backup's tail — the very
   bytes that made the restore possible — is destroyed by using the
   restore. A second `a_backup_restore` of the same dir (the harness's
   own double-restore pattern, now with a used handle in between)
   recovers a *different state*, and the recorded frontier is gone.
3. There is no copy-out, no read-only mode, no flag, and no warning
   anywhere in the contract. The only hint is the harness's discipline,
   which the header never states.

The interaction is precisely cross-module: backup.c's open cfg
(standalone mode) is what arms the WAL lifecycle; wal.c's rotate is what
fires it; the operator's ordinary use of the returned handle is the
trigger.

## Reproduction / trigger
1. Back up a db; `a_backup_restore(env, dir, 0, &db)`.
2. Write a few rows through `a_db_commit(db)`; let the B23 segment
   watermark (or call `a_db_checkpoint` directly) fire.
3. The dir's `wal-*.alog` files are unlinked/replaced; hash-of-dir
   differs from the post-backup image; a second
   `a_backup_restore(env, dir, old_target, &db2)` for a target inside the
   old tail now fails or replays a different state — the backup is gone.

## Suggested fix
Make the hazard impossible rather than documented: restore into a
caller-provided working dir (copy the image first — the copy primitive
already exists: it is `a_backup_online`'s steps 2-3), or open the
restored db with a write-guard cfg (raft_mode=1 style, no own WAL) and
refuse `a_db_commit` on it loudly, forcing the embedder through an
explicit promote/copy step. Minimum viable fix: state the read-only
contract in backup.h ("the returned handle is bound to the backup image;
writes mutate/destroy it — copy the dir before use") and add a
`ABKP_ROM`-style flag that fails `a_db_commit` on the restored handle.
