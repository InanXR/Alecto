# BUG-alpha-storage-18: The 65536-page "no eviction" pool assumption breaks past MAXTX scale — verify/restore/frontier replays evict dirty COW pages and physically mutate the backup directory
**Area:** backup | **File:** src/storage/backup.c:70-83 (the sizing law), 330 (verify), 363 (restore), 394 (frontier) | **Severity:** medium

## Code
```c
// src/storage/backup.c:70-79 — the sizing law the cfg encodes:
/* the open cfg for every restored / verified / frontier open.
 * pool_pages is sized so a full-window replay NEVER evicts: eviction
 * flushes the replay's COW pages into the restored dir's db.alog
 * (slot_flush -> file_write/file_grow — engine-correct for a live
 * recovered db, but it mutates the backup dir's bytes; restore must
 * not). MAXTX-scale windows (400 txs x 32 ops x ~4 path pages) stay
 * well under 64K slots, and a_pool_free never flushes — the replay's
 * dirty pages die at close and the dir stays byte-identical. */

static const ADbCfg* bk_open_cfg(void){
    static const ADbCfg c = { .pool_pages = 65536, .retain_versions = 4096 };
    return &c;
}

// The three call sites that all inherit the assumption:
//   backup.c:330   a_backup_online's verify:   a_db_open(dst_env, dst_dir, bk_open_cfg())
//   backup.c:363   a_backup_restore:          a_db_open(env, dst_dir, bk_open_cfg())
//   backup.c:394   a_backup_frontier:         a_db_open(env, dst_dir, bk_open_cfg())
// — and backup.c:386-388's own contract for the last one:
//    /* validate the manifest WITHOUT opening a db ... the frontier read
//     * must never mutate what it measures */
```

## Why this is a bug
The comment states the invariant in full: **eviction of a replay's dirty
COW page flushes into the backup dir's `db.alog` — `file_write` /
`file_grow` — "restore must not" mutate those bytes**, and the whole
guarantee rests on the window staying under 64K pages. `a_wal_replay`'s
callback inserts one snapshot per record and every insert dirties ~4 COW
pages, so the ceiling is ~16K replayed records (64K slots / 4) — right
around the same MAXTX-scale the retention bug (alpha-storage-17) trips
at. Past it:

1. `a_pool_pin` during the replay starts evicting; the 2Q flush of a
   dirty page writes a *fresh block* into the backup dir's `db.alog`,
   growing it past the copied `[0, ckpt_top)` extent, and (on real envs)
   fsync-ing bytes that never existed in the backup image.
2. The mutation is by the **measure** paths, not just restore:
   `a_backup_frontier`'s own comment says "the frontier read must never
   mutate what it measures", and `a_backup_online`'s verify step runs on
   the *just-written* backup — a big-tail backup verifies by mutating the
   backup it is validating (evicted replay pages + the WAL-open side
   effects of alpha-storage-19 stack here).
3. `a_pool_free never flushes` saves the *remaining* dirty pages from
   landing at close — but everything evicted *before* close is already on
   disk. The dir-image CRC / determinism gates the harness runs are all
   sized under the ceiling, which is why the assumption survived.

The two constants interact multiplicatively with alpha-storage-17: the
retention cap prunes *versions* (breaking AS OF reads) while the pool cap
evicts *pages* (breaking image immutability) — same cfg line, same
"MAXTX-scale" assumption, two different contract violations.

## Reproduction / trigger
1. Standalone db with a >16K-record WAL tail (e.g. 40K small commits
   after a checkpoint).
2. `a_backup_frontier(benv, dir)` — even before any restore — opens with
   the 64K pool, replays the tail, evicts, and the dir's `db.alog`
   emerges grown (hash the dir before/after: they differ).
3. Same with `a_backup_online`'s verify step on a large-tail source, and
   with `a_backup_restore`; the restored reads are still correct, but the
   "restore must not mutate the backup" law (the harness's own
   double-restore gate) is broken at scale.

## Suggested fix
Stop deriving the invariant from a fixed page count: size `pool_pages`
from the actual tail (the WAL byte count / A_PAGE_SIZE is an upper bound
on replayed dirty pages — `a_wal_bytes`-class data the caller can pass
in), or — the structural fix — make the restore/verify/frontier replays
run against a scratch copy or an in-memory env projection. Minimal
patch: compute `pool_pages = min(U32_MAX, wal_bytes/4096 + slack)` at the
three call sites instead of the constant 65536, and document the
`retain_versions` coupling (alpha-storage-17) in the same comment.
