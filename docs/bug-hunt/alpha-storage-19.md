# BUG-alpha-storage-19: The verify/frontier/restore opens are standalone-mode — a_wal_open's io_uring probe *writes* to the backup's exported segment (and creates wal-0000.alog), violating backup.c's own no-mutation laws
**Area:** backup | **File:** src/storage/backup.c:80-83 (cfg, raft_mode=0), 330, 363, 394 (opens) × src/storage/wal.c:298-334 (wal_pick_uring probes) | **Severity:** medium

## Code
```c
// src/storage/backup.c:80-83 — raft_mode zeroed ⇒ every backup-dir open
// takes a FULL WAL handle in the backup dir:
static const ADbCfg* bk_open_cfg(void){
    static const ADbCfg c = { .pool_pages = 65536, .retain_versions = 4096 };
    return &c;                       // .raft_mode = 0 ⇒ a_db_open calls a_wal_open(env, dir)
}

// src/storage/wal.c:289-334 — a_wal_open on a REAL env picks its flush
// path by probing — and the probes WRITE:
static int wal_pick_uring(AWal* w){          // called from a_wal_open
    ...
    for (int i=0;i<5;i++){                   // 5 ring probes:
        if (wal_uring_flush_probe(w)!=A_OK) return 0;   // ← writev page 0 + FSYNC
    }
    for (int i=0;i<5;i++){                   // 5 classic probes:
        if (w->env->file_write(w->env,&w->file,0,w->cur)!=A_OK) return 0;  // ← WRITE block 0
        if (w->env->file_flush(w->env,&w->file)!=A_OK) return 0;          // ← fsync
    }
    ...
}

// and a_wal_open on a dir with no segments *creates* one:
//   wal_scan_latest(env, dir, &latest)  → 0
//   wal_open_segment(w, 0, 64)          → file_open(O_CREAT) "wal-0000.alog"

// src/storage/backup.c:325-341 (verify), 384-399 (frontier) — the laws
// these opens break:
//   "Nothing persists from the check — open and replay are in-memory,
//    close discards."      (verify, backup.c:327-328)
//   "the frontier read must never mutate what it measures"  (backup.c:388)
```

## Why this is a bug
`bk_open_cfg` leaves `raft_mode = 0`, so every `a_db_open` against the
backup dir — verify (a_backup_online step 5), restore, and frontier —
constructs a real WAL handle *inside the measured image*:

* **On a real env with io_uring available**, `a_wal_open` immediately runs
  `wal_pick_uring`, which performs **up to ten writes + fsyncs to block 0
  of the latest segment file** — and for a backup dir, the latest segment
  is the *exported WAL tail itself*. Block 0 is the unused probe page
  (records start at block 1), so record data is untouched — but the
  backup image's bytes, mtime, and the env's I/O counters all change, on
  every verify/frontier/restore call. The sim never catches this because
  `wal_pick_uring` is gated `!env->is_sim` (wal.c:334-336) — the harness
  envs never take the probe path.
* **On any env, an empty-tail backup** (no segments exported — legal: a
  backup taken right at a checkpoint) gets `wal-0000.alog` **created**
  inside the dir by the first verify/frontier/restore — the dir image the
  determinism gates hash changes, and the "nothing persists from the
  check" claim in the verify comment is false the moment the WAL subsystem
  interns a file.

The design intent is readable from the code's own words: verify is "in
memory", frontier "must never mutate what it measures" — but the open
path they chose drags the whole WAL lifecycle in. This composes with
alpha-storage-18 (eviction writes into db.alog): between the two, a
"read-only" inspection of a production backup leaves both `db.alog` and
`wal-*.alog` modified.

## Reproduction / trigger
1. Real env (`a_env_new`, io_submit/io_complete present); take a backup
   with a nonempty exported tail; hash the backup dir.
2. Call `a_backup_frontier(env, dir)` twice — between calls, `strace`
   shows pwrite/fsync on `wal-<latest>.alog` block 0 (up to 10× per
   open), and the dir hash changes.
3. For the creation side: back up a db exactly at a checkpoint (empty
   tail ⇒ no segments exported); call `a_backup_frontier` once;
   `wal-0000.alog` now exists in the backup dir.

## Suggested fix
Split the cfg: the verify and frontier opens don't need to *recover* —
they need reads and (for the frontier) a WAL *replay*. Give
`a_backup_frontier`/verify a `raft_mode = 1` cfg (no WAL opened — for
verify this is already sufficient, since step 5's replay-prefix need can
be served by a private `a_wal_open` on a *read* basis or by replaying
through the already-open export handle). For restore — which genuinely
needs a WAL — the probe writes are the remaining issue: wal.c is WIP
(excluded), so the backup-side mitigation is to pre-open the segment
through an env without io hooks (or set the skip-probe knob the WIP wal.c
may expose) before `a_db_open`; at minimum, fix the cfg so only restore
ever touches the WAL and verify/frontier stop mutating entirely.
