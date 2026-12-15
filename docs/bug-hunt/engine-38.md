# BUG-38: gc_next is left 0 when reopening an existing db — first commit after restart triggers a spurious full-GC pass
**STATUS: FIXED — 2B's landing: gc_next is initialized at open (db.c:409-410: gc_next = retain ? 2*retain : 2) — the first commit after restart no longer triggers the spurious full-GC pass; verified in-tree at the release census.**
**Area:** storage | **File:** src/storage/db.c:354-357 (fresh path only) vs 327-345 (reopen path), trigger at 530-548 | **Severity:** low

## Code
Fresh database:
```c
354:         db->meta_gen=1; db->ckpt_tx=0; db->last_tx=0; db->meta_slot=0;
355:         {   u64 r = cfg->retain_versions;
356:             db->gc_next = r ? 2*r : 2;
357:         }
```
Existing database (reopen): no gc_next assignment anywhere in 327-345.
Commit-side trigger:
```c
530:     if (!db->cfg.gc_manual){
531:         u64 r = db->cfg.retain_versions;
532:         if (db->tree->nsnaps >= db->gc_next){
533:             u64 before = db->tree->nsnaps;
534:             db_gc_internal(db, 0);
```

## Why this is a bug
gc_next is only initialized on the fresh-db branch. On reopen it stays 0
(ADb is calloc'd), so the very first a_db_commit after restart satisfies
`nsnaps >= 0` unconditionally and runs db_gc_internal(db, 0) mid-transaction —
a full mark pass over every retained snapshot on the first write of every
recovery. Besides the latency spike, the spurious GC runs BEFORE any new
snapshot churn exists, and on databases still recovering large snap lists this
is a repeated restart-taxed mark/sweep whose re-arm logic then proceeds
normally — masking the asymmetry in testing.

## Reproduction / trigger
a_db_open on an existing directory (with data), then a single a_db_commit:
the GC pass runs (visible via the SIMPROG "[gc] phase" traces on the first
commit instead of the steady-state cadence).

## Suggested fix
Initialize gc_next in the `have` branch too (e.g., right after
db_gc_internal(db, 1) at line 345, mirror lines 355-357).
