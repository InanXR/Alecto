# BUG-12: retain_versions == 0 lets the GC drop every snapshot — next write dereferences a NULL base
**STATUS: FIXED — v2.1.2 release wave (2B's sites landed; this closing one-liner mine): the mainline floor in db_gc_internal — the head snap (tx-DESCENDING, head = latest) survives even at retain_versions==0, so the next write can never see a NULL base; the btree writers' snap_pred NULL guards were already in-tree. Gate: test_tx 7,859,421 byte-identical.**
**Area:** storage | **File:** src/storage/db.c:197 (retention) + src/storage/btree.c:576-579 (snap_pred) | **Severity:** medium

## Code
db.c retention loop:
```c
197:         if (kept >= db->cfg.retain_versions && s->pins==0) a_tree_drop_snap(db->tree, s);
198:         else kept++;
```
btree.c writers:
```c
576:     ASnap* base = snap_pred(t, tx);
577:     if (!base) base = t->snaps;   /* first version ever */
578:     u64 new_root; ASplit sp;
579:     int rc = btr_ins_rec(t->pool, base->root, base->depth, tx, k, v, &new_root, &sp);
```
(a_tree_delete: same pattern at 685-688; a_db_checkpoint dereferences
a_tree_snap_latest_mainline at db.c:710-713 with no NULL check either.)

## Why this is a bug
With `cfg.retain_versions == 0`, `kept (0) >= retain_versions (0)` is true for
the first (and every) unpinned mainline snapshot, so db_gc_internal drops ALL
mainline snapshots and `t->snaps` becomes NULL. The next a_tree_insert /
a_tree_delete / a_db_commit takes the `!base → base = t->snaps` fallback at
line 577/686, which is also NULL, and line 579 dereferences `base->root` —
a NULL-pointer crash of the whole engine. a_db_checkpoint has the same exposure
via `s->root` at db.c:713 when the mainline band is empty. Nothing in
a_db_open/db.h rejects retain_versions == 0 (it is a plain ADbCfg field;
a_db_open only defaults pool_pages).

## Reproduction / trigger
ADbCfg cfg = { .retain_versions = 0, ... }; a_db_open; a_db_commit(...) (which
triggers db_gc_internal via nsnaps >= gc_next) — the commit's GC drops the
initial snapshot; the next commit crashes.

## Suggested fix
Clamp retention at load (`if (!cfg->retain_versions) cfg->retain_versions = 1;`)
and/or make the retention loop keep at least one mainline snap; add NULL guards
in a_db_checkpoint.
