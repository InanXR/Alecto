# BUG-45: a_tree_delete installs a new MVCC snapshot for a key that was never present — version churn and equal-tx pollution
**STATUS: FIXED — v2.1.2 backlog sweep batch 6 (a miss mints no snapshot; churn regression in test_btree_vals, branch suite byte-identical).**
**Area:** storage | **File:** src/storage/btree.c:684-715 | **Severity:** low

## Code
```c
684: int a_tree_delete(ATree* t, u64 tx, u64 k, int* found, ASnap** out){
685:     ASnap* base = snap_pred(t, tx);
686:     if (!base) base = t->snaps;   /* first version ever */
687:     ADelOut o;
688:     int rc = btr_del_rec(t->pool, base->root, base->depth, tx, k, &o);
689:     if (rc) return rc;
690:     if (found) *found = o.found;
691:     u64 new_root = o.new_blk; u32 depth = base->depth;
...
701:     ASnap* s = (ASnap*)malloc(sizeof(ASnap));
...
703:     s->tx=tx; s->root=new_root; s->depth=depth; s->pins=0;
...
712:     t->nsnaps++;
```
btr_del_rec on a miss:
```c
653:         if (!found){ a_pool_unpin(pool,pg); o->new_blk=blk; o->found=0; o->changed=0; return A_OK; }
```

## Why this is a bug
When the key is absent, btr_del_rec reports found=0/changed=0 and hands back
the UNCHANGED base root — but a_tree_delete still mallocs and installs a brand-
new snapshot at `tx` pointing at the identical root. Two consequences: (1) each
no-op AWAL_DEL op in a batch (del of a missing key, an extremely common
client/txn shape) allocates and links a redundant snapshot, inflating nsnaps —
which directly drives db.c's GC cadence (`nsnaps >= gc_next`) and the retention
window churn; (2) it inserts an equal-tx snapshot in front of the batch's real
writes, perturbing the documented equal-tx "front-most is newest-created"
chaining: a following insert at the same tx bases on the no-op snapshot rather
than the last real write — same root, so results are equal, but every
consumer walking the snap list (branch band scans, debug walkers, snap_at)
sees phantom versions.

## Reproduction / trigger
Loop `a_db_commit` with a DEL of a random missing key: nsnaps grows by 1 per
commit with zero data change; GC fires at the gc_next cadence doing pure work.

## Suggested fix
After line 690: `if (!o.found && !o.changed) return A_OK;` (nothing to
version; the caller already has *found=0).
