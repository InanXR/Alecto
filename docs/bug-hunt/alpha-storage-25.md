# BUG-alpha-storage-25: a_tree_scan holds its snapshot unpinned across user leaf callbacks — a callback that commits triggers the auto-GC, which frees the snapshot and recycles the pages under the walk
**Area:** storage | **File:** src/storage/btree.c:142-161 (scan entry), 163-244 (the walk) × src/storage/db.c:295-322 (the pruner a commit can run) | **Severity:** medium

## Code
```c
// src/storage/btree.c:142-161 — the scan resolves the snap and walks it,
// with no pin for the duration:
int a_tree_scan(ATree* t, const ASnap* s, u64 lo, u64 hi, ALeafFn fn, void* ctx){
    if (!s) return A_OK;
    ...
    int sp=0;
    stack_blk[sp]=s->root; stack_d[sp]=s->depth; ... sp++;    // ← s->root/s->depth
                                                               //   read across the
                                                               //   whole walk
    while (sp){
        u64 blk = stack_blk[--sp]; u32 d = stack_d[sp]; ...
        int rc; APage* pg = a_pool_pin(t->pool, blk, &rc);
        ...
            if (to > from){
                if (fn && fn(ctx, pg, from, to)!=0){ ... }    // ← arbitrary user code,
                                                               //   page still pinned
            }
        ...
    }

// src/storage/db.c:846-865 — what a commit inside that callback runs:
    if (!db->cfg.gc_manual){
        u64 r = db->cfg.retain_versions;
        if (db->tree->nsnaps >= db->gc_next){
            ...
            db_gc_internal(db, 0);      // step 1: a_tree_drop_snap() — free(s) —
                                        //        for every unpinned snap past
                                        //        retention (db.c:318-320)
```

## Why this is a bug
`a_db_scan` (db.c:987-993) and `a_tree_scan` resolve an `ASnap*` and walk
it while invoking a **public callback** (`ARowFn`/`ALeafFn`) once per leaf
— with the snapshot unpinned. The engine's own history proves the hazard
is real and engine-recognized: sessions had exactly this bug and got the
B7 fix (session.c:4-26: "the u64 alone does not keep the snapshot alive
... BEGIN takes pins++ on the head snap" — because an old, unpinned snap
is dropped by the retention pass and `snap_at -> NULL`). The raw scan
surface never got the same treatment:

* a callback that commits (legal per the public `ARowFn` contract — the
  callback is the caller's code: an upsert loop, a CDC sink flushing via
  a commit, an SQL-side mutation per row) crosses
  `db->tree->nsnaps >= db->gc_next` and runs `db_gc_internal(db, 0)`;
* step 1 drops every unpinned snap beyond retention — including the very
  snap the outer scan is walking (it is not pinned) — `free(s)`;
* the scan's next loop iteration reads `stack_blk[sp]` (already copied —
  the *blocks* are cached on the stack, so the root pointer copy itself
  is safe) — but the **pages** those blocks name have just been swept
  into the freelist by the same GC (they were only reachable through the
  dropped snap and any older versions), and a subsequent allocation in
  the very same callback's commit can **reuse** them: the scan then pins
  a recycled block and delivers another key's rows to the callback —
  silent cross-key data leakage, the exact amplification the GC's
  comments describe ("recycled blocks corrupted old snapshots —
  intermittent, tree-width-dependent divergence").

In-tree callbacks (blob's `bget_row`, txn's `retain_scan_cb`, exec's
`scan_row`, …) never commit, so nothing in-tree trips it today; the
surface is public API (db.h:70-72) and the session fix is the in-tree
precedent that this exact class needed a pin.

## Reproduction / trigger
1. `retain_versions = 4`, `gc_next` low; open a scan over a wide range
   with a callback that performs one `a_db_commit` per leaf batch (an
   emitter persisting its own progress, say).
2. After the first callback's commit trips `nsnaps >= gc_next`, the
   walked snap is freed; with the pool allocator recycling the swept
   blocks for the callback's own COW writes, later iterations of the same
   scan visit reused pages: duplicate or foreign rows, or a CRC
   `A_ERR_CORRUPT` from `a_pool_pin` on a block now holding a different
   page kind.

## Suggested fix
Pin for the duration of the walk — the mechanism already exists
(`ASnap.pins`) and session.c's B7 is the template: in `a_db_scan`/
`a_db_scan_leaves`/`a_tree_scan`, take `((ASnap*)s)->pins++` on entry
and drop it on every exit path (or add an `a_tree_snap_pin/unpin` pair in
btree.h and make db.c's scan wrappers use it). One-line cost on the
happy path; closes the class for every callback user at once.
