# BUG-alpha-storage-02: a_vpage_mark ignores its a_hmap_put failures — the sweep frees live vpage blocks (BUG-U7's class survived the U7 fix in the callee)
**Area:** storage | **File:** src/storage/vpage.c:164,186 (called from src/storage/db.c:254-262) | **Severity:** high

## Code
```c
// src/storage/vpage.c:155-196 — a_vpage_mark:
u32 a_vpage_mark(APool* pool, AHMap* live, u64 head, u16 slot){
    int rc;
    APage* pg = vp_pin(pool, head, &rc);
    if (!pg) return 0;
    a_hmap_put(live, head, 1);            // ← line 164: return ignored
    u32 marked = 1;
    ...
    if (slot >= vh(pg)->n_used){
        a_pool_unpin(pool, pg);
        return 0;
    }
    ...
    if (len == A_VPAGE_CONT && s->off){
        u64 b = a_get_le64(vp_at(pg, off));
        a_pool_unpin(pool, pg);
        u32 guard = 0;
        while (b){
            if (++guard > A_VPAGE_MAX_CHAIN) return 0;   /* cyclic: unprovable */
            APage* cp = cont_pin(pool, b, &rc);
            if (!cp) return 0;
            a_hmap_put(live, b, 1);       // ← line 186: return ignored
            marked++;
            u64 next = cont_next(cp);
            a_pool_unpin(pool, cp);
            b = next;
        }
        return marked;
    }
    ...
}

// src/storage/db.c:254-262 — the caller (the U7-fixed mark):
            for (u32 i = 0; i < pg->h.n; i++){
                u64 cell = an_vals(pg)[i];
                if (cell >> 63){
                    if (!a_vpage_mark(pool, live, db_av_blk(cell),
                                      (u16)db_av_slot(cell))){
                        g_mark_failed = 1;
                    }
                }
            }
```

## Why this is a bug
BUG-U7 (docs/bug-hunt/util-07-through-09.md) established the class and the
law: "the mark's live-set insert can fail under OOM — the hmap grows by
doubling and the realloc is the failure point. Ignoring it marked NOTHING
for this subtree while the walk continued: the sweep then freed LIVE blocks
... the same abort law as an unreadable page: fail the mark, sweep
nothing." U7's fix added checked `a_hmap_put` calls to db.c's *own* two
mark loops.

**The vpage mark helper — which db.c's fixed loop delegates to for every
bit-63 cell — still has the raw, unchecked puts.** `a_vpage_mark` returns
nonzero ("marked") even when one or both of its `a_hmap_put` calls failed
with `A_ERR_NOMEM`, so `mark_node`'s `!a_vpage_mark(...)` guard does not
fire, `g_mark_failed` stays 0, and the sweep proceeds with a vpage head
and/or continuation blocks absent from the live set. The consequences are
exactly the ones U7 documented, amplified through the indirect-value layer:
the sweep hands those blocks to `a_pool_alloc`, a fresh COW page reuses the
block, and every retained snapshot whose bit-63 cell still names
`(block, slot)` reads *another key's bytes* through `a_vpage_get` — silent
cross-key data corruption, not just a crash.

The interaction is cross-module by construction: the failure is injected
in vpage.c, the (wrong) go-sweep decision is made in db.c, and the
corrupted reads surface through btree.c's `a_tree_get_v`.

## Reproduction / trigger
1. Build a db with spilled (variable-width) values: enough
   `a_tree_insert_v` rows that the GC's live hmap must grow (64K+ live
   blocks) — the doubling realloc is the failure point.
2. Fault-inject `a_hmap_put` NOMEM on one call during
   `a_db_gc`/`a_db_checkpoint`'s mark phase (any harness with a calloc
   fault hook; no such hook exists in-tree, which is why the unsound
   caller-side fix passed).
3. The sweep frees a live vpage head/continuation; the next
   `a_tree_get_v` on a retained snapshot's indirect cell returns the
   recycled block's new contents.

## Suggested fix
Propagate the hmap failures into the return value (the caller's contract
already treats 0 as "fail the mark, sweep nothing"):

```c
    if (a_hmap_put(live, head, 1)!=A_OK){ a_pool_unpin(pool, pg); return 0; }
...
            if (a_hmap_put(live, b, 1)!=A_OK){ a_pool_unpin(pool, cp); return 0; }
```
(and drop the now-redundant `a_pool_unpin` ordering concerns: every early
return after a successful `vp_pin` must unpin — note line 164 sits between
the pin and the slot-bounds unpin, so the fix must unpin `pg` on that path
too, as written above).
