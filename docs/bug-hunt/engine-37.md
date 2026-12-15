# BUG-37: mark_node's OOM early-return does not set g_mark_failed — a failed mark sweeps live pages
**Area:** storage | **File:** src/storage/db.c:92-103 (with 211-233) | **Severity:** medium

## Code
```c
 92: static void mark_node(APool* pool, AHMap* live, u64 blk, u32 depth){
...
 98:     u64* stack_blk = (u64*)malloc(64*sizeof(u64));
 99:     u32* stack_d = (u32*)malloc(64*sizeof(u32));
100:     size_t cap = 64; int sp = 0;
101:     if (!stack_blk || !stack_d){ free(stack_blk); free(stack_d); return; }
102:     if (depth==0){ free(stack_blk); free(stack_d); return; }
103:     stack_blk[sp]=blk; stack_d[sp]=depth; sp++;
```
The sweep gate (db.c):
```c
211:     g_mark_failed = 0;
212:     for (ASnap* s2 = db->tree->snaps; s2; s2 = s2->next)
213:         mark_node(db->pool, live, s2->root, s2->depth);
...
226:     if (g_mark_failed){
227:         /* cannot prove anything unreachable: sweep nothing, reclaim nothing */
```

## Why this is a bug
Every other failure inside mark_node sets `g_mark_failed = 1` before
continuing (lines 112, 124, 148 — the unreadable-page paths, with the explicit
rationale that "the sweep frees LIVE pages"). The allocation-failure path at
line 101 just `return`s without setting the flag: the mark for that snapshot
contributes nothing to `live`, and db_gc_internal proceeds to sweep with an
incomplete live set — a_pool_gc_sweep discards every resident page of the
un-marked subtree and the freelist rebuild (db.c:276-279) pushes all its blocks
onto the free list. Live pages are then handed to fresh COW writes: exactly
the "single bitflip amplified into cluster-wide corruption" scenario the
guarded paths document. Under the harness VA caps (the environment these
mallocs actually fail in), this is a reachable silent-corruption path, not
theoretical.

## Reproduction / trigger
Force the first malloc of mark_node to fail during a checkpoint/recovery GC
pass (bounded memory run): the sweep proceeds and frees the snapshot's pages.

## Suggested fix
```c
if (!stack_blk || !stack_d){
    free(stack_blk); free(stack_d);
    g_mark_failed = 1;                    /* sweep must abort */
    return;
}
```
