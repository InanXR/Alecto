# BUG-47: a_pool_block_push_free silently drops the block when its realloc fails — freelist under-reporting leaks file space
**Area:** storage | **File:** src/storage/pool.c:716-723 | **Severity:** low

## Code
```c
716: void a_pool_block_push_free(APool* p, u64 block){
717:     if (p->freelist_n == p->freelist_cap){
718:         u64* nb = (u64*)realloc(p->freelist, p->freelist_cap*2*8);
719:         if (!nb) return;                      /* <-- block dropped */
720:         p->freelist=nb; p->freelist_cap*=2;
721:     }
722:     p->freelist[p->freelist_n++] = block;
723: }
```

## Why this is a bug
On realloc failure the block id is silently discarded while its pages are
already dead (the GC sweep / discard decided it was reclaimable): the block is
now permanently unreferenced — a_pool_block_alloc will never hand it out
again and the data file never shrinks, so every such failure permanently grows
the file by one block per dropped id. The caller (db_gc_internal's freelist
rebuild, db.c:276-279, which pushes every dead block) gets A_OK semantics —
there is no error return at all — so under the VA-cap memory pressure the chaos
harness creates, "reclaimed" space quietly leaks, and the measured block
budget (the DST budget collapse documented elsewhere) drifts. Contrast the same
file's loud discipline for load/flush failures.

## Reproduction / trigger
Force the freelist doubling realloc to fail while a GC pass sweeps a large dead
set: the dropped ids never return to circulation (visible as
alloc_top growth despite steady-state live size).

## Suggested fix
Return int (A_ERR_NOMEM) and have db_gc_internal's rebuild treat failure as
"skip recycling this pass" (leave the freelist as-is and bump alloc_top
honestly), or fall back to a malloc'd overflow list.
