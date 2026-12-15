# BUG-17: sv_trk_compact's root_add-failure path and sv_trk_build's fail paths leak rooted/pinned/allocated blocks for the node's lifetime
**Area:** sim/sim_vals | **File:** src/sim/sim_vals.c:1146-1166 (compact failure), 1017-1027 (build failure) | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
`sv_trk_compact` re-points the slot map to the new block, then bails without unwinding:
```c
1131:         t->phys[page][hit] = (u16)s;      /* slot map already re-pointed  */
...
1150:     if (a_gc_root_add(db, nb, 1) != A_OK){
1151:         w->trk[id].built = 0;      /* slot map re-pointed into nb: drop  */
1152:         return A_OK;
1153:     }
```
so `a_gc_root_del(db, old)` (1161) and `a_pool_discard(pool, old, 1)` (1163) never run for the OLD block. `sv_trk_build`'s error exits leak the just-allocated page:
```c
1019:         APage* pg = a_pool_alloc(pool, &blk);
1020:         if (!pg || a_vpage_init(pool, blk) != A_OK){
1021:             if (pg) a_pool_unpin(pool, pg);
1022:             goto fail;
1023:         }
1024:         if (a_gc_root_add(db, blk, 1) != A_OK){
1025:             a_pool_unpin(pool, pg);      /* unrooted: dies at next sweep */
1026:             goto fail;
1027:         }
...
1054: fail:
1055:     for (u32 p = 0; p < SV_NVPG; p++){
1056:         if (t.blocks[p]){
1057:             a_gc_root_del(db, t.blocks[p]);
1058:             a_pool_unpin(pool, t.pin[p]);
1059:             a_pool_discard(pool, t.blocks[p], 1);
1060:         }
1061:     }
```

## Why this is a bug
1. Compact path: when `a_gc_root_add` fails after the copy-forward succeeded, the old block keeps its GC root **and** its lifetime pin forever (they are only removed in the success branch at 1161-1162). The new block is unrooted and dies at the next sweep, `built=0` forces a rebuild that allocates three fresh pages — but the leaked root+pin of the old block stay registered until node death. Repeated failures (OOM windows under the 2 GB cap) permanently drain the db's extra-root registry and the pool's pin budget for that node — later legitimate `a_gc_root_add` calls in the settle's stage-2 root re-drive (line 2327) can then fail, silently excluding live var blocks from the sweep.
2. Build path: the page that failed `a_vpage_init`/`a_gc_root_add` had `t.blocks[p]` not yet assigned (assigned only at 1028), so the fail loop's `if (t.blocks[p])` skips it — the block was allocated from the pool and only *unpinned*, never `a_pool_discard`ed: it is removed from the freelist forever (file grows) while the workload believes it was cleaned up.

## Reproduction / trigger
Force `a_gc_root_add` failure (root registry cap) or `a_vpage_init` failure on a rebuilt node during a crash-recovery cycle; inspect the node's root list/pin count after repeated cycles.

## Suggested fix
On the compact root_add failure, unwind symmetrically: keep the OLD block as the live one is impossible (slot map already moved) — instead root-del+unpin+discard the old block there too (or revert the phys map before bailing). In build, track the in-flight `blk` and discard it in the fail loop.
