# BUG-08: the checker's allocations are unchecked and its hmap puts are ignored — OOM corrupts the verification state silently
**Area:** sim/checker | **File:** src/sim/check.c:64 (arena), 272 (memo realloc), 581-583 (tick buffers), 28/677 (hmap_put), 80 (record realloc OK) | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
61: static ChkOpRec* arena_take(AChecker* c){
62:     ChkArena* a = c->arena;
63:     while (a->used == 512){
64:         if (!a->next) a->next = (ChkArena*)calloc(1,sizeof(ChkArena));
65:         a = a->next;
66:     }
67:     return &a->rec[a->used++];
68: }
...
270:     if (d->memo_n == d->memo_cap){
271:         d->memo_cap *= 2;
272:         d->memo = realloc(d->memo, d->memo_cap*sizeof *d->memo);
273:     }
...
581:     u64* keys = (u64*)malloc((c->n ? c->n : 1) * 8);
582:     ChkOpRec*** buckets = (ChkOpRec***)malloc((c->n ? c->n : 1) * sizeof(ChkOpRec**));
583:     int* bn = (int*)malloc((c->n ? c->n : 1) * sizeof(int));
...
28:     a_hmap_put(c->poss, poss_hash(k, v), 1);          /* rc ignored */
```

## Why this is a bug
- Line 64: `calloc` failure yields `a->next == NULL` and the `while` dereferences it on the next iteration → NULL-deref crash; or `arena_take` returns `&NULL->rec[...]` immediately — UB either way.
- Line 272: on realloc failure `d->memo` is overwritten with NULL and line 274 (`d->memo[d->memo_n]...`) writes through NULL — and the previously leaked block is lost.
- Lines 581-583: NULL `keys/buckets/bn` are dereferenced at 590-599.
- Lines 28 / 664 / 677: `a_hmap_put` failure silently drops a poss entry — the excusal data the checker relies on for bounded verification degrades with no `g_unverified` signal (the same "ignore put failure" family the resident agent flagged as BUG-U7 in db.c's GC).

## Reproduction / trigger
Any OOM inside a long soak (the 2 GB machine cap documented in the harness headers makes this reachable: sim_vals.c's F5/F6 notes measured OOM at the cap).

## Suggested fix
Check every allocation; on `a_hmap_put` failure increment `g_unverified` (the checker's own bounded-verification escape hatch) instead of continuing with incomplete excusal data.
