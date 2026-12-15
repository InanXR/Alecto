# BUG-9: Paired reallocs on OOM leave a dangling old pointer + leaked new block — the error path then double-frees
**Area:** query | **File:** src/query/exec.c:862-865, 1112-1115; src/query/parallel.c:357-360, 1011-1014 | **Severity:** medium (OOM-path double free / leak)

## Code
All four sites use the same pattern — two independent reallocs, checked
together, struct updated only on joint success:

exec.c join_build_row (inner-side materialization):
```c
862:         u64* nk = (u64*)realloc(j->ik, (size_t)nc * sizeof(u64));
863:         u64* nv = (u64*)realloc(j->iv, (size_t)nc * sizeof(u64));
864:         if (!nk || !nv){ j->rc = A_ERR_NOMEM; return 1; }
865:         j->ik = nk; j->iv = nv; j->cap = nc;
```
exec.c agg_row (group table):
```c
1112:         u64* ngk = (u64*)realloc(a->gk, (size_t)nc * sizeof(u64));
1113:         AggSt* nst = (AggSt*)realloc(a->gst, (size_t)nc * sizeof(AggSt));
1114:         if (!ngk || !nst){ a->rc = A_ERR_NOMEM; return 1; }
1115:         a->gk = ngk; a->gst = nst; a->cap = nc;
```
parallel.c pagg_row and pmerge_add repeat it verbatim (357-360, 1011-1014).

## Why this is a bug
If realloc #1 succeeds and realloc #2 fails, realloc #1 has **freed the
old block** and returned a new one — but the struct still holds the old
(dangling) pointer and the new block is lost. Every caller's cleanup
then runs `free(inner.ik); free(a->gk); free(sh->agg.gk); ...` (exec.c
1460-1462, 1558, 1584, parallel.c 1082-1084, 1350) on the stale
pointer: a **double free** (glibc abort / heap corruption) on top of
the leak. Under a memory-pressure deployment (the parallel executor's
per-shard tables and the 2^20-group hash aggregations are exactly the
large allocations that fail first), one failed grow takes the process
down in the cleanup rather than returning A_ERR_NOMEM cleanly.

## Reproduction / trigger
`malloc` failure injected at the second realloc of any GROUP BY with
more live groups than the current capacity (e.g. via a failed huge
allocation immediately before, or an LD_PRELOAD fault-injector on
realloc) — the first realloc succeeds (old block freed), the second
fails, `free(a->gk)` in the error path frees the already-freed block.

## Suggested fix
Grow one array at a time, updating the struct between the calls:
```c
u64* ngk = (u64*)realloc(a->gk, (size_t)nc * sizeof(u64));
if (!ngk){ a->rc = A_ERR_NOMEM; return 1; }
a->gk = ngk;
AggSt* nst = (AggSt*)realloc(a->gst, (size_t)nc * sizeof(AggSt));
if (!nst){ a->rc = A_ERR_NOMEM; return 1; }   /* a->gk already updated:
                                               * cleanup frees the NEW,
                                               * valid block exactly once */
a->gst = nst; a->cap = nc;
```
(same restructuring at all four sites).
