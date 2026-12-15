# BUG-36: a_qlang_free's 128-slot explicit stack silently drops subtrees — wide expressions leak
**Area:** sim/query | **File:** src/query/qlang.c:323-331 | **Severity:** low

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census took the real-code items — see the census table in the plan for each fix and gate.**

## Code
```c
322:     /* recursive free via explicit stack */
323:     AExpr* st[128]; int sp=0;
324:     if (q->where) st[sp++]=q->where;
325:     while (sp){
326:         AExpr* e = st[--sp];
327:         if (e->l && sp<127) st[sp++]=e->l;
328:         if (e->r && sp<127) st[sp++]=e->r;
329:         if (e->mid && sp<127) st[sp++]=e->mid;
330:         free(e);
331:     }
```

## Why this is a bug
When the stack saturates (sp reaches 127), the un-pushed child pointers are simply *not visited* — their subtrees are never freed, and the walk continues as if they didn't exist. A query within the 512-node arena (e.g. a right-leaning OR chain of ~250 nodes, or any bushy tree that leaves >127 pending nodes at once — easy with BETWEEN nodes carrying three children) leaks the dropped subtrees. The guard `sp<127` was presumably meant to prevent overflow of `st[]`, but the correct behavior is to not pop (or to grow a heap stack), not to silently orphan memory. Since a leaked tree also stays reachable-looking to no one, this is a pure leak — but per-query parses are the hot path of the SCAN op in cluster.c, so a workload of complex scans leaks steadily.

## Reproduction / trigger
Parse+free `SELECT * WHERE k BETWEEN 0 AND 1 OR k BETWEEN 2 AND 3 OR ...` with ~250 disjuncts (nexpr approaches the 512 cap; the pending-children count exceeds 127 during the walk). valgrind/leak-checker reports the orphaned nodes.

## Suggested fix
Check capacity *before* popping (a node with 3 children needs sp+3 ≤ 128 to expand — else defer), or grow the stack on the heap (`malloc`/`realloc`), or free the deepest first via an explicit depth counter with a heap fallback.
