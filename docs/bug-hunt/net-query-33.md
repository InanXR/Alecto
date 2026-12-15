# BUG-33: SQL parser — nested sub-statement `pend[]` blocks leak on subselect/CTE/view parse failures
**Area:** query | **File:** src/query/sql.c:385-404 (p_subselect), 1477-1490 (p_ctes), 1706-1719 (p_create view) | **Severity:** low

**STATUS: FIXED — v2.1.2 release wave: all three sub-parse failure paths (p_subselect, p_ctes, the CREATE VIEW body) free the nested pend[] registry (free_stmt per entry) before releasing the header — the failed-parse contract ("the caller gets no statement to free") holds again.**

## Code (p_subselect failure path; the other two sites are verbatim copies)
```c
385: static int p_subselect(Ps* ps, ASqlStmt** out){
386:     SHdr* h = (SHdr*)calloc(1, sizeof(SHdr) + sizeof(ASqlStmt));
...
392:     SHdr* save = ps->cur;
393:     ps->cur = h;
394:     int rc = p_select_core(ps, sub);
395:     ps->cur = save;
396:     if (rc){
397:         for (u32 i = 0; i < h->nex; i++) free(h->ex[i]);
398:         free(h->ex);
399:         free(h);
400:         return rc;
401:     }
```
Compare the *successful*-path teardown, `free_stmt` (1879-1892):
```c
1883:     for (u32 i = 0; i < s->n_ctes && i < 8; i++)
1884:         if (s->ctes[i].sub) free_stmt(s->ctes[i].sub);
1886:     for (u32 i = 0; i < h->npend && i < 8; i++)
1887:         if (h->pend[i]) free_stmt(h->pend[i]);
```

## Why this is a bug
`p_select_core` on the sub-statement may have registered nested EXISTS/IN-subquery bodies on the sub's header (`h->pend[]`, populated by the EXISTS path at sql.c:546-547 and the IN path at 854-855 — `ps->cur` is the sub's `h` during the core parse). The failure cleanup at 396-400 frees the expression registry and the header but never walks `h->pend[]` — each pending `ASqlStmt` block (SHdr + ASqlStmt + its own `ex[]` registry) leaks, along with everything it owns. The identical omission exists in `p_ctes` (1486-1490) and the CREATE VIEW body (1715-1719). Because a failed parse normally frees *everything* (file header: "On error the caller gets no statement to free (everything is released)"), this is a contract violation visible under any leak checker.

## Reproduction / trigger
```sql
WITH x AS (SELECT * FROM t WHERE EXISTS (SELECT 1 FROM u) AND bogus syntax here)
SELECT * FROM x;
```
The CTE body registers a pend for the EXISTS, then fails; the pend block leaks (ASan/LSan: `calloc(sizeof(SHdr)+sizeof(ASqlStmt))` definitely-lost).

## Suggested fix
In all three failure paths, mirror `free_stmt`'s pend walk before freeing the header:
```c
if (rc){
    for (u32 i = 0; i < h->npend && i < 8; i++) if (h->pend[i]) free_stmt(h->pend[i]);
    for (u32 i = 0; i < h->nex; i++) free(h->ex[i]);
    ...
```
(ideally factor a `hdr_free_unowned(h)` helper).
