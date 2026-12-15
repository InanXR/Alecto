# BUG-32: a failed a_qlang_parse leaves q->where dangling into the freed arena — a_qlang_free(q) afterwards double-frees
**Area:** sim/query | **File:** src/query/qlang.c:289-293 (dangling assignment), 312-315 (arena free), 318-333 (re-free) | **Severity:** medium

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census took the real-code items — see the census table in the plan for each fix and gate.**

## Code
The WHERE tree is published into `q` as soon as it parses:
```c
289:     if (ps->lx.tk==T_IDENT && is_kw(&ps->lx,"WHERE")){
290:         lex_next(&ps->lx);
291:         AExpr* w;
292:         if (parse_expr(ps, &w)!=0) goto fail;
293:         q->where = w;
294:     }
```
but any later failure frees the whole arena while `q->where` still points into it:
```c
309:     if (ps->lx.tk!=T_EOF){ snprintf(errbuf,errlen,"unexpected trailing tokens"); goto fail; }
...
312: fail:
313:     for (int i=0;i<ps->nexpr;i++) free(ps->exprs[i]);
314:     free(ps);
315:     return -1;
```
and the public free walks exactly that pointer:
```c
318: void a_qlang_free(AQuery* q){
323:     AExpr* st[128]; int sp=0;
324:     if (q->where) st[sp++]=q->where;
325:     while (sp){
326:         AExpr* e = st[--sp];
...
330:         free(e);
```

## Why this is a bug
`SELECT * WHERE k = 1 LIMIT x` parses WHERE fine, then fails at LIMIT; the fail path frees every arena node (313) and returns -1 — with `q->where` still set. The header contract ("returns 0 and fills *q, or returns error") does not say *q is zeroed on error, and `a_qlang_parse` only memsets q at entry (line 269), before the failure. A caller that follows the natural cleanup discipline — free the query on parse error, e.g. the shared `goto out` pattern — calls `a_qlang_free(&q)` and double-frees every node of the WHERE tree (313 then 330). Nothing in qlang.h documents "do not free on failure"; cluster.c:879-894 only calls free on the success path *today*, so the trap is armed for the next caller (and for any refactor that moves the free).

## Reproduction / trigger
```c
AQuery q; char err[128];
if (a_qlang_parse("SELECT * WHERE k = 1 LIMIT x", &q, err, sizeof err) != 0)
    a_qlang_free(&q);      /* double free: every arena node freed twice */
```
glibc aborts with double-free detected.

## Suggested fix
On the fail path, clear the published pointers before freeing the arena: `q->where = NULL;` at 312 (or don't assign into q until the whole parse succeeds — parse into a local and publish at line 310).
