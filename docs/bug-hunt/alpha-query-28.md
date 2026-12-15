# BUG-28: ex_drain's NULL-plan guard returns a RAW A_ERR_IO that exec_run_c flattens to silent success — the v2.1 "corruption tail" fix is incomplete one layer up
**Area:** query | **File:** src/query/exec.c:524-526 vs 1785-1789, 1808-1810 | **Severity:** medium-low (malformed plans silently succeed with zero rows)

## Code
The v2.1 fix (its own comment):
```c
1785:     /* v2.1 fix: route through ex_err — the raw return never set x->rc,
1786:      * so a_exec_run's early-stop flattening ("a nonzero drain is an
1787:      * early stop") converted genuine corruption into silent success
1788:      * with zero rows. */
1789:     return ex_err(x, A_ERR_CORRUPT);
```
The flattener it protects against:
```c
1808:     int rc = ex_drain(&x, plan, emit_row, &x);
1809:     if (x.rc){ rc = x.rc; goto out; }
1810:     if (rc != A_OK) rc = A_OK;      /* a nonzero drain is an early stop */
```
But the drain entry guard still returns the RAW code without ex_err:
```c
524: static int ex_drain(ExCtx* x, const APlan* p, RowFn fn, void* rctx){
525:     if (!p || !fn) return A_ERR_IO;
526:     if (!x->census) return ex_drain_node(x, p, fn, rctx);
```
And a NULL kid reaches exactly this guard from every node case that
drains `p->kids[0]`/`p->kids[1]` without a prior NULL check — e.g.:
```c
1437:         case P_FILTER: {
1438:             if (!p->cond) return ex_drain(x, p->kids[0], fn, rctx);
1440:             rc = ex_drain(x, p->kids[0], filter_row, &w);   /* kids[0] may be NULL */
...
1595:             rc = ex_drain(x, p->kids[0], sort_row, &s);    /* P_SORT */
...
1657:             rc = ex_drain(x, p->kids[0], win_row, &w);     /* P_WINDOW */
```
(P_SCAN_TEMP and P_AGG/P_AGG_HASH check `!p->kids[0]`/cond shapes
first; P_FILTER/P_SORT/P_WINDOW/P_PROJECT/P_AGG's drain and both P_JOIN
kids do not.)

## Why this is a bug
`ex_drain(NULL-kid, ...)` → A_ERR_IO with `x->rc` UNSET → the parent
case returns `x->rc ? x->rc : rc` = A_ERR_IO raw → it propagates to
`exec_run_c`'s `if (rc != A_OK) rc = A_OK;` → **the query returns
A_OK with zero rows**. This is precisely the "genuine corruption
converted into silent success with zero rows" the 1785-1789 fix
documents as closed — but that fix only armed the switch's fall-through
default. A malformed plan (NULL kid under a P_FILTER/P_SORT/P_WINDOW/
P_PROJECT/P_AGG/P_JOIN) bypasses the switch default via the entry
guard and reproduces the pre-fix behavior exactly. Hand-built plans on
the frozen a_exec_run channel (the nq-42/43 doctrine) hit it; a caller
that built a projection over a freed kid would see a clean "no rows"
instead of A_ERR_CORRUPT.

## Reproduction / trigger
```c
APlan* f = pl_new(P_FILTER);
f->cond = <any resolved predicate>;
/* f->kids[0] left NULL (calloc) */
a_exec_run(db, f, 0, sink, ctx);   /* returns A_OK, zero rows —
                                      * should be A_ERR_CORRUPT */
```

## Suggested fix
```c
static int ex_drain(ExCtx* x, const APlan* p, RowFn fn, void* rctx){
    if (!p || !fn) return ex_err(x, A_ERR_CORRUPT);   /* sets x->rc:
                                                       * never flattened */
    ...
```
(ex_err on a valid ctx is safe here; x is never NULL at these call
sites).
