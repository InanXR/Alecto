# BUG-25: P_FILTER / P_PROJECT / P_SORT / P_WINDOW silently evaluate join-tag columns to 0 — the "rejected, not mis-evaluated" law is enforced only in the aggregate paths
**Area:** query | **File:** src/query/exec.c:1437-1452, 1587-1594, 1642-1659 vs plan.h:128-129 | **Severity:** medium-low (frozen-channel mis-evaluation)

## Code
The header's own law (plan.h:127-129):
```
 * Join carry rule: ... References to columns not carried by the
 * composite are rejected (A_ERR_TOOBIG) rather than mis-evaluated.
```
The nq-42 fix enforced it for aggregates — exec.c carries the full
tag-validation machinery for P_AGG/P_AGG_HASH:
```c
1170: static int agg_tag_side(const char* col, const APlan* join){
...
1177:     if (!join) return -1;      /* the four-way vocabulary exists only
1178:                                  * inside join contexts (plan.c:124-125) */
...
1195: static int agg_expr_carried(const ASqlExpr* e, const APlan* join){
```
but the four other row-consuming nodes do no tag validation at all and
evaluate through ev()/pev with `j == NULL`, where every join-tag column
folds to 0:
```c
(exec.c:830)  static int filter_row(void* c, u64 k, u64 v){
831:              FWrap* w = (FWrap*)c;
832:              if (!ev(w->cond, k, v, NULL)) return 0;      /* "1v"/"0k" -> 0 */
...
843:          static int project_row(void* c, u64 k, u64 v){
844:              u64 nk = ev(w->e0, k, v, NULL);             /* join tags -> 0 */
...
982:          r->key[q] = ev(s->order->args[q], k, v, NULL);   /* P_SORT keys */
...
1256:          u64 part = w->pe ? ev(w->pe, k, v, NULL) : 0;   /* P_WINDOW spec */
```
(ev's col handler, exec.c:153-157: `if (e->col[0]=='0' && j)` — j is
NULL in all these paths, so "0k"/"1v" fall to `return 0`.)

## Why this is a bug
The planner emits only "k"/"v" in these positions, so SQL-driven plans
are safe today — but a_exec_run is the documented frozen channel for
hand-built plans (the same channel nq-42 and nq-43 hardened, with exactly
this justification: "the planner itself never emits these shapes ...
but a_exec_run is the frozen public channel and must honor the header's
own carry law"). A hand-built P_FILTER whose cond references "1v" over
a non-join input (or a P_PROJECT computing (k, "1v"), or a P_SORT
ordered by "0v") silently evaluates those references as the constant 0
— filtering nothing, projecting zeros, sorting as constant — instead of
failing with A_ERR_CORRUPT the way the P_AGG path now does. The
differential gates cannot see it because both engines mis-evaluate
identically.

## Reproduction / trigger
```c
/* a P_FILTER above a plain P_SCAN_JIT with cond "1v > 0": */
plan builds, a_exec_run returns A_OK with ALL rows (ev("1v")==0, 0>0
false — or, for cond "1v == 0", ALL rows); the header says the shape
should be rejected.
```

## Suggested fix
Extend the nq-42 vocabulary check to the other row-consuming nodes at
drain time: walk `p->cond` for P_FILTER/P_SORT/P_WINDOW (and the
project pair for P_PROJECT); any SX_COL leaf with a two-char "0x"/"1x"
tag when `agg_join_below(p) == NULL` → `return ex_err(x,
A_ERR_CORRUPT)`. `agg_expr_carried` (exec.c:1195-1206) is already the
right walker — it only needs the join parameter and a call site per
case.
