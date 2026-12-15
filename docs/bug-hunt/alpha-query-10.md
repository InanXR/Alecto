# BUG-10: a_plan_explain switches on the RAW kind — EXPLAIN prints blank node lines for hint-carrying plans
**Area:** query | **File:** src/query/plan.c:1839, 1900-1902 | **Severity:** medium-low (wrong EXPLAIN output)

## Code
```c
1836: static void explain_rec(const APlan* p, Ex* x, u32 depth){
1837:     if (!p) return;
1838:     for (u32 i = 0; i < depth; i++) ex_printf(x, "  ");
1839:     switch (p->kind){          /* RAW kind — the hint bit 0x40 rides in it */
1840:         case P_SCAN_BTREE: ...
...
1900:     if (p->kind==P_SCAN_BTREE || p->kind==P_SCAN_JIT ||
1901:         p->kind==P_SCAN_VECTOR || p->kind==P_SCAN_FTS ||
1902:         p->kind==P_SCAN_TEMP){
1903:         if (p->cond) ex_printf(x, " cond=1");
1904:         if (p->n_rls) ex_printf(x, " rls=%u", p->n_rls);
1905:     }
```
exec.c's analyze_rec (a_plan_explain_analyze) masks correctly and even
documents the divergence in a comment (exec.c:1871-1873): "plan.c's
explain switches raw, so a hinted plan renders its true label here
where explain prints an empty one."

## Why this is a bug
`A_PLAN_HINT` (plan.h:56) is a flag bit above the kind, and plan.h:49-55
states the project law explicitly: "Every kind dispatch must mask it via
a_plan_kind()". For a plan with the hint bit set (parallel.c's
P_PARALLEL_HINT; test_sysviews.c:526 sets it on real plans), every
`case` in the switch fails, the node's label is skipped, and only the
indent + "\n" print — EXPLAIN emits a tree of blank lines, with no
`cond=`/`rls=` annotations either (1900-1902 also compare raw). The
serial executor had this exact defect and it was fixed (exec.c:1418,
"v2.1 fix: dispatch on the MASKED kind"); the planner-side renderer was
never updated, and the sibling analyze renderer was written correctly —
so EXPLAIN and EXPLAIN ANALYZE now disagree on the same plan.

## Reproduction / trigger
Build any plan, set `plan->kind |= A_PLAN_HINT` on a node (as
tests/test_sysviews.c:526 does), and call a_plan_explain: the node line
is empty where analyze_rec prints "P_SCAN_JIT(...)[rows=N]".

## Suggested fix
```c
APlanKind k = a_plan_kind(p);
switch (k){ ... }                    /* line 1839 */
if (k==P_SCAN_BTREE || k==P_SCAN_JIT || ... )   /* line 1900 */
```
(exactly the analyze_rec structure at exec.c:1878-1944).
