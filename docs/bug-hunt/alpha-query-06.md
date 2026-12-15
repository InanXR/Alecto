# BUG-6: exec.c's P_JOIN case reads the RAW plan kind — the parallel-hint bit turns a working P_JOIN_NL/P_JOIN_SEMI into A_ERR_CORRUPT
**Area:** query | **File:** src/query/exec.c:1466-1467 | **Severity:** medium

## Code
The outer dispatch was fixed to mask the hint (exec.c:1418-1420, "v2.1
fix: dispatch on the MASKED kind"), and the file's own join-below helper
masks too (exec.c:1156-1160) — but the P_JOIN case's internal branch
tests still compare the raw `p->kind`:
```c
1420:     switch (a_plan_kind(p)){
...
1453:         case P_JOIN_NL:
1454:         case P_JOIN_HASH:
1455:         case P_JOIN_SEMI: {
...
1466:             if (p->kind == P_JOIN_NL ||
1467:                 (p->kind == P_JOIN_SEMI && !cond_hashable_exec(p->cond))){
1468:                 if (!p->cond){ free(inner.ik); free(inner.iv);
1469:                 return ex_err(x, A_ERR_CORRUPT); }
```
plan.h:49-59 documents the law this violates: "Every kind dispatch must
mask it via a_plan_kind(): unmasked switches either rejected hinted plans
... or fell through to the corruption tail".

## Why this is a bug
A plan carrying `A_PLAN_HINT` (0x40) on a join node — a first-class
contract; tests/test_sysviews.c:526 sets exactly this bit, and
parallel.c's `should_parallel` reads it at line 606 — falls through the
NL test at 1466 into the **hash-join** branch. For a non-hashable cond
(arithmetic equi-join like `(0k + 1) == 1k`), the hash branch's shape
check (1481-1483) then rejects the legal plan with **A_ERR_CORRUPT**
instead of running the nested loop. A hinted P_JOIN_SEMI with a
non-hashable cond takes the same wrong branch.

## Reproduction / trigger (executed against the current tree)
Same hand-built plan twice, differing only in the hint bit:
```
unhinted P_JOIN_NL: rc=0 rows=3
hinted   P_JOIN_NL: rc=-3 rows=0      (A_ERR_CORRUPT)
VERDICT: BUG CONFIRMED — the hint bit flips a working plan into
A_ERR_CORRUPT (raw-kind test at exec.c:1466)
```

## Suggested fix
Use the masked kind for the branch tests, as everywhere else in the case:
```c
APlanKind k = a_plan_kind(p);
if (k == P_JOIN_NL ||
    (k == P_JOIN_SEMI && !cond_hashable_exec(p->cond))){
```
