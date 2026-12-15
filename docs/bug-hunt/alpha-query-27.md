# BUG-27: P_JOIN's inner-side drain publishes a benign early-stop as a query error — return code 1 (not an A_ERR_*) leaks to the caller
**Area:** query | **File:** src/query/exec.c:1459-1464 | **Severity:** low (bogus error code on the frozen channel)

## Code
```c
1459:             rc = ex_drain(x, p->kids[1], join_build_row, &inner);
1460:             if (x->rc){ free(inner.ik); free(inner.iv); return x->rc; }
1461:             if (rc != A_OK || inner.rc){
1462:                 free(inner.ik); free(inner.iv);
1463:                 return ex_err(x, inner.rc ? inner.rc : rc);
1464:             }
```

## Why this is a bug
The drain of the inner side uses `join_build_row` as its rowfn. Any
node BELOW it that stops the stream benignly (nonzero rowfn return
with `x->rc == 0` and `inner.rc == 0` — the documented early-stop
channel, e.g. P_LIMIT's `limit_row` returning 1 at exec.c:1381, or a
P_SCAN_TEMP draining a body whose own LIMIT fired) propagates `rc == 1`
up through the intervening `ex_drain_node` cases (every one of them
returns `x->rc ? x->rc : rc`, preserving the raw 1). Line 1461 then
treats the benign 1 as a failure and `ex_err(x, 1)` sets `x->rc = 1`:
the whole query fails with **return code 1**, which is not any A_ERR_*
value (the error enum spans -1..-10, alecto.h:62-73) — callers that
switch on error codes fall through their default, and diagnostics print
"error 1" with no meaning. The contrast is the sibling serial path:
`exec_run_c` deliberately flattens benign nonzero drains (`if (rc !=
A_OK) rc = A_OK;` — "a nonzero drain is an early stop", exec.c:1810),
so the JOIN materialization is the one drain consumer that converts
stops into pseudo-errors.

The planner never builds a P_LIMIT under a P_JOIN (LIMIT is added at
the root, plan.c:1780-1790), so this is reachable through hand-built
plans on the frozen a_exec_run channel — the channel nq-42/nq-43 were
filed against under exactly this doctrine.

## Reproduction / trigger
```c
APlan* inner_root = <P_LIMIT over P_SCAN_JIT>;   /* any stopping subtree */
APlan* j = P_JOIN_NL; j->kids[1] = inner_root; ...
a_exec_run(db, j, ...)  /* returns 1, rows half-emitted, x->rc == 1 */
```

## Suggested fix
Separate the stop channel from the error channel before publishing:
```c
if (inner.rc){ ... return ex_err(x, inner.rc); }
if (rc != A_OK){                       /* benign early stop: the partial
                                        * buffer IS the inner side (same
                                        * discipline as P_SCAN_TEMP at
                                        * exec.c:1631-1632) */
    /* keep the partial inner materialization and continue */
}
```
—or minimally, if partial inners are not acceptable, fail with a real
code: `return ex_err(x, A_ERR_BUSY);` instead of leaking the raw 1.
