# BUG-26: sx_resolve truncates resolved args to 8 but keeps the full nargs — a source expression with nargs > 8 produces a plan cond whose CASE/FUNC ev() loop derefs NULL args
**Area:** query | **File:** src/query/plan.c:500-517 | **Severity:** low (latent crash on the resolve channel)

## Code
```c
500:         case SX_CASE:
501:             c->nargs = e->nargs;
502:             for (u32 i = 0; i < e->nargs && i < 8; i++){
503:                 rc = sx_resolve(e->args[i], r, &c->args[i]);
504:                 if (rc != A_OK){ sx_free(c); *out = NULL; return rc; }
505:             }
506:             return A_OK;
507:         case SX_FUNC:
...
512:             c->nargs = e->nargs;
513:             for (u32 i = 0; i < e->nargs && i < 8; i++){
514:                 rc = sx_resolve(e->args[i], r, &c->args[i]);
515:                 if (rc != A_OK){ sx_free(c); *out = NULL; return rc; }
516:             }
517:             return A_OK;
```
ev()'s consumer trusts nargs and indexes args[]:
```c
(exec.c:211)  case SX_CASE: {
212:              for (u32 i = 0; i + 1 < (u32)e->nargs; i += 2){
213:                  if (ev(e->args[i], k, v, j))      /* args[8+] is NULL */
...
216:              if (e->nargs & 1)
217:                  return ev(e->args[e->nargs - 1], k, v, j);
```
and `ev(NULL, ...)` dereferences `e->kind` (exec.c:147) → SIGSEGV.
sx_free has the same shape (plan.c:222: `i < e->nargs && i < 8` —
consistent, no double-free, but the freed copy claims nargs > the
resolved count).

## Why this is a bug
The copy writes `c->nargs = e->nargs` BEFORE the resolution loop
silently caps at 8. For any source SX_CASE/SX_FUNC with nargs > 8 the
plan-owned node advertises arguments it does not have. The shipped SQL
parser cannot produce it (p_case caps at 8 — sql.c:473/487; p_func_args
caps at 8 — sql.c:670), and the planner's aggregate paths re-derive
their own FUNC conds — but sx_resolve is the resolver for EVERY
hand-built or future-producer expression that reaches a_plan_build's
filters, HAVINGs, ORDER BYs and projections, and the mismatch turns a
shape-validation failure into a NULL dereference in the executor (and in
pev, parallel.c:248-253, same loop). Given the project's frozen-channel
doctrine (see the nq-42/43 fixes), "the parser doesn't build it" is
explicitly not the safety standard here.

## Reproduction / trigger
```c
ASqlExpr* c = calloc(1, sizeof *c); c->kind = SX_CASE; c->nargs = 9;
c->args[8] = <one expression>;            /* args[0..7] left NULL too, or
                                            * filled and the 9th present */
/* hand the containing WHERE through sx_resolve (any planner filter
 * path) and execute: ev iterates to args[8] == NULL -> SIGSEGV */
```

## Suggested fix
Fail loudly at the resolver instead of truncating:
```c
case SX_CASE:
    if (e->nargs > 8) return A_ERR_TOOBIG;      /* honest reject */
    c->nargs = e->nargs;
    ...
case SX_FUNC:
    if (e->nargs > 8) return A_ERR_TOOBIG;
    ...
```
(the same guard the emit-side validators already apply:
sx_case's `ncond > 4`, exec.c's `p->cond->nargs > A_EXEC_SORT_KEYS`,
etc.).
