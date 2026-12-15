# BUG-30: vconst_reserve recurses into e->r for EX_NEG — a NULL-deref one guard away from the vec planner
**Area:** query | **File:** src/query/jit.c:521-527 | **Severity:** low (armed latent crash; dead branch with a live dereference)

## Code
```c
514:         case EX_BETWEEN: {
515:             int n1 = vconst_reserve(v, next, e->l);
516:             if (n1 < 0) return -1;
517:             n1 = vconst_reserve(v, n1, e->mid);
518:             if (n1 < 0) return -1;
519:             return vconst_reserve(v, n1, e->r);
520:         }
521:         case EX_BIN:
522:         case EX_NEG: {
523:             int n1 = vconst_reserve(v, next, e->l);
524:             if (n1 < 0) return -1;
525:             return vconst_reserve(v, n1, e->r);   /* EX_NEG->r is NULL */
526:         }
527:     }
528:     return next;
```
`AExpr` has `l, r, mid` (qlang.h:23); the EX_NEG producer sets only
`e->l` (qlang.c:142-148: `e->type=EX_NEG; ... else e->l = in;`).

## Why this is a bug
For an EX_NEG node the tail call at 525 passes `e->r == NULL` into
`vconst_reserve`, whose first action is `switch (e->type)` — a NULL
dereference in the compiler. Today the vec planner's gate saves it:
`expr_vec_ok` rejects EX_NEG (`case EX_NEG: return 0;`, jit.c:442), so
no EX_NEG reaches `plan->vec[]` and the case is dead — but the case
exists and is armed: the switch listing `EX_NEG` alongside `EX_BIN`
is an invitation that the next feature (negation in vectorized
predicates is an obvious want) or any refactor of expr_vec_ok will
accept, and the prologue pass then segfaults the compile thread (the
parallel coordinator compiles pre-filters on the caller thread,
parallel.c:1199-1203). The BETWEEN case shows the correct discipline:
each sub-operand is null-checked by construction of the node type;
EX_BIN's `e->r` is always non-NULL, EX_NEG's never is — the two kinds
must not share a branch that dereferences `r`.

## Reproduction / trigger
Change `expr_vec_ok`'s `case EX_NEG: return 0;` to `return 1` (one
line) and compile any `WHERE -k ...` query on an AVX2 host —
vconst_reserve(NULL) in the prologue pass. No current input can do it;
every future one that admits negation will.

## Suggested fix
```c
        case EX_NEG:
            return vcond_reserve(v, next, e->l);     /* no r to walk */
        case EX_BIN: {
            int n1 = vconst_reserve(v, next, e->l);
            if (n1 < 0) return -1;
            return vconst_reserve(v, n1, e->r);
        }
```
(or drop the EX_NEG arm entirely with a comment pointing at
expr_vec_ok's reject, so the dead branch can't be reached "safely"
while dereferencing NULL).
