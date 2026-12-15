# BUG-20: sx_emit's COALESCE fold claims "bit-identical to ev()" — ev() returns 0 for SX_FUNC, so the expanded JIT and the interpreter DISAGREE on COALESCE
**Area:** query | **File:** src/query/jit.c:1205-1209, 1926-1932 vs src/query/exec.c:146-223 | **Severity:** low (latent differential; comment misdocuments the parity law)

## Code
The expanded JIT's fold and its parity claim:
```c
(jit.c:1205)  * COALESCE folds to its first operand: (k,v) rows carry no NULLs, the
 * frozen semantics (exec.c ev: SOP_IS_NOT_NULL -> 1) make every
 * IS-NOT-NULL test true, so COALESCE(a,b,...) == a; the fold is the
 * exact same value ev() would produce. SX_FUNC otherwise evaluates to 0
 * and SX_STR/PARAM/VARIANT to 0 — bit-identical to ev().
...
(jit.c:1926)        case SX_FUNC:
1927:            if (e->col && e->nargs >= 1 &&
1928:                e->col[0]=='c' && strcmp(e->col, "coalesce") == 0){
1929:                g_xstat[AJS_COALESCE]++;
1930:                return sx_emit(x, e->args[0], out);
1931:            }
1932:            out->kind = SL_CONST; out->cval = 0; return 0;   /* ev parity */
```
ev()'s actual behavior — SX_FUNC is NOT a case; it falls to the
default:
```c
(exec.c:146)  static u64 ev(const ASqlExpr* e, u64 k, u64 v, const JR* j){
                  switch (e->kind){
                      case SX_NUM: ... case SX_BINOP: ... case SX_CASE: ...
                      default:
220:                      return 0;   /* plan encodings are handled structurally */
                  }
```
Same in the pev clone (parallel.c:182-258, `default: return 0`).

## Why this is a bug
For a COALESCE node, ev()/pev() produce **0** and the expanded JIT
produces **args[0]** — the "bit-identical to ev()" justification is
factually wrong (the semantic argument "IS-NOT-NULL is always true so
COALESCE == a" describes what ev *should* do, not what it does).
Today the planner rejects any non-aggregate SX_FUNC inside a plan
expression (plan.c:509: `if (!e->col || !agg_name(e->col)) return
A_ERR_TOOBIG`), so COALESCE cannot reach a plan cond and the two
evaluators never race on it. But the moment that changes — or the
moment someone hand-builds a pre[] cond through the frozen
a_jit_compile_sql channel, which parallel.c already drives — the
compiled pre-filter and the pev fallback answer differently for the
same query, the exact drift class the clones' header comment forbids
("Any edit to exec.c's semantics must be mirrored here — the
differential gate catches drift", parallel.c:134-137).

## Reproduction / trigger
`a_jit_compile_sql(jit, COALESCE(v, 0) > 0, ...)` → kernel evaluates
`v > 0`; the same expression through ev() (had the planner accepted
it) evaluates `0 > 0`. The parallel pre[] path takes the kernel when
compilation succeeds and pev when it fails — the two disagree on the
same predicate.

## Suggested fix
Pick one semantics and make all three agree, and fix the comment:
- either add a SX_FUNC/COALESCE case to ev()/pev returning args[0]
  (matching the JIT and the no-NULL reasoning), or
- drop the COALESCE fold in sx_emit (`return 0` like every other
  SX_FUNC) until ev() implements it.
The comment at jit.c:1205-1209 must stop claiming ev-parity it doesn't
have.
