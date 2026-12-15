# BUG-44: parallel.c — the `pev` clone of `ev` drops SOP_LIKE: parallel workers filter out ALL rows for LIKE predicates
**Area:** query | **File:** src/query/parallel.c:143-205 (pev) vs src/query/exec.c:181-190 (ev) | **Severity:** high

## Code
parallel.c `pev` (the documented "verbatim port" of exec.c's ev):
```c
163:         case SX_BINOP: {
164:             u64 a = pev(e->l, k, v, j);
165:             switch (e->op){
166:                 case SOP_AND: ...
170:                 if (e->op == SOP_IN){ ... return 0; }
177:             u64 b = pev(e->r, k, v, j);
178:             switch (e->op){
179:                 case SOP_EQ:  return a == b;
...
189:                 case SOP_MOD: return b ? a % b : 0;
190:                 default: return 0;
191:             }
```
exec.c `ev` (the original):
```c
181:             if (e->op == SOP_LIKE){
182:                 /* plan-owned pattern (SX_STR); optional escape in list[0] */
...
189:                 return like_glob(vb, 8, e->r->str, e->r->str_len, 0, 0, esc);
190:             }
```

## Why this is a bug
`pev` has no `SOP_LIKE` case: a LIKE conjunct falls to `default: return 0` — evaluating the pattern operand via `pev(e->r)` (an `SX_STR`, also `default → 0`) and then returning 0 unconditionally. Every row fails the predicate.

LIKE *does* reach the parallel path: the planner leaves literal-pattern LIKEs on the scan cond (`sx_resolve`, plan.c:466-486) or in P_FILTER conds; `shape_ok` (parallel.c:394, 407) loads them into `pre[]` unexamined; `should_parallel` accepts full `P_SCAN_JIT` scans (parallel.c:539). So `SELECT * FROM t WHERE v LIKE 'x%'` — a full scan with a LIKE — runs parallel, and when the expanded-JIT compile is not used (compile failure, no AVX2, >8 pre-exprs, or any of the `AJS_REJ_*` rejects; the fallback at parallel.c:1117-1135 is explicitly best-effort), the workers' `pev` chain evaluates every row to false and the query returns **zero rows** while the serial executor returns the matching set.

The file's parity contract ("cloned verbatim below", parallel.c:30) is violated for exactly the operator the clone forgot.

## Reproduction / trigger
Table with values whose 8-byte LE text starts with 'x'; workers > 1; `a_parallel_exec` on the plan for `WHERE v LIKE 'x%'`; force the pev path (e.g. `a_jit_xstat_reset`/disable AVX2 or a compile-rejecting conjunct) — 0 rows vs serial's matches.

## Suggested fix
Port the `SOP_LIKE` case from `ev` (the `like_glob` helper + `vb[8]` LE expansion + `list[0]` escape), or reject plans containing LIKE conjuncts in `shape_ok` (route them serial) until the clone is completed.
