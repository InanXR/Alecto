# BUG-39: JIT expanded emitter — unary minus (`SOP_SUB`) double-frees the operand location, underflowing the register pool
**Area:** query | **File:** src/query/jit.c:1894-1905 | **Severity:** medium

## Code
```c
1894:             if (e->op == SOP_SUB){                 /* 0 - a */
1895:                 if (a.kind == SL_CONST){
1896:                     out->kind = SL_CONST; out->cval = (u64)0 - a.cval; return 0;
1897:                 }
1898:                 sx_mov_r_loc(em, 0, a);   /* value into scratch first */
1899:                 sx_free(x, a);             /* prefix: free before reserving d */
1900:                 SxLoc d;
1901:                 if (sx_reserve(x, &d)){ g_xstat[AJS_REJ_NOREG]++; return -1; }
1902:                 neg_r(em, 0);
1903:                 sx_mov_loc_r(em, d, 0);
1904:                 sx_free(x, a);             /* <-- SECOND free of the same loc */
1905:                 *out = d;
```
Pool helpers (1296-1304):
```c
1296: static int sx_reserve(Sx* x, SxLoc* l){
1297:     if (x->nr < 4){ l->kind = SL_REG; l->r = (u8)pool_x[x->nr++]; return 0; }
...
1301: static void sx_free(Sx* x, SxLoc l){
1302:     if (l.kind == SL_REG) x->nr--;
1303:     else if (l.kind == SL_SLOT) x->ns--;
1304: }
```

## Why this is a bug
`a` is released at 1899 and released **again** at 1904. `sx_free` is a raw counter decrement with no double-free guard, so the SOP_SUB path decrements the register/spill stack twice for one location:

- `x->nr` underflows (−1, −2 …). The next `sx_reserve` reads `pool_x[x->nr]` with a negative index — an out-of-bounds read of the static `pool_x[4]` array (fetching adjacent rodata as a "register number" and baking it into VEX/REX bytes of the kernel) — and further underflows push `ns` negative, so subsequent spill slots alias live values.
- For a spill-slot operand, `x->ns` underflows the same way.

Every expression containing a unary minus on a non-constant (`WHERE -v = 5`, `-k % 2 = 1` — legal per sql.c:56-57 "Negative literals stay symbolic: -5 parses as SX_UNOP(SOP_SUB, SX_NUM)") corrupts the pool bookkeeping from that node upward: wrong registers, spilled-value aliasing, or an emitted kernel that reads arbitrary r8-r11-adjacent encodings. The parallel executor's pre-filter compiles through this exact path (`a_jit_compile_sql`, parallel.c:1130-1134), so `-x` conds reach it in production.

## Reproduction / trigger
`a_jit_compile_sql(jit, cond(-v) = 5, band, NULL, NULL, AJIT_AUTO, &jf)` — after the sub-emission, `x->nr` is one lower than the invariant; a following sibling subtree reuses a live register (or reads pool_x[-1]) and the kernel mis-evaluates. Visible immediately as a `test_jit_expand` differential divergence for any query with `-col`.

## Suggested fix
Delete line 1904 (the correct pattern is the `SOP_NOT` branch directly above, 1883-1892, which frees exactly once).
