# BUG-R4: LIKE evaluator NULL-derefs on plan expressions without list; exponential backtracking on %
**Area:** query/exec | **File:** src/query/exec.c:181-189, 118-144 | **Severity:** medium

**STATUS: CLOSED — FALSE POSITIVE — v2.1.2 release wave: ASqlExpr.list is an INLINE array (sql.h: struct { char* name; u32 n; } list[16]) — the claimed NULL-deref cannot occur, and the escape lookup is guarded (e->list[0].name && ...); the % backtracking is bounded by the 8-byte k/v subject by construction. The compiled-LIKE 32-byte pattern cap and the sx_like refusal law (wave 5A) bound the other LIKE path.**

## Code
```c
if (e->op == SOP_LIKE){
    if (!e->r || e->r->kind != SX_STR || !e->r->str) return 0;  // checks e->r
    u64 x = ev(e->l, k, v, j);
    ...
    char esc = (e->list[0].name && e->list[0].name[0])           // ← e->list NOT checked
              ? e->list[0].name[0] : 0;
```

## Why this is a bug — two issues

### Issue A: NULL pointer dereference
The code validates `e->r` (the pattern operand) but does NOT validate `e->list` before accessing `e->list[0].name`. If any planner path produces a `SOP_LIKE` expression with `list == NULL`, the evaluator crashes with SIGSEGV. The planner presumably always sets `list`, but the evaluator is a public API surface — the JIT, the parallel executor's cloned `pev`, and the interpreter all call it. Any code path that constructs a LIKE expression differently (or the net-query agent's finding #44: the parallel `pev` clone omits SOP_LIKE — what happens to `list` in that clone?) risks the NULL deref.

### Issue B: Exponential backtracking on `%` wildcards
The `like_glob` function uses naive backtracking for `%`:
```c
for (u32 t = vi; t <= vlen; t++)
    if (like_glob(v, vlen, p, plen, pi, t, esc)) return 1;
```
For a pattern with k `%` wildcards against an n-byte value, the worst case is O(n^k). In the u64 data model, n=8, so 8^k. A pattern with 10 `%`s (e.g., `%a%a%a%a%a%a%a%a%a%a`) triggers 8^10 ≈ 1 billion recursive calls before returning false. Each call is cheap but 1 billion calls is ~seconds. If this pattern is applied in a scan over millions of rows, the query takes hours.

## Suggested fix
- (A): `if (!e->list) esc = 0; else ...` — one line.
- (B): Replace backtracking with a two-pointer or dynamic programming approach (O(n×k) instead of O(n^k)), or at minimum add a recursion depth bound.
