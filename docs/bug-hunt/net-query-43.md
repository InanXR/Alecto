# BUG-43: exec.c P_FUSION — `AHybHit out[64]` with unclamped plan `top_k`: `a_hyb_rrf` writes up to top_k hits past the stack array
**Area:** query | **File:** src/query/exec.c:1567-1591 (writer bound: src/index/hybrid.c:126-136) | **Severity:** medium

## Code
```c
1567:         case P_FUSION: {
...
1582:                 AHybHit out[64];
1583:                 u32 nout = 0;
1584:                 rc = a_hyb_rrf(src, 2, 60, p->top_k, out, &nout);
```
hybrid.c `hyb_emit` (the callee's only bound):
```c
126:     u32 n = u->n < top_k ? u->n : top_k;      /* capped at top_k, NOT at 64 */
127:     for (u32 i = 0; i < n; i++){
128:         out[i].row_id = ...; out[i].fused = ...;
```

## Why this is a bug
The executor hands the plan-controlled `p->top_k` (any u32) to `a_hyb_rrf` while providing a 64-entry stack array. `hyb_emit` writes `min(u->n, top_k)` entries where `u->n` is bounded only by the two fusion sources (up to 64+64 = 128 candidates collected in `FusRun`). For a plan with `top_k > 64` the callee writes up to 128 × 16 bytes past `out[64]` — a straight stack buffer overflow of up to 1 KiB into `ex_drain_node`'s frame. The planner never emits P_FUSION ("the executor implements it for forward compatibility", exec.c/plan.h), but `a_exec_run` is a public API that accepts any hand-built `APlan` — the same channel the frozen header explicitly supports for P_FUSION — and nothing else validates `top_k` for this node kind.

## Reproduction / trigger
```c
APlan f = { .kind = P_FUSION, .top_k = 1000, ... };   /* kids: vector + fts scans */
a_exec_run(db, &f, 0, sink, ctx);                     /* hyb_emit writes 128 hits into out[64] */
```

## Suggested fix
Clamp at the call site — `u32 k = p->top_k > 64 ? 64 : p->top_k; a_hyb_rrf(src, 2, 60, k, out, &nout);` — or size `out` by `top_k` (heap-allocate when > 64), noting the sources themselves cap out at 128 candidates so `min(top_k, u->n)` is the real bound.
