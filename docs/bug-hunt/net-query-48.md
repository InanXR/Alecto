# BUG-48: interp.c — `a_interp_run` early-stop via row_fn discards the computed aggregate state
**Area:** query | **File:** src/query/interp.c:30-45 | **Severity:** low

## Code
```c
30: void a_interp_run(const AQuery* q, const u64* keys, const u64* vals, u64 n, AQOut* out,
31:                   int (*row_fn)(void* ctx, u64 k, u64 v), void* row_ctx){
32:     a_qout_init(out);
33:     u64 acc[8] = {0};
34:     for (u64 i=0;i<n;i++){
35:         if (q->where && !a_interp_eval(q->where, keys[i], vals[i]))
36:             continue;
37:         u64 k = keys[i], v = vals[i];
38:         out->nmatch++;
39:         if (row_fn && row_fn(row_ctx, k, v)!=0) return;   /* <-- aggregates lost */
40:         for (u8 a=0;a<q->aggs_n;a++){
...
45:     for (u8 a=0;a<q->aggs_n;a++) out->agg[a] = acc[a];
```

## Why this is a bug
`row_fn` is the early-stop channel (used for limit enforcement / star capture by the callers that share this reference interpreter). When it returns nonzero at row i, the function returns immediately at line 39, skipping both the fold for row i *and* the final `out->agg[] = acc[]` store at line 45. The caller's `AQOut` keeps `agg[]` all-zero even though up to i−1 rows were aggregated and `nmatch` (incremented at 38) is nonzero — an internally inconsistent output: `nmatch = 500, agg[SUM] = 0`. Every other engine path (exec.c's `exec_run_c` 1625-1631, the JIT epilogues) always publishes the totals; the reference interpreter silently zeroes them exactly when a limit fires.

## Reproduction / trigger
`AQuery{aggs:[SUM], star:0}` + a `row_fn` that returns 1 after 100 rows over 1000 matching rows → `out->nmatch == 100`, `out->agg[0] == 0` (should be the partial sum of the first 100).

## Suggested fix
On early stop, still publish:
```c
if (row_fn && row_fn(row_ctx, k, v)!=0){
    for (u8 a=0;a<q->aggs_n;a++) out->agg[a] = acc[a];
    return;
}
```
(or document `agg[]` as valid only on full completion — but `nmatch` is already published, so the asymmetry reads as an oversight).
