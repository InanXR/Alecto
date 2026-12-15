# BUG-1: P_AGG_HASH emits a spurious (0, agg) row for a GROUP BY over an empty input
**Area:** query | **File:** src/query/exec.c:1710-1714 | **Severity:** high (wrong results)

## Code
```c
1708:             x->agg_total_val = agg_result(&a.total, a.agg_kind);
1709:             x->agg_total_rows = a.total.cnt;
1710:             if (a.n == 0){
1711:                 /* a bare aggregate over an empty input still yields the
1712:                  * single whole-table row (matching P_AGG) */
1713:                 fn(rctx, 0, agg_result(&a.total, a.agg_kind));
1714:             }
```
Compare the P_AGG path, which guards the same emission with "not grouped":
```c
1575:             if (!a.grouped && a.n == 0){
1576:                 /* a bare aggregate over an empty input still yields the
1577:                  * single whole-table row (0, agg over nothing) */
1578:                 fn(rctx, 0, agg_result(&a.total, a.agg_kind));
1579:             }
```
And the parallel executor, which also guards it:
```c
(parallel.c:1295)  if (!grouped && m.n == 0){ ... carry_emit(&c, 0, val); }
```

## Why this is a bug
P_AGG_HASH is only ever produced for a **grouped** aggregate (the planner
requires `n_group` in 2..4 — plan.c:1640 lowers `n_aggs == 1 && grouped &&
ng >= 2` to P_AGG_HASH, and the exec-side validation demands `nargs >= 3`,
i.e. `ng >= 2`). The `a.n == 0` bare-row emission therefore fires for a
**GROUP BY with zero groups** — exactly the case where SQL (and the 1-key
P_AGG path, and the parallel path) return **zero rows**. A
`SELECT COUNT(*) FROM t GROUP BY k1, k2` over an empty table returns one
row `(0, 0)` instead of nothing; with a permissive HAVING
(`HAVING COUNT(*) >= 0`) the spurious row survives to the client.
The comment "matching P_AGG" is false: P_AGG emits the bare row only when
`!a.grouped`.

## Reproduction / trigger (executed against the current tree)
Hand-built P_AGG_HASH over an empty P_SCAN_JIT (the planner's own payload
encoding, `nargs=3`, args = {"v","k","v"}, fn="count"):
```
P_AGG      (1-key GROUP BY, empty): rc=0 rows=0
P_AGG_HASH (2-key GROUP BY, empty): rc=0 rows=1   <-- SPURIOUS row (k=0, v=0)
parallel   (grouped P_AGG, empty):  rc=0 rows=0
VERDICT: BUG CONFIRMED — P_AGG_HASH emits 1 row(s) for an empty grouped
input where P_AGG and parallel emit 0
```
SQL-level trigger: `CREATE TABLE t (k int, v int); SELECT COUNT(*) FROM t
GROUP BY k, v;` → 1 row instead of 0. tests/test_qcorrect.c's mk_agg_hash
battery (s11) seeds data in every case, so the empty-input corner is
ungated.

## Suggested fix
Mirror the P_AGG guard — P_AGG_HASH is always grouped, so the bare-row
emission should not exist on this path at all:
```c
if (a.n == 0){
    fn(rctx, 0, agg_result(&a.total, a.agg_kind));   /* DELETE — grouped
                                                       * aggregates over
                                                       * empty input emit
                                                       * nothing */
}
```
(or, if a hand-built ungrouped P_AGG_HASH must keep the row, add a
`grouped` flag to GHAgG and gate on `!grouped`, exactly like P_AGG).
