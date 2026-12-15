# BUG-17: P_AGG/P_AGG_HASH fail the whole query when the (unrequested) grand total overflows — valid grouped queries rejected with A_ERR_RANGE
**Area:** query | **File:** src/query/exec.c:1562-1565 (P_AGG), 1698-1701 (P_AGG_HASH); parallel.c:1286-1292 | **Severity:** low-medium (valid queries rejected)

## Code
Every P_AGG/P_AGG_HASH fold accumulates a whole-input total regardless
of grouping, and publication is gated on it first:
```c
1020: typedef struct AggSt { u64 sum, cnt, min, max; int ovr; } AggSt;
...
1096:     agg_fold(&a->total, a->agg_kind, x);      /* EVERY row, grouped or not */
...
1561:             /* BUG-Q2: a wrapped SUM/AVG fails loudly before publication */
1562:             if (agg_overflow(&a.total)){
1563:                 free(a.slots); free(a.gk); free(a.gst);
1564:                 return ex_err(x, A_ERR_RANGE);
1565:             }
```
The same structure exists in P_AGG_HASH (1698-1701) and in the parallel
reduce (parallel.c:1267-1292: tot is merged across all shards and
checked before the per-group loop).

## Why this is a bug
The BUG-Q2 fix made SUM/AVG overflow loud — right for the bare
aggregate. But for a **GROUP BY** query nobody asked for the grand
total; every per-group SUM can be perfectly representable while the
sum-of-all-input wraps u64 (the flagship ledger case: per-account
balances fit, the universe total does not). The query then dies with
A_ERR_RANGE (pgwire maps it to 22003) even though every value it would
have published is valid. PostgreSQL computes per-group sums only and
answers these queries. All three engines behave identically, so the
serial==parallel differential cannot catch it — the defect is in the
shared publication gate.

## Reproduction / trigger
Seed rows whose values sum past 2^64 across ≥2 distinct group keys,
with each group's sum small:
```sql
SELECT SUM(v) FROM ledger GROUP BY account;   -- A_ERR_RANGE
-- while
SELECT SUM(v) FROM ledger WHERE account = x;  -- answers fine per group
```

## Suggested fix
Gate on the aggregates that will actually be published: for `grouped`
plans check only the per-group `ovr` flags and skip the `total` check
(the total is still needed for the root's agg_val/agg_n wire fields —
for those, an overflowing total on a grouped query can be reported as
the documented wrap or nulled, but must not fail the query):
```c
if (a.grouped ? 0 : agg_overflow(&a.total)) return ex_err(x, A_ERR_RANGE);
```
plus the analogous change in P_AGG_HASH and parallel's reduce (drop the
`tot.ovr` check when `grouped`, keep the per-group loop).
