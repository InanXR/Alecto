# BUG-Q1: AVG aggregate returns SUM, not the average — no division anywhere
**Area:** query/exec | **File:** src/query/exec.c:1021,1031 | **Severity:** high (wrong results)

## Code
```c
static void agg_fold(AggSt* st, u8 kind, u64 x){
    st->cnt++;
    switch (kind){
        case AGG_SUM:
        case AGG_AVG:  st->sum += x; break;   // AVG folds into sum — correct
        ...
    }
}

static u64 agg_result(const AggSt* st, u8 kind){
    switch (kind){
        case AGG_SUM:
        case AGG_AVG:  return st->sum;       // ← AVG returns SUM, no division!
        ...
    }
}
```

## Why this is a bug
`AGG_AVG` accumulates into `sum` (correct — you need the sum to compute the average). But `agg_result` returns `st->sum` for both SUM and AVG. The count is available (`st->cnt`) but never used for division. The interpreter at src/query/interp.c:50 has the same pattern: `case AGG_SUM: case AGG_AVG: acc[a] += x;` — and no division there either.

A query `SELECT AVG(v) FROM t` returns the same value as `SELECT SUM(v) FROM t` — the sum, not the average. **Every AVG query returns wrong results.**

The plan layer (src/query/plan.c:381) lists "avg" as a known aggregate name, so the parser accepts it and the plan encodes it. The result is silently wrong.

## Reproduction
```sql
CREATE TABLE t (k int, v int);
INSERT INTO t VALUES (1, 10), (2, 20), (3, 30);
SELECT AVG(v) FROM t;
-- Expected: 20
-- Actual: 60 (the sum)
```

## Suggested fix
```c
case AGG_AVG: return st->cnt ? st->sum / st->cnt : 0;
```

---

# BUG-Q2: SUM aggregate silently overflows u64 — no error, no warning
**Area:** query/exec | **File:** src/query/exec.c:1020-1021 | **Severity:** medium

## Code
```c
case AGG_SUM:
case AGG_AVG:  st->sum += x; break;
```

## Why this is a bug
`u64 sum += x` wraps on overflow without any error. In a ledger/financial context (Alecto's flagship use case), a SUM that silently wraps produces corrupt totals. PostgreSQL raises `numeric field overflow` for this class. Alecto returns a wrapped value that looks valid.

## Suggested fix
Check for overflow before the add: `if (st->sum > A_U64_MAX - x) { error; }`. Or use a wider accumulator (128-bit) and error on final narrowing.

---

# BUG-Q3: MIN/MAX of empty set returns 0 — SQL says NULL
**Area:** query/exec | **File:** src/query/exec.c:1033-1034 | **Severity:** low (documented limitation)

## Code
```c
case AGG_MIN:  return st->cnt ? st->min : 0;
case AGG_MAX:  return st->cnt ? st->max : 0;
```

## Why this is a concern
SQL semantics: `SELECT MIN(x) FROM empty_table` returns NULL. This code returns 0. The header documents "the wave-2 (k,v) model has no NULL," so this is a known design limitation. But pgwire clients (ORMs, BI tools) will see 0 instead of NULL, which can silently corrupt downstream logic ("the minimum is 0" vs "there are no rows"). At minimum, pgwire should translate the empty-set aggregate to a NULL result on the wire (PostgreSQL protocol supports NULL).

## Suggested fix
At the pgwire layer: if cnt==0 for MIN/MAX/AVG, emit a NULL field (length -1) in theDataRow message instead of the value 0.
