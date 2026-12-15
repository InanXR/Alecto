# BUG-09: pgwire catalog-view paging — `lo + st->limit` u64 overflow silently drops the window
**Area:** net | **File:** src/net/pgwire.c:1154-1158 | **Severity:** low

## Code
```c
1154:     /* SQL LIMIT/OFFSET window over the source rows */
1155:     u64 lo = st->offset;
1156:     u64 hi = nrows;
1157:     if (lo > (u64)nrows) lo = nrows;
1158:     if (st->limit != A_U64_MAX && lo + st->limit < hi) hi = lo + st->limit;
```

## Why this is a bug
`lo + st->limit` is unchecked u64 arithmetic. `lo` is capped to `nrows`, but `st->limit` comes straight from the parsed SQL and can be any u64 literal (the lexer accepts up to 2^64-1). With `lo` nonzero and `limit` near `A_U64_MAX`, the sum wraps to a small number, the comparison `sum < hi` is true, and `hi` becomes a value *below* `lo` — the `for (u64 r = lo; r < hi; r++)` loop then emits nothing. The user asked for (effectively) all remaining rows and gets zero rows with a success status. (Note `pg_exec_one`'s planner path enforces `limit <= 0xFFFFFFFF`, but catalog views are intercepted *before* planning, so no such cap applies here.)

## Reproduction / trigger
```sql
SELECT * FROM pg_type OFFSET 3 LIMIT 18446744073709551615;
```
`lo = 3`, `limit = 2^64-1` → `lo + limit` wraps to `2` → `hi = 2 < lo = 3` → 0 rows, CommandComplete OK.

## Suggested fix
```c
if (st->limit != A_U64_MAX && st->limit < hi - lo) hi = lo + st->limit;
```
(subtract first — `hi - lo` cannot underflow since `lo <= hi` here), or use `__builtin_add_overflow`.
