# BUG-11: pgwire RowDescription cache — OOM during `pg_rdc_put` frees the victim but leaves the slot `used` → use-after-free on next hit
**Area:** net | **File:** src/net/pgwire.c:1449-1472 | **Severity:** medium

## Code
```c
1462:     if (victim == A_PG_MAX_STMTS) return;      /* unreachable */
1463:     free(s->rdc[victim].rd);
1464:     u8* dup = (u8*)malloc(len);
1465:     if (!dup) return;                          /* best-effort cache */
1466:     memcpy(dup, rd, len);
1467:     s->rdc[victim].key = key;
1468:     s->rdc[victim].rd = dup;
1469:     s->rdc[victim].rd_len = len;
1470:     s->rdc[victim].stamp = ++s->lru_clock;
1471:     s->rdc[victim].used = 1;
```
Consumer:
```c
1439: static const u8* pg_rdc_get(APgwireSession* s, u64 key, u32* len_out){
1440:     for (u32 i = 0; i < A_PG_MAX_STMTS; i++)
1441:         if (s->rdc[i].used && s->rdc[i].key == key){
1442:             s->rdc[i].stamp = ++s->lru_clock;
1443:             *len_out = s->rdc[i].rd_len;
1444:             return s->rdc[i].rd;
1445:         }
```

## Why this is a bug
Line 1463 frees the victim's buffer **before** the replacement allocation is known to succeed. If `malloc` fails (line 1464), the function returns with the slot still `used == 1`, `key` unchanged, and `rd` now a **dangling pointer**. The next `Describe` that hashes to that (name, sql) key hits the poisoned entry: `pg_rdc_get` returns the freed pointer and `sess_out(s, rd, rd_len)` (line 1486) reads freed heap — a use-after-free of attacker-influenced length on a completely ordinary Describe after a transient OOM.

Note the contrast with the statement cache, which does it safely: `pg_handle_parse` calls `pg_stmt_clear(slot)` (which sets `used = 0`) *before* its malloc, and re-marks the slot only on success (pgwire.c:2438-2446).

## Reproduction / trigger
1. Fill the rdc cache (256 entries).
2. Force `malloc` failure at line 1464 (ulimit / fault injection) during a `pg_rdc_put` for key K — the victim for K was already freed.
3. `Describe('S', K)` on a later, healthy allocation window → `pg_rdc_get` returns the dangling `rd` → `sess_out` reads freed memory.

## Suggested fix
Allocate first, free after:
```c
u8* dup = (u8*)malloc(len);
if (!dup) return;                 /* keep the old entry live */
free(s->rdc[victim].rd);
memcpy(dup, rd, len);
...
```
