# BUG-03: pgwire parameter-substitution buffer sized for single use of each `$n` — repeated references fail
**Area:** net | **File:** src/net/pgwire.c:1384-1391 (sizing) and 1340-1364 (splice) | **Severity:** medium

## Code
```c
1384:     u32 sql_len = (u32)strlen(sql);
1385:     u32 need = sql_len + 8;
1386:     for (u32 i = 0; i < nvals; i++)
1387:         if (vals[i]) need += (u32)strlen(vals[i]) * 2 + 4;
...
1391:     int rc = pg_subst(sql, sql_len, vals, nvals, sub, need - 1, &sub_len);
...
1396:     if (rc != A_OK){
1397:         free(sub);
1398:         return sess_error(s, "42601", "bad parameter substitution");
1399:     }
```
```c
1355:     } else {
1356:         if (o + pl * 2 + 3 > cap) return A_ERR_TOOBIG;
1357:         out[o++] = '\'';
1358:         for (u32 k = 0; k < pl; k++){
1359:             out[o++] = pv[k];
1360:             if (pv[k] == '\'') out[o++] = '\'';
1361:         }
1362:         out[o++] = '\'';
1363:     }
```

## Why this is a bug
`need` accounts for each parameter value **once**, but a statement may reference the same `$n` multiple times. Every reference re-splices the value, and the quoted form can consume up to `2*len+2` bytes per splice. For `SELECT $1, $1` with a value longer than ~4 bytes, the second splice exceeds the buffer; `pg_subst` correctly detects the overflow (`o + pl*2 + 3 > cap`) and returns `A_ERR_TOOBIG`, which `pg_run_substituted` mislabels as `"42601 bad parameter substitution"` — the header contract (pgwire.c:26-33) says any value splices safely for any reference count.

## Reproduction / trigger
Extended protocol:
- Parse: `SELECT $1, $1 FROM t`
- Bind with `$1 = 'hello world'`

`need = 22 + 8 + 26 = 56`; substitution writes `SELECT 'hello world', 'hello world' FROM t` (49 bytes + NUL — fine here), but with `$1 = 48+` byte values the second splice overflows the `need - 1` cap → spurious 42601. A value of ~300 bytes against the 64 KB param cap fails with as few as two references.

## Suggested fix
Size the buffer from a substitution pass (count references per `$n`), or over-allocate `need = sql_len + 8 + Σ over *references*`; minimally: pre-scan the SQL for `$n` tokens and multiply each value's budget by its reference count.
