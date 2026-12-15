# BUG-32: SQL desugar (`desugar_where`) silently drops WHERE conjuncts beyond 32 when a subquery exists
**Area:** query | **File:** src/query/sql.c:1213-1247 | **Severity:** medium

**STATUS: FIXED — v2.1.2 release wave: desugar_where now FAILS LOUD past 32 conjuncts or a 64-wide AND fan-in ("WHERE too complex / too wide") instead of silently dropping the tail — the parse refuses what it cannot rebuild; the battery has no >32-conjunct shape (test_sql 1201/1201 byte-identical).**

## Code
```c
1213:     const ASqlExpr* conj[32];
1214:     u32 nc = 0;
1215:     const ASqlExpr* stack[64];
1216:     u32 sp = 0;
1217:     stack[sp++] = s->where;
1218:     while (sp && nc < 32){
1219:         const ASqlExpr* e = stack[--sp];
1220:         if (e->kind==SX_BINOP && e->op==SOP_AND){
1221:             if (sp < 63) stack[sp++] = e->r;
1222:             if (sp < 63) stack[sp++] = e->l;
1223:             continue;
1224:         }
1225:         conj[nc++] = e;
1226:     }
...
1247:     s->where = pand(ps, (ASqlExpr**)keep, nkeep);   /* rebuilt from keep[] only */
```

## Why this is a bug
Two truncation hazards with no diagnostics:
1. The walk stops at `nc == 32` (line 1218) or when the 64-entry stack saturates (`if (sp < 63)` at 1221-1222 *silently discards* sub-trees when more than 63 AND nodes are pending). Any conjuncts not visited are never classified into `keep[]`, yet line 1247 rebuilds `s->where` from `keep[]` alone — the dropped conjuncts vanish from the query. A 33-conjunct WHERE containing one EXISTS therefore executes with 32-or-fewer predicates: rows that should be filtered out are returned (silent wrong results, not an error).
2. `outer_ref`/hoisting loops in the same function (`sc[32]`, `skeep[32]`) have matching silent caps.

The function's own comment says un-desugared pends are rejected "honestly (A_ERR_TOOBIG)" — but that honesty applies only to the *subquery* shapes, not to dropped plain conjuncts.

## Reproduction / trigger
```sql
SELECT * FROM t WHERE EXISTS (SELECT 1 FROM u) AND c1=1 AND ... AND c40=1;
```
`c33..c40` are dropped from the executed plan; rows violating them are returned.

## Suggested fix
When the walk stops with `sp > 0` or `nc == 32`, fail the parse loudly (`ps_fail(..., "too many WHERE conjuncts")`) instead of truncating; same for the `sp < 63` guard.
