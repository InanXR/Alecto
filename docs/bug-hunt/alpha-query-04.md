# BUG-4: plan.c's split_and silently drops WHERE conjuncts beyond 32 — silently weakened filters
**Area:** query | **File:** src/query/plan.c:1303-1319 (callers at 1043, 1140) | **Severity:** high (wrong results)

## Code
```c
1302: /* split a WHERE tree into top-level AND conjuncts (left-to-right) */
1303: static u32 split_and(const ASqlExpr* w, const ASqlExpr** conj, u32 max){
1304:     u32 nc = 0;
1305:     const ASqlExpr* stack[64];
1306:     u32 sp = 0;
1307:     if (!w) return 0;
1308:     stack[sp++] = w;
1309:     while (sp && nc < max){
1310:         const ASqlExpr* e = stack[--sp];
1311:         if (e->kind==SX_BINOP && e->op==SOP_AND){
1312:             if (sp < 63) stack[sp++] = e->r;
1313:             if (sp < 63) stack[sp++] = e->l;
1314:             continue;
1315:         }
1316:         conj[nc++] = e;
1317:     }
1318:     return nc;
1319: }
```
Both call sites pass `max = 32` into `conj[32]`:
```c
1043:     const ASqlExpr* conj[32];
1044:     u32 nc = split_and(stmt->where, conj, 32);      /* attach_single_where */
1140:                 const ASqlExpr* conj[32];
1141:                 u32 nc = split_and(stmt->where, conj, 32);  /* single-table path */
```

## Why this is a bug
When the loop stops at `nc == max` (or the `sp < 63` guards drop subtrees),
the remaining conjuncts are **silently discarded** — the planner builds a
filter from the first 32 conjuncts only. Rows that violate conjuncts 33+
are returned as matches. This is the same defect class as net-query-32
(sql.c's desugar_where, which was FIXED to fail loud:
"WHERE too complex (max 32 conjuncts)" — sql.c:1337-1338), but the fix
was applied only to the desugar path; desugar_where runs **only when a
subquery exists** (`if (!ps->cur->npend) return 0;`, sql.c:1322), so a
plain 40-conjunct WHERE still reaches the planner and is silently
truncated here.

## Reproduction / trigger (executed against the current tree)
`SELECT k, v FROM events WHERE v > 1 AND v > 2 AND ... AND v > 40`
(40 conjuncts, no subquery):
```
D: parse 40-conjunct WHERE: rc=0 (err='')
D: conjuncts in tree = 40, split_and(., 32) returns = 32
   -> 8 conjuncts SILENTLY DROPPED from the plan's filter
```
The parser accepts the statement (no conjunct cap outside desugar), the
plan builds A_OK, and the executor returns rows that satisfy only the
first 32 conjuncts.

## Suggested fix
Mirror the sql.c fix — refuse loudly instead of truncating:
```c
static u32 split_and(const ASqlExpr* w, const ASqlExpr** conj, u32 max,
                     int* trunc_out){
    ...
    while (sp){
        ...
        if (nc == max){ *trunc_out = 1; break; }
        conj[nc++] = e;
    }
}
```
with the callers returning A_ERR_TOOBIG when `*trunc_out` is set (or
counting conjuncts first via a pre-pass and rejecting >32 before
building anything).
