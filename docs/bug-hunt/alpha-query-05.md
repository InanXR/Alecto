# BUG-5: The IN-subquery desugar names its synthetic CTE "__sq%u" by CTE count — collides with user CTEs and silently joins the wrong relation
**Area:** query | **File:** src/query/sql.c:1420-1423 (desugar) vs plan.c:864-869 (find_cte) | **Severity:** high (silently wrong results)

## Code
sql.c's desugar names the synthetic CTE after the CURRENT CTE count:
```c
1387:         int wn = snprintf(name, sizeof name, "__sq%u", (unsigned)s->n_ctes);
1388:         char* nm = ar_strn(ps->ar, name, (u32)wn);
```
plan.c resolves CTE references first-seen-wins:
```c
864: static int find_cte(const CteCtx* ctx, const char* name){
865:     if (!ctx) return -1;
866:     for (u32 i = 0; i < ctx->n; i++)
867:         if (strcmp(ctx->ref[i].name, name)==0) return (int)i;
868:     return -1;
869: }
```
and the join's synthetic table reference is the same name (sql.c:1476+:
`eq->l = f->l; ... JOIN __sqN ON <x> = __sqN.<col>`).

## Why this is a bug
The synthetic name is derived from a COUNT, not from a fresh-name search.
A user CTE registered before the desugar runs can carry the exact same
name — `WITH __sq1 AS (...)` with one user CTE makes `n_ctes == 1`, so
the desugar's first synthetic CTE is **also** named `__sq1`. The user's
CTE occupies `ctes[0]` (registered first), `find_cte("__sq1")` returns
index 0, and the SEMI join is planned against the **user's CTE body**
instead of the IN-subquery's rows. The IN-semantics silently filter on
the wrong relation; no error is raised anywhere. (The name is also not
checked against the catalog, but the CTE shadowing is sufficient.)

## Reproduction / trigger (executed against the current tree)
```sql
WITH __sq1 AS (SELECT k FROM u)
SELECT * FROM t WHERE v IN (SELECT k FROM u2)
```
```
E: parse WITH __sq1 + IN-subquery: rc=0 (err='')
E: n_ctes=2: [0]='__sq1' [1]='__sq1'  joins=1: [0] table='__sq1'
E: user CTE '__sq1' vs synthetic CTE '__sq1' -> NAME COLLISION —
   plan.c find_cte() resolves the join's '__sq1' to the USER's CTE
   (first-seen), silently joining the wrong relation
```
(The same collision arises for any user CTE named `__sqK` where K equals
the CTE count at desugar time: `__sq2` as the second CTE, etc.)

## Suggested fix
Pick a name that cannot collide: scan the existing `s->ctes[i].name`
(and the already-created synthetics) and skip used indices:
```c
u32 idx = s->n_ctes;
char name[16];
do { snprintf(name, sizeof name, "__sq%u", idx++); }
while (cte_name_in_use(s, name) && idx < 8);
if (idx >= 8) return ps_fail(...);   /* loud, never silent */
```
or reject user CTE names matching `__sq[0-9]*` at parse time (the
parser already owns the `__` prefix convention for synthetics).
