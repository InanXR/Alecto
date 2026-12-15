# BUG-42: exec.c P_AGG/P_AGG_HASH tag sniffing (`col[0]=='k'`) misreads join-context tags "0k"/"0v" — GROUP BY the outer key aggregates over the inner value
**Area:** query | **File:** src/query/exec.c:1419-1424 (P_AGG), 1532-1536 + 1213-1214 (P_AGG_HASH) | **Severity:** high

## Code
```c
1419:             a.agg_on_k = p->cond->args[0]->col &&
1420:                          p->cond->args[0]->col[0] == 'k';
1421:             a.grouped = p->cond->nargs == 2 && p->cond->args[1];
1422:             if (a.grouped)
1423:                 a.group_on_k = p->cond->args[1]->col &&
1424:                                p->cond->args[1]->col[0] == 'k';
```
```c
1532:             a.agg_on_k = p->cond->args[0]->col &&
1533:                          p->cond->args[0]->col[0] == 'k';
1534:             a.ng = (u32)(p->cond->nargs - 1);
1535:             for (u32 i = 0; i < a.ng; i++)
1536:                 a.gkey[i] = p->cond->args[1 + i];
```
Tag vocabulary (plan.c:189-194 / exec.c:151-156):
```c
151:             if (e->col[1] == '\0')          /* "k" / "v" */
152:                 return e->col[0]=='k' ? k : v;
153:             if (e->col[0] == '0' && j)
154:                 return e->col[1]=='k' ? j->k0 : j->v0;
```

## Why this is a bug
The planner resolves aggregate arguments and GROUP BY keys with the *join-context* `Res`, so a reference to the base table's key/value inside a joined query gets the four-way tags `TAG_0K`/`TAG_0V` ("0k"/"0v") — see plan.c:451-454. The executor's `P_AGG` dispatch then sniffs the tag with `col[0] == 'k'`, which is false for `"0k"` (col[0] is `'0'`). Everything downstream keys off that sniff:

- `agg_on_k = 0` → `agg_row`'s `x = a->agg_on_k ? k : v` (exec.c:1057) aggregates over the **inner** value for an argument the user wrote as the base key — `SUM(t.k)`, `MIN(t.k)`, `AVG(t.k)` all aggregate the wrong column;
- `group_on_k = 0` → `gk = v` (exec.c:1060) — `GROUP BY t.k` groups by the inner value: rows with different base keys collapse into one "group" per distinct inner value, and the emitted group id is the inner value, not the key;
- `P_AGG_HASH` group keys are evaluated via `ev(a->gkey[i], k, v, NULL)` (exec.c:1213-1214) with `j == NULL` — `ev("0k", …, NULL)` falls through every branch and returns **0** (exec.c:150-157), so every multi-key group expression folds to the constant 0 and the entire result collapses to a single group.

Since the composite row after a join is exactly `(outer key, inner value)`, the correct evaluation for `"0k"`/`"0v"` is available (`k`/`v`) — the executor just never maps the tags.

## Reproduction / trigger
```sql
SELECT t.k, count(u.v) FROM t JOIN u ON t.k = u.k GROUP BY t.k;
-- rows of t: k=1,2,3; u values 7,7,8 → one group per inner value (7,8), not per k
SELECT sum(t.k) FROM t JOIN u ON t.k = u.k;   -- sums u.v, not t.k
```

## Suggested fix
Normalize tags at dispatch: treat `col` `"0k"`/`"1k"` as key and `"0v"`/`"1v"` as value for the aggregate/group sniff, e.g. `is_key = col[0]=='k' || (col[1]=='k' && (col[0]=='0'||col[0]=='1'))`, and evaluate P_AGG_HASH group keys with the composite mapping (`"0k"→k, "0v"→v`) rather than `ev(..., NULL)`.
