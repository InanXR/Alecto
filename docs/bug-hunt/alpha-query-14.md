# BUG-14: try_fts silently drops MATCH terms beyond the 8th — the AND semantics quietly lose conjuncts
**Area:** query | **File:** src/query/plan.c:829 | **Severity:** low (silently narrowed FTS queries)

## Code
```c
829:     p->n_terms = fts_terms(m->args[1]->str, p->terms, 8);
```
`fts_terms(text, terms, max)` fills at most `max` slots (plan.c:723:
`while (i < len && n < max)`) and **silently stops** — no error, no
count-back signal. `a_fts_search` (fts.c:1319+) accepts any `n_terms`
(it callocs a cursor per term) and ANDs them ("an unknown term empties
the AND", fts.c:1334) — the 8-cap is purely the planner's APlan
`terms[8]` array.

## Why this is a bug
MATCH('a b c d e f g h i j') queries the index for the first eight
terms only. Because a_fts_search ANDs the terms it is given, the
dropped terms make the query **less selective** (a supersets match: a
doc containing a..h matches even if it lacks i and j) — silently wrong
result sets relative to the query the user wrote, with A_OK. The plan
header documents "terms[]/n_terms = plan-owned lowercased terms" with
no cap semantics, and try_fts validates everything else loudly
(limit, items, group, having, order, joins, ctes, offset, the MATCH
shape, the column type, the string literal) — the term count is the
one input dimension not validated.

## Reproduction / trigger
```sql
SELECT * FROM docs WHERE MATCH(body) AGAINST('t1 t2 t3 t4 t5 t6 t7 t8 t9')
LIMIT 10;   -- plans with 8 terms; docs containing t1..t8 but not t9 match
```

## Suggested fix
Count the terms first and reject loudly (the planner's own law):
```c
/* pass max=0 semantics: count only */
u32 nt = fts_terms(m->args[1]->str, NULL, 0);
if (nt > 8) return A_ERR_TOOBIG;      /* or grow APlan.terms */
```
(or widen `char* terms[8]` to 16 and keep the loud check).
