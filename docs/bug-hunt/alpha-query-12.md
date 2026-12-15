# BUG-12: try_vector ignores ORDER BY DESC — a vector-similarity DESC query silently returns the closest rows
**Area:** query | **File:** src/query/plan.c:750-801 | **Severity:** medium (silent semantic inversion)

## Code
```c
750: static int try_vector(ACatalog* cat, const ASqlStmt* s, const ATableDef* d,
751:                       APlan** out){
752:     if (s->n_order != 1) return A_ERR_TOOBIG;
753:     if (s->limit == A_U64_MAX || s->limit == 0 ||
754:         s->limit > 0xFFFFFFFFull) return A_ERR_TOOBIG;
755:     if (s->n_items != 0 || s->n_group || s->having || s->where ||
756:         s->n_joins || s->n_ctes || s->offset)
757:         return A_ERR_TOOBIG;
758:     const ASqlExpr* e = s->order_by[0].e;
...
762:     if (e->op != SOP_COSINE && e->op != SOP_L2 && e->op != SOP_DOT)
763:         return A_ERR_TOOBIG;
```
The parser records the direction (`struct { ASqlExpr* e; int desc; }
order_by[16]`, sql.h:62) — `try_vector` never reads
`s->order_by[0].desc`. The whole function validates the shape, the
operator, the column type and the limit, then emits P_SCAN_VECTOR with
`top_k` and no direction anywhere in the APlan payload.

## Why this is a bug
`ORDER BY v <=> '[...]' DESC LIMIT k` is a meaningful query: the
k **most dissimilar** rows (pgvector semantics for `<=> DESC`).
Alecto's parser accepts it, the planner lowers it to the same top-k
ANN search as the ASC form, and `a_vec_search` returns the **closest**
rows. The result set is not just reordered — it is the **opposite end**
of the ranking, so every row of the answer is wrong, silently. Same for
`<-> DESC` (L2) and `<#> DESC` (dot). The ASC/DESC flag is simply
dropped on the floor between parse and plan.

## Reproduction / trigger
```sql
CREATE TABLE docs (id int, body vector);
INSERT ...;
SELECT * FROM docs ORDER BY body <=> '[1,2,3]' DESC LIMIT 5;
-- returns the 5 CLOSEST vectors (the ASC answer) with no warning
```

## Suggested fix
Either reject loudly (the wave-2 planner law: "an honest TOOBIG beats a
wrong plan"):
```c
if (s->order_by[0].desc) return A_ERR_TOOBIG;   /* ANN top-k is
                                                 * ascending-only */
```
or implement it: pass the direction into P_SCAN_VECTOR (a flag bit in
`qdim`'s spare space, mirroring A_SQL_VEC_PARAM) and have scan_vector
either request farthest-k from a_vec_search (if the index supports it)
or reverse-scan a wider candidate set.
