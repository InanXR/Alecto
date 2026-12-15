# BUG-16: CTE schema derivation ignores JOINs — a CTE built from a join mis-names its value column and serves the inner table's data under the base table's name
**Area:** query | **File:** src/query/plan.c:889-925 (cte_schema) | **Severity:** medium (silently wrong column binding)

## Code
```c
889: static int cte_schema(ACatalog* cat, CteCtx* ctx, const ASqlStmt* sub,
890:                       CteRef* r){
891:     if (!sub || sub->kind != SQL_SELECT) return A_ERR_TOOBIG;
892:     if (sub->n_items == 0){
893:         /* SELECT *: inherit the body FROM's column names */
894:         if (!sub->from_table || !sub->from_table->col) return A_ERR_TOOBIG;
895:         int c = find_cte(ctx, sub->from_table->col);
896:         if (c >= 0){ ... inherit chained-CTE names ... }
902:         ATableDef d;
903:         int rc = a_catalog_lookup(cat, sub->from_table->col, &d);
...
906:         name_copy(r->c0, sizeof r->c0, d.cols[0].name);
907:         name_copy(r->c1, sizeof r->c1, d.cols[1].name);
908:         r->two = 1;
909:         return A_OK;
910:     }
```
`sub->n_joins` is never read. The join-carry law the executor obeys
(exec.c:19: "INNER/LEFT emit (outer.k, inner.v)") is not consulted:
the schema is always the **FROM table's** (k, v) names.

## Why this is a bug
`WITH c AS (SELECT * FROM a JOIN b ON a.k = b.k) SELECT c.a_v FROM c`
plans the body correctly (the CTE's rows are the composite (a.k, b.v)
— the carry rule), but the registered schema says the CTE's value
column is named **a.v** (`d.cols[1].name` of the FROM table). A query
referencing the CTE by a's value-column name receives **b's values**
under that name; a reference by b's value-column name — the data
actually carried — fails with A_ERR_NOTFOUND. The names and the data
disagree, silently, for every CTE body containing an INNER/LEFT join.
(The 2+-item path is equally affected: `SELECT a.k, b.v FROM a JOIN
b...` registers c0="k", c1="v" from the written names, but the rows
are the composite — here the mis-binding needs a base/inner column
name collision, which is the common all-"v" case.)

## Reproduction / trigger
```sql
CREATE TABLE a (k int, price int);
CREATE TABLE b (k int, qty int);
WITH c AS (SELECT * FROM a JOIN b ON a.k = b.k)
SELECT c.price FROM c;       -- returns b.qty values under the name price
```
(the planner resolves "price" via the registered c1="price"; the rows
the temp scan emits carry b.qty in the value slot).

## Suggested fix
In cte_schema, reject (honestly) or derive correctly:
```c
if (sub->n_joins > 0){
    /* the composite is (from.k, LAST INNER/LEFT inner v): name it so */
    const ASqlStmt* last = &sub->joins[sub->n_joins - 1];
    /* resolve the last INNER/LEFT side's value column name ... or: */
    return A_ERR_TOOBIG;   /* honest reject until the schema can carry it */
}
```
(The wave-2 planner law: an honest TOOBIG beats a wrong plan.)
