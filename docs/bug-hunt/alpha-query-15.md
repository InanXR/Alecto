# BUG-15: The greedy join reorder silently re-binds unqualified composite-value references to a different table's column
**Area:** query | **File:** src/query/plan.c:970-1007 (order) + 1209-1283 (carry) + 1396-1407 (fallback) | **Severity:** medium-high (silently wrong join results)

## Code
The reorder claims INNERs commute:
```c
955: /* Greedy min-intermediate join order over the reorder-safe class.
956:  *
957:  * Safety rails ...:
958:  *   - reorder only queries with no LEFT and no ANTI joins ...
959:  *   - the syntactically-last INNER stays last (the v-producer);
960:  *   - every other INNER/SEMI orders greedily before it. INNER/SEMI
961:  *     commute over the final row set ...
...
1005:     if (pinned >= 0) order[pos++] = (u32)pinned;
```
The fallback only catches resolution FAILURES:
```c
1396:         if (stmt->n_joins >= 2){
1397:             /* an ON that referenced a position-dependent composite column
1398:              * may fail under the greedy order: retry syntactic */
```
But the composite's value slot is position-dependent by the header's own
carry law (plan.c:126-128: "a composite row is (outer key, latest
INNER/LEFT inner value)"), and build_from_joins updates it per join:
```c
1277:         u8 jk = stmt->joins[j].join_kind;
1278:         if (jk == JK_INNER || jk == JK_LEFT){
1279:             res.v_alias = jres.al1;
1280:             res.v_col = (cj >= 0) ? ... : jd1->cols[1].name;
1281:         }
```

## Why this is a bug
With ≥3 joins where the greedy estimate reorders two INNERs ([non-equi
INNER, equi INNER, INNER-pinned] — the equi one estimates 1024, the
non-equi one 1024*1024, so the equi one moves FIRST), an unqualified
value reference in the moved join's ON resolves against the composite's
`v_col`, which now names the **other** inner table's value column.
Resolution SUCCEEDS (the name matches — both tables name their value
column "v"), so the fallback never fires, and the ON predicate filters
on the wrong table's values. The row set silently differs from the
syntactic plan. The safety comment's claim ("INNER/SEMI commute over
the final row set") holds only for ON predicates over the composite
KEY; any reference to the carried value breaks it, and the carry rule
is the planner's own documented contract.

Concrete binding shift: base(k, v) INNER-join t1(id, w) ON `w > v`
INNER-join t2(id, v) ON `base.k = t2.id` (qualified, equi) INNER-join
t3. Syntactic: at t1's slot the composite is (base.k, base.v) — `v` =
base.v. Greedy moves t2 first: at t1's slot the composite is
(base.k, t2.v) — the same ON text now binds `v` to t2.v. No error, no
fallback, different rows.

## Reproduction / trigger
Any 3+-join query where (a) the 2nd INNER is a qualified equi-join and
an earlier INNER is not (forcing the reorder), and (b) the earlier
join's ON references the value column unqualified while the equi
inner's value column shares its name. The plan builds A_OK; the answer
differs from the same query with the equi qualifier removed (which
suppresses the reorder).

## Suggested fix
Either of:
1. Restrict the reorder to joins whose ON conditions reference only the
   composite KEY and their own side (walk each ON for value-column
   references before reordering; skip reordering if any are found), or
2. Make the fallback complete: after building under the greedy order,
   re-resolve every ON under the syntactic order and require identical
   tag bindings; on any difference, rebuild syntactically.
