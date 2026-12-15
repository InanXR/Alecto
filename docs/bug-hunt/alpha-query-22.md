# BUG-22: rls_load walks a fixed 4-slot window of a 64-slot catalog grid — a 5th RLS policy is silently ignored (rows served that a stored policy would deny)
**Area:** query | **File:** src/query/plan.c:649-666 vs include/catalog.h:743-752 | **Severity:** medium-low (security-relevant silent skip)

## Code
```c
649: #define A_SQL_RLS_SLOTS 4
650: static const u32 RLS_SLOT[A_SQL_RLS_SLOTS] = { 0, 64, 128, 192 };
652: static int rls_load(ACatalog* cat, u64 table_id, APlan* scan){
653:     for (u32 i = 0; i < A_SQL_RLS_SLOTS && scan->n_rls < 4; i++){
654:         u8 buf[A_CAT_META_CHUNK_BYTES * A_CAT_META_SLOT_GRID];
655:         u32 len = 0;
656:         int rc = a_catalog_get_meta(cat, table_id, A_CAT_META_RLS,
657:                                     RLS_SLOT[i], buf, sizeof buf, &len);
658:         if (rc == A_ERR_NOTFOUND) continue;
659:         if (rc != A_OK) return rc;
660:         ARlsPolicy* pol = NULL;
661:         rc = a_rls_decode(buf, len, &pol);
662:         if (rc != A_OK) return rc;
663:         scan->rls[scan->n_rls++] = pol;
664:     }
665:     return A_OK;
666: }
```
The catalog's meta namespace it reads from allows far more:
```c
(catalog.c:743)  if (slot >= 4096) return 0;
(catalog.c:746)  if (slot % A_CAT_SLOT_STRIDE != 0) return 0;   /* stride 64 */
```
— i.e. RLS policies are storable at slots 0, 64, 128, ..., 4032
(64 slots); a_catalog_get_meta happily serves slot 256 and beyond.

## Why this is a bug
The reader's window (slots 0..192) and the storage grid (0..4032) are
independent constants with no cross-check. A table whose policies
occupy slots 256+ (a policy set >4, or a writer that started at a
different offset) is planned with **policies 5..64 silently missing**:
`scan->n_rls` stops at 4, `rls_allows` (exec.c:510-518) checks only
the loaded ones, and every row the skipped policies would deny is
served with A_OK. For a row-level-security layer the failure mode
"policy exists in the catalog but the planner never loads it" is the
worst possible one, and it is silent on both ends (no count, no
error). The current tree has no RLS writer in src/ (policies arrive
via the replicated catalog / future DDL), so nothing today enforces
the 4-policy ceiling the reader assumes — the contract exists only in
this loop.

## Reproduction / trigger
`a_catalog_put_meta(cat, tid, A_CAT_META_RLS, 256, blob, len)` with a
deny-heavy policy, then SELECT from the table: the policy never loads
(plan has rls=0 — visible in EXPLAIN) and all rows are returned.

## Suggested fix
Any one of:
1. Make the reader's window and the writer's grid the same constant
   (loop `slot < 4096` stride 64, and make the 4-policy ARRAY limit a
   loud A_ERR_TOOBIG at plan time when exceeded — "an honest TOOBIG
   beats a wrong plan"):
```c
   for (u32 slot = 0; slot < 4096; slot += 64){
       rc = a_catalog_get_meta(..., slot, ...);
       if (rc == A_ERR_NOTFOUND) continue;
       if (rc != A_OK) return rc;
       if (scan->n_rls >= 4) return A_ERR_TOOBIG;   /* loud */
       ...
   }
```
2. or enforce the ≤4-policy ceiling in the catalog writer
   (a_catalog_put_meta with kind A_CAT_META_RLS and slot ≥ 256 →
   A_ERR_CORRUPT), so the reader's assumption becomes true.
