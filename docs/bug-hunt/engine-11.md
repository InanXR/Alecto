# BUG-11: a_tree_count walks the tree on a fixed 32-entry stack and silently drops children — wrong counts
**Area:** storage | **File:** src/storage/btree.c:733-749 | **Severity:** medium

## Code
```c
733: u64 a_tree_count(ATree* t, const ASnap* s){
734:     u64 n=0;
735:     u64 stack_blk[32]; u32 stack_d[32]; int sp=0;
736:     if (s){ stack_blk[sp]=s->root; stack_d[sp]=s->depth; sp++; }
737:     while (sp){
738:         u64 blk=stack_blk[--sp]; u32 d=stack_d[sp];
739:         int rc; APage* pg = a_pool_pin(t->pool, blk, &rc);
740:         if (!pg) break;
741:         if (d==1) n += pg->h.n;
742:         else {
743:             if (sp<32){ stack_blk[sp]=pg->h.next; stack_d[sp]=d-1; sp++; }
744:             for (u32 i=0;i<pg->h.n && sp<32;i++){ stack_blk[sp]=an_vals(pg)[i]; stack_d[sp]=d-1; sp++; }
745:         }
```

## Why this is a bug
This is exactly the bug class the same file fixed in a_tree_scan: the comment
at btree.c:145-149 documents that "a fixed 32-entry stack silently dropped
children past the 32nd on wide inner nodes (fanout can reach A_MAX_KV)" and that
the scan loop was made dynamic for that reason. a_tree_count kept the fixed
32-slot stack with `sp<32` guards that silently SKIP pushes: a root with 254
children counts only the first 31 children (plus the rightmost) and returns
~1/8 of the real row count, with no error. Any caller using the count for
sizing, quota accounting, or validation gets a silently wrong number.

## Reproduction / trigger
Insert > ~31*254 keys so the root has >31 children, then call a_tree_count:
the result undercounts by the skipped subtrees.

## Suggested fix
Port the same dynamic-growth stack used by a_tree_scan (btree.c:149-241), or at
minimum overflow loudly (return A_ERR_TOOBIG / abort) when the stack is full.
