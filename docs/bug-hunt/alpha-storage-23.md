# BUG-alpha-storage-23: Branch diff/merge is value-blind for indirect (bit-63) cells — content-identical keys conflict, merges transplant vpage refs, and a_branch_get hands callers an opaque locator
**Area:** storage | **File:** src/storage/branch.c:619-623 (b_collect), 641-664 (diff), 777-804 (merge pass 1) × src/storage/btree.c:53-69 (the cell format) | **Severity:** medium

## Code
```c
// src/storage/branch.c:607-623 — the diff/merge data plane reads leaf CELLS:
static int bleaf_cb(void* ctx, APage* leaf, u32 from, u32 to){
    BVec* b = (BVec*)ctx;
    u64* keys = an_keys(leaf);
    u64* vals = an_vals(leaf);                 // ← raw u64 cells
    for (u32 i=from;i<to;i++){
        if (bvec_push(b, keys[i], vals[i])){ b->oom = 1; return 1; }
    }
    return 0;
}
static int b_collect(ATree* t, const ASnap* head, BVec* out){
    int rc = a_tree_scan(t, head, 0, A_BRANCH_BAND-1, bleaf_cb, out);
    ...
}

// src/storage/btree.c:53-69 — what those cells actually are for v2.1 values:
#define AV_TAG     (1ull << 63)
...
static inline int  av_is_ind(u64 cell){ return (int)(cell >> 63); }
 *     bits 55..40 slot:u16
 *     bits 39..0  vpage_block:u40      ← an indirect reference, NOT a value

// src/storage/branch.c:799 (merge pass 1) — the conflict decision compares cells:
            if (conflict && conflict(ctx, key, vs, vd) != 0) continue;  /* dst wins */
//  where vs/vd are the raw cells — for indirect values: two vpage locators.
```

## Why this is a bug
The branch module's diff/merge/get surface treats leaf value cells as
opaque `u64` values. Since v2.1, a cell with bit 63 set is not a value —
it is a `(block, slot)` locator into the vpage layer (btree.c:44-54;
`a_tree_get` is documented as the only correct reader: "an inline u64
with bit 63 set is indistinguishable from an indirect ref — read those
through a_tree_get, never a_tree_get_v" — and symmetrically, the *cell*
is meaningless without resolution). Three concrete consequences, all
cross-module:

1. **False conflicts:** a key written on both branches with *identical
   bytes* has different cells (every `insert_v` appends a fresh vpage
   slot — btree.c:49-51). The three-way merge's change detection
   (`src_ch`/`dst_ch`, and the convergence test `vs == vd`) compares
   locators, so content-identical keys register as "changed on both" →
   the user's conflict callback fires (or, with NULL, the src locator
   wins) — merge output and conflict reporting are both wrong for any
   spilled-value key, deterministically, even for trivially convergent
   edits.
2. **Ref transplant across branches:** the winning cell is applied to dst
   as data — dst's leaf now names a vpage slot on a block that the
   *source's* lineage allocated. That is MVCC-safe (vpages are db-global
   append-only, and db.c's mark walks bit-63 cells), but it is invisible
   to every consumer that assumed branch rows are self-contained values:
   `a_branch_get` returns the locator `u64` to callers, who cannot
   interpret it without the private btree.c bit layout — the module's own
   public API hands out engine internals.
3. **Diff equality lies:** `a_branch_diff` reports `va != vb` (and
   delivers both locators) for identical content, and reports *equal*
   (both-present-equal rows are delivered for callers to filter) only
   when two writes happened to reuse a slot — nondeterministically
   correct at best.

The module's header frames the data model as `u64 -> u64` (branch.h:56-61:
"point reads / writes inside a branch"), but the engine's value format
leaked through the same cells the merge walks; nothing in branch.c consults
`av_is_ind` or resolves through `a_tree_get_v`.

## Reproduction / trigger
1. `a_tree_insert_v` the same key with the same 100-byte value on two
   branches (or one branch and the mainline, then diff).
2. `a_branch_diff` reports the key as differing; `a_branch_merge` fires
   the conflict callback (or overwrites dst's locator with src's);
   `a_branch_get` returns e.g. `0xA000...`-shaped words to the caller.

## Suggested fix
Make the diff/merge plane value-aware: in `bleaf_cb`, resolve bit-63
cells through `a_tree_get_v` (cap-probe for length, or compare the
resolved bytes) before pushing into the BVec — or at minimum mark them
and have `b_apply_named`'s landing treat them as opaque-but-stable
(documenting the transplant). `a_branch_get` should either resolve
indirect cells (return the bytes via a `a_branch_get_v` sibling, reusing
the btree.c helper) or the header must document that values written via
the variable-width path are not readable through the branch API.
