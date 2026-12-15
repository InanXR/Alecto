# BUG-alpha-storage-13: b_apply_named has no rollback — a mid-batch failure leaves a partially-applied merge visible at the branch's own version tag, and every later write chains from it
**Area:** storage | **File:** src/storage/branch.c:728-751 (× btree.c:561-572 snap_pred, 574-610 equal-tx chaining) | **Severity:** medium

## Code
```c
// src/storage/branch.c:726-751 — the named-dst landing:
/* apply one op to a named dst inside an equal-tx batch (v1 commit
 * semantics: one tx per merged batch, ops chain front-most-newest) */
static int b_apply_named(ATree* t, BSlot* ds, u64 tx,
                         const u64* pk, const u64* pv, u32 np,
                         const u64* dels, u32 nd){
    ASnap* last = NULL;
    for (u32 i=0;i<np;i++){
        ASnap* ns = NULL;
        int rc = a_tree_insert(t, tx, pk[i], pv[i], &ns);
        if (rc) return rc;                    // ← earlier puts already installed
        last = ns;
    }
    for (u32 i=0;i<nd;i++){
        ASnap* ns = NULL;
        int found = 0;
        int rc = a_tree_delete(t, tx, dels[i], &found, &ns);
        if (rc) return rc;                    // ← partial batch escapes
        last = ns;
    }
    if (last){
        last->pins++;
        if (ds->head_snap != ds->base_snap) b_unpin(ds->head_snap);
        ds->head_snap = last;
    }
    return A_OK;
}

// branch.h:113-115 — the contract this violates:
 * Applies to a named dst land as one equal-tx batch (v1 commit semantics)
```

## Why this is a bug
The header promises named-branch merges land "as one equal-tx batch (v1
commit semantics)" — and v1 commit semantics are that a batch is atomic.
`b_apply_named` is not, and the COW engine gives the failure a uniquely
sticky shape:

* Every `a_tree_insert`/`a_tree_delete` at `tx` **installs a snapshot
  immediately** (btree.c:574-610, 686-726). There is no staging area: op
  1's version is in the snap list before op 2 runs.
* On a mid-batch failure (`A_ERR_BUSY` from pool exhaustion, `A_ERR_NOMEM`
  from the snap malloc, `A_ERR_IO` from an unreadable page mid-descent —
  all ordinary under pressure), the earlier ops' snapshots at `tx` are
  **already linked into the tree's version list** and the function just
  returns the error. Nothing uninstalls them; there is no journal to
  unwind from.
* Because the snap list is tx-sorted with equal-tx front-most-newest
  chaining (btree.c:561-572, `snap_pred` returns the first `tx' <= tx`),
  **the very next branch write at `tx+1` bases its COW on the partial
  batch** — the half-merge becomes a permanent ancestor of the branch's
  version chain, not garbage that retention can wash out (band snaps are
  never pruned; alpha-storage-04).
* The registry is now inconsistent with the tree: the pin-migration block
  is skipped (`last` may be NULL or mid-batch), so `ds->head_snap` still
  names the *pre-merge* head while AS-OF reads at the merge's band tx
  (`b_snap_at_branch`, branch.c:261-264) see the partial state — the
  branch's head and its own version tag disagree forever.
* Contrast the mainline landing: a `b_commit` chunk that fails mid-way
  leaves *durable WAL records* whose replay heals/extends the state at
  recovery, and a retry of the merge recomputes the diff and converges.
  The named landing has neither WAL nor a recomputable-until-converged
  retry — `a_branch_merge` returns the error and the caller has no
  protocol to finish or undo the batch.

## Reproduction / trigger
1. `a_branch_create` a child; write enough keys that a merge set has, say,
   50 puts.
2. Constrain the pool (small `pool_pages`, or fault one
   `a_pool_alloc`/`malloc`) so the 30th put of the merge batch fails.
3. `a_branch_merge(src, dst_named, NULL, NULL)` returns `A_ERR_BUSY`;
   `a_branch_get` on the dst head returns pre-merge values (head not
   migrated) while `b_snap_at_branch`-shaped AS-OF at the merge tx
   returns the 29-put partial state; the next `a_branch_put` on the branch
   inherits the partial tree, permanently.

## Suggested fix
Make the batch atomic the way the engine already knows how to: build the
whole merged version set on a scratch base first (or stage the op list
and apply it via a single-root swap — e.g. apply all puts/deletes at `tx`
into a private chain, and only on full success install the final snap +
migrate the pin). Minimal alternative that preserves the contract's
*observable* semantics: on failure, unwind by deleting the batch's keys
back at the same `tx` is not sound under COW; instead pre-flight the
allocations (the failure sources are `a_pool_alloc`/`malloc` — a
dry-run count against `a_pool_*` capacity and one upfront `malloc` for
the ASnap) so the loop cannot fail mid-batch, and re-run the whole batch
on retry rather than returning half-applied.
