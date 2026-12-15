# BUG-alpha-storage-27: a_branch_merge's conflict callback cannot distinguish a src DELETE from a src put-of-0 — BConflictFn carries no presence flags
**Area:** storage | **File:** src/storage/branch.c:669,777-804 (× branch.h:67-72 vs branch.h:63-65) | **Severity:** low

## Code
```c
// src/storage/branch.h:67-72 — the merge contract:
 * three-way merge src->dst using their common ancestor base as referee:
 *   keys changed only on src apply to dst; keys changed on both sides call
 *   `conflict` (NULL = src wins).

typedef int (*BConflictFn)(void*, u64 k, u64 src_v, u64 dst_v);   // branch.c:669
                                                            // ← values only, no in_src/in_dst flags

// src/storage/branch.c:786-804 — pass 1, where the ambiguity is born:
        u64 vs = in_s ? S.v[i] : 0;      // ← src ABSENT is reported as value 0
        u64 vd = in_d ? D.v[j] : 0;
        ...
        if (dst_ch){
            if (in_s == in_d && (!in_s || vs == vd)) continue;   /* converged */
            if (conflict && conflict(ctx, key, vs, vd) != 0) continue;  /* dst wins */
        }
        /* src wins this key */
        if (in_s) rc = bvec_push(&P, key, vs);      // ← src present: PUT
        else if (in_d) rc = bvec_push(&X, key, 0);  // ← src ABSENT: DELETE

// contrast branch.h:63-65 — the DIFF surface, which does it right:
typedef int (*ABranchDiffFn)(void* ctx, u64 k, int in_a, int in_b, u64 va, u64 vb);
```

## Why this is a bug
For a key deleted on src and modified on dst (the classic both-changed
conflict), pass 1 calls `conflict(ctx, key, 0, dst_new)` — with
`src_v = 0` because `vs` is zero-filled when `in_s` is false. The
callback receives the *identical* arguments it would receive for a src
that wrote the literal value 0 over dst's modification. The decision the
contract assigns to the callback — "returns 0 = apply src, nonzero = keep
dst" — is therefore under-determined for deletes:

* a value-based policy ("higher balance wins", last-writer-by-value
  comparators, the natural policies for the financial/ledger data this
  engine targets) will treat a legitimate **delete** as a write of 0 —
  e.g. "keep the larger value" resolves a src-delete against a dst=50
  edit as "keep 50" even when the operator's policy is "src's deletes
  win" (which is indistinguishable from "src's zeros win", or vice
  versa);
* a policy that returns 0 ("apply src") is correct by accident
  (the key lands in X and is deleted); a policy that inspects `src_v`
  to *decide* cannot be written correctly at all;
* the module's own diff API (`ABranchDiffFn`) passes `in_a`/`in_b`
  precisely because presence is a separate axis from value — the merge
  callback dropped that axis, and the asymmetry between the two public
  callbacks in the same header is the proof of the omission rather than
  a design choice.

Note this composes with alpha-storage-23: for indirect cells, `vs`/`vd`
are locators, so a delete-vs-modify conflict is
`conflict(key, 0, <opaque locator>)` — doubly uninterpretable.

## Reproduction / trigger
1. Base: k=1 on mainline. Branch: delete k. Mainline: set k=50.
2. `a_branch_merge(db, branch, 0, my_conflict, ctx)` where
   `my_conflict` implements "the side with the larger value wins":
   receives (k, 0, 50) → keeps 50, though the same callback receiving a
   genuine src-write of 0 must (and does) also keep 50 — the operator
   cannot encode "deletes always win" or "deletes always lose", only
   "0 vs v".

## Suggested fix
Extend the callback signature with presence bits (the diff callback's
shape), keeping the old one as a compatibility wrapper if ABI matters
(the header is frozen-by-discipline — batch with the next contract
thaw):

```c
typedef int (*BConflictFn)(void* ctx, u64 k,
                           int src_present, u64 src_v,
                           int dst_present, u64 dst_v);
```
and pass `in_s`, `in_d` from pass 1 (they are already computed at
branch.c:786-787 — the fix is plumbing, not new state).
