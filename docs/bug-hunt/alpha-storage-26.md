# BUG-alpha-storage-26: Two different "mainline floors" — btree.c/db.c exclude tx bytes 0x80..0xFF while branch.c's B_TX_FLOOR excludes only 0x81..0xBF, so the modules disagree on what a mainline snapshot is
**Area:** storage | **File:** src/storage/btree.c:262-264 × src/storage/branch.c:135,213-217,255-265 | **Severity:** low

## Code
```c
// src/storage/btree.c:255-265 — the engine's mainline resolver:
ASnap* a_tree_snap_latest_mainline(ATree* t){
    /* Branch writes live in disjoint high tx bands ((0x80|b)<<56|seq —
     * include/branch.h), which sort above every mainline version ... */
    for (ASnap* s = t->snaps; s; s = s->next)
        if (s->tx < 0x8000000000000000ull) return s;      // ← floor 0x80<<56
    return NULL;
}
// (db.c:307's GC band-skip uses the same 0x80<<56 floor.)

// src/storage/branch.c:135 — the branch module's own floor:
#define B_TX_FLOOR   0x8100000000000000ull   /* smallest branch band byte (0x81<<56) */
// src/storage/branch.c:213-217 — and its resolvers use it:
static ASnap* b_head_mainline(ATree* t){
    for (ASnap* s = t->snaps; s; s = s->next)
        if (s->tx < B_TX_FLOOR) return s;                 // ← floor 0x81<<56
    return NULL;
}
// b_snap_at_branch (branch.c:258) uses the same B_TX_FLOOR for "mainline snaps".
```

## Why this is a bug
The two modules that share one snap list define "mainline" with two
different constants. Any snapshot whose tx lands in
`[0x8000000000000000, 0x80FFFFFFFFFFFFFF]` (top byte exactly 0x80) is:

* **non-mainline** to btree.c/db.c — skipped by
  `a_tree_snap_latest_mainline` (so by `a_db_get(asof=0)`,
  `a_db_scan`, `a_db_checkpoint`'s root choice) and skipped by the GC's
  retention pass as a "branch-band" snap (never pruned);
* **mainline** to branch.c — returned by `b_head_mainline` (so by
  `a_branch_snap(mainline)`, `b_info(mainline)`, merges into/out of the
  mainline, and `a_branch_gc_roots`' first root) and accepted by
  `b_snap_at_branch` as a mainline as-of base.

No code today *writes* a snap in that range — named-branch bands start
at 0x81 (`b_band_base(id) = (0x80|id)<<56`, id ≥ 1), and the engine's
ver_seq/group tags stay far below — which is exactly why the divergence
survived: it is a latent inconsistency between two modules' invariants
over the same list, with the disagreement band sitting precisely where
one of them thinks "branch" and the other thinks "mainline".

The failure needs only one plausible producer of a 0x80-byte tx:
* a future/extended group tag (the tag layout is `(g<<56)|index` —
  g = 0x80.. would be a 129+-group cluster; the header caps at 8 today),
* any module adopting the branch.c comment's own scheme for "band 0" (the
  `0x80|b` arithmetic makes byte 0x80 the *mainline's* band byte —
  anything that ever stamps a mainline marker snap at `0x80<<56` per that
  scheme lands in the disagreement window), or
* a hand-installed/debug snap.

Given a snap at byte 0x80: the GC never prunes it (db.c treats it as a
band snap) while branch.c's merges treat it as the *current mainline
head* — a checkpoint then writes a *different* root than the one merges
published against, and `a_db_get(asof=0)` (btree.c floor) disagrees with
`a_branch_snap(0)` about what the mainline even is. All reads through
the two surfaces silently diverge.

## Reproduction / trigger
Constructive: install a snap at tx `0x8000000000000005` via the same
`b_snap_install` mechanism branch.c uses (or a debug hook), with a
plausible root/depth. Then: `a_tree_snap_latest_mainline` skips it;
`b_head_mainline` returns it; `a_db_checkpoint` names the btree.c choice
while `a_branch_merge(_, 0, …)` diffs against the branch.c choice — the
two modules' "mainline" are different trees.

## Suggested fix
One constant, one definition: lift `B_TX_FLOOR` to the engine floor
(`0x8000000000000000ull`) in branch.c — or better, define
`A_BRANCH_TX_FLOOR` in branch.h/btree.h once and have
`a_tree_snap_latest_mainline`, `b_head_mainline`, `b_snap_at_branch`, and
db.c's GC skip all cite it. (If the 0x80-byte band is genuinely reserved
for "mainline markers" per the `0x80|b` scheme, then btree.c/db.c's floor
is the correct one and branch.c's 0x81 is the bug; either way they must
not disagree.)
