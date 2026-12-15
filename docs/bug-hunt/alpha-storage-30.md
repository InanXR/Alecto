# BUG-alpha-storage-30: a_branch_diff/merge materializes both branches plus the referee fully in RAM — merges over large keyspace OOM-fail (loudly) with no spilling, streaming, or cap
**Area:** storage | **File:** src/storage/branch.c:585-623 (BVec/b_collect), 769-806 (three BVecs live at once) | **Severity:** low

## Code
```c
// src/storage/branch.c:585-600 — the collector: unbounded parallel arrays:
typedef struct BVec { u64* k; u64* v; u32 n, cap; int oom; } BVec;

static int bvec_push(BVec* b, u64 k, u64 v){
    if (b->n == b->cap){
        u32 nc = b->cap ? b->cap*2 : 64;
        u64* nk = (u64*)realloc(b->k, (size_t)nc*8);
        ...
    }
    ...
}

// src/storage/branch.c:619-623 — the scan feeding it:
static int b_collect(ATree* t, const ASnap* head, BVec* out){
    int rc = a_tree_scan(t, head, 0, A_BRANCH_BAND-1, bleaf_cb, out);
    ...
}

// src/storage/branch.c:769-806 — the merge holds THREE of these plus the
// output vectors, all live simultaneously:
    BVec S = {0}, D = {0}, B = {0};
    rc = b_collect(t, b_slot_head(t, ss), &S);       // entire src branch
    if (rc == A_OK) rc = b_collect(t, b_slot_head(t, ds), &D);   // entire dst
    if (rc == A_OK) rc = b_collect(t, base, &B);     // entire referee
    ...
    BVec P = {0}, X = {0};                           // + the apply set
```

## Why this is a bug
The merge/diff data plane buffers the **entire user keyspace** of three
snapshots — 16 bytes per row × row count × 3, plus the output vectors —
before a single key is compared. For the database class this engine
targets (the sim harnesses run 10⁵–10⁷ rows; production proportionally
more), that is gigabytes of transient allocation on a code path the
header describes as a routine branch operation:

* `a_branch_merge` on two 100M-row branches needs ~4.8 GB for S/D/B
  before any merge logic runs — on a `nice`d, `ulimit -v`-capped daemon
  (the exact regime the gauntlet machine law imposes), the realloc fails
  and the merge returns `A_ERR_NOMEM` — *loud*, to the module's credit,
  but a hard wall: the operation is impossible at any size where it
  matters, and the only fallback is the operator re-implementing the
  merge externally.
* The doubling growth (`cap*2`) also transiently holds the old and new
  arrays (realloc copies), so peak is ~2x the live set per vector — the
  wall arrives at half the naive estimate.
* The identical pattern was flagged and accepted as a known defect on the
  query side (net-query-47: "parallel.c — non-aggregate shards buffer
  their entire output in RAM; the 'streaming' contract degrades to
  full-result materialization"); branch.c is the storage-side twin, with
  the aggravation that its inputs are *snapshots the engine already has
  sorted on disk* — the sort-merge could stream three cursors with O(1)
  memory (each side is a leaf-ordered scan), and the three-way walk
  (branch.c:779-804) is already written as a merge of sorted arrays; only
  the materialization is in the way.

Note this composes with alpha-storage-23 (indirect cells ride along as
raw locators) and alpha-storage-04 (the version pile inflating the
branches being collected).

## Reproduction / trigger
1. Populate the mainline with 20M rows in one band (or set an
   `ulimit -v` matching the daemon law); create a branch, write a few
   rows on each side.
2. `a_branch_merge(db, branch, 0, NULL, NULL)` → `A_ERR_NOMEM` (or the
   process OOMs before the guard fires, since three BVecs grow
   independently and `bvec_push`'s failure path frees only on the
   caller's cleanup — which `a_branch_merge` does correctly on rc).
3. Diff is the same wall at half the footprint.

## Suggested fix
Stream the walk: run the three `a_tree_scan`s concurrently with
leaf-cursor plumbing (btree.c's scan is already a stack-driven descent
over sorted leaves — a three-cursor "merge iterator" over `[0,
A_BRANCH_BAND)` visits the union of keys in ascending order with O(depth)
memory), and drive the existing three-way decision logic (branch.c:
779-804) key-by-key. The apply sets P/X can likewise stream: for the
named-dst path, `b_apply_named` already consumes per-key ops; for the
mainline path, chunk commits as the walk produces them (which also
shrinks the alpha-storage-24 window). No semantic change — the decision
function is already a streaming merge wearing a materialization costume.
