# BUG-alpha-storage-29: The durable mainline "marker" descriptor is written once and never refreshed — its recorded root points at blocks the GC has long since reclaimed, so any interchange consumer follows it into dead storage
**Area:** storage | **File:** src/storage/branch.c:69-87 (contract), 365-381 (the one-time write), 331-344 (b_info vs the row) | **Severity:** low

## Code
```c
// src/storage/branch.c:69-87 — what descriptor rows are for:
 * 3. The descriptor row (durable, see below) records the immutable
 *    FORK triple (parent head at creation) so the fork point survives
 *    crashes and is replicated in raft mode.
 ...
 * The registry (per-process, below) is the reader-of-record for live
 * branch state; rows are the durable interchange format.

// src/storage/branch.c:365-381 — the mainline marker: written exactly once,
// guarded by the row's own existence, and never updated again:
    u64 v = 0;
    if (a_db_get(db, b_lane_key(0,0), &v, 0) != A_OK){
        ABranchInfo bi;
        memset(&bi, 0, sizeof bi);
        bi.id = 0; bi.parent_id = 0;
        bi.base_tx = head->tx; bi.root = head->root; bi.depth = head->depth;
        AWalOp ops[B_DESC_LANES];
        b_desc_ops(&bi, AWAL_PUT, ops);
        rc = b_commit(db, B_DESC_LANES, ops);
        if (rc) return rc;
    }
    reg->inited = 1;

// (b_lane_key(0,0) is written by nothing else — grep: the only PUT of the
// mainline lanes in the tree is this block; the mainline head advances
// with every commit, and nothing re-pins or re-writes the recorded root.)
```

## Why this is a bug
The named branches' descriptor rows are honest — they record an immutable
fork triple, and `a_branch_decode` consumers are meant to read them as
such. The **mainline** descriptor (id 0) is a different thing wearing the
same format, and it lies:

* It is written once, at `a_branch_init_mainline` time, with the
  **then-current** head's `(base_tx, root, depth)`.
* The mainline head moves with every commit; the recorded root is
  neither pinned nor re-registered. The ordinary retention/GC machinery
  that governs the mainline has no idea the row claims to name a root:
  after the first `a_db_checkpoint` (or retention pass), the blocks under
  the recorded root are dead — swept into the freelist and recycled.
* The header nonetheless sells rows as "the durable interchange format"
  — and for id 0 the decoded `ABranchInfo` is structurally
  indistinguishable from a named branch's: `{id:0, parent_id:0,
  base_tx: <ancient>, root: <dead>, depth: …}`. Any consumer of the
  interchange surface (a recovery hook re-materializing state — the
  exact "ORCHESTRATOR wiring" branch.c:66-69 says will read these rows; a
  replication/inspection tool; the Wave-2 cascade the header defers)
  that follows `bi.root` on the mainline row dereferences a recycled
  block: at best an `A_ERR_CORRUPT` from a CRC tripwire on a page now
  holding unrelated data, at worst a walk over another key's live tree.

There is also a semantics mismatch inside the module itself: `b_info`
(branch.c:331-344) serves the mainline's *current* head from the registry,
while the durable row serves the *init-time* head — the same logical
object ("branch 0's descriptor") has two different answers depending on
which surface you read, and only one of them is ever refreshed.

## Reproduction / trigger
1. Standalone db; `a_branch_init_mainline`; note the row (read the 17
   lanes back via `a_db_get` and `a_branch_decode`).
2. Write a few thousand rows; `a_db_checkpoint` (the full GC reclaims
   everything not reachable from the new meta root — the old init-time
   root's pages included, once retention drops the covering snaps).
3. Re-read the mainline descriptor lanes and follow `bi.root`:
   `a_pool_pin` returns CORRUPT or a foreign page; the row still claims
   to describe the mainline.

## Suggested fix
Pick one of two honest shapes:
* make the mainline row a pure *marker* — zero the root/depth/base_tx
  fields (or define their meaning as "unpopulated for id 0") so no
  consumer can follow them, and say so in branch.h; or
* keep the triple but make it truthful: refresh the mainline lanes at
  `a_db_checkpoint` time (the checkpoint already has the fresh mainline
  root in hand — meta_write's arguments — so piggy-backing the lane
  rewrite keeps the row within one checkpoint of reality and, with the
  below-ckpt_top freeze, always points inside the immutable region).
