# BUG-alpha-storage-04: Branch-band snapshots are exempt from retention pruning — every branch version lives forever, contradicting the pin-migration contract and growing the file without bound
**Area:** storage | **File:** src/storage/branch.c:54-58 (contract) × src/storage/db.c:307 (the skip) | **Severity:** high

## Code
```c
// src/storage/branch.c:54-58 — the module's own contract:
 *   2. The HEAD snap: the branch's last write (or the base snap until the
 *      first write). Pinned (pins=1); the pin MIGRATES forward on
 *      each write (new head pinned, previous head unpinned), so exactly
 *      the current head is protected from GC retention pruning while
 *      old branch versions age out like any other MVCC versions.

// src/storage/db.c:300-322 — db_gc_internal step 1 (retention pruning):
    u32 kept = 0;
    ASnap* s = db->tree->snaps;
    while (s){
        ASnap* next = s->next;
        /* Branch-band snaps (tx >= 0x8000..., include/branch.h) are pinned
         * by branch.c and managed by branch lifetime — they must not
         * consume mainline retention slots (63 branches x 2 pins would
         * starve a retain_versions=32 mainline window to zero). */
        if (s->tx >= 0x8000000000000000ull){ s = next; continue; }   // ← ALL band snaps skipped, pinned or not
        if (s->pins){ s = next; continue; }
        ...
        if (kept >= db->cfg.retain_versions) a_tree_drop_snap(db->tree, s);
        else kept++;
        s = next;
    }

// src/storage/db.c:334-335 — step 2 still marks from EVERY snap:
    for (ASnap* s2 = db->tree->snaps; s2; s2 = s2->next)
        mark_node(db->pool, live, s2->root, s2->depth);
```

## Why this is a bug
The branch module's pin-migration protocol exists for exactly one purpose:
when a branch write unpins its previous head, retention is supposed to age
that version out "like any other MVCC version". **No code path ever does.**
db_gc_internal's retention step skips *every* snap with `tx >= 0x8000...` —
pinned base, pinned head, and all unpinned intermediate versions alike —
and the only other remover of band snaps is `b_band_strip` at
`a_branch_drop`. The two modules' contracts have drifted apart:

* **Unbounded version pile:** a named branch doing 1M writes mints 1M
  snapshots, each with its own COW root. None is ever dropped until the
  whole branch is dropped. At ~4 COW pages per put, a 100 MB working set
  under 1M branch writes retains ~4M pages (~16 GB) of dead versions — the
  freelist rebuild at every checkpoint marks them live, so the data file
  grows monotonically and *no* checkpoint, tick, or `a_db_gc` ever
  reclaims a single dead branch version. This is the branch-flavored
  replay of the v2.1.1 "F5 wedge" (blob.c's B3 header documents the
  mainline version of exactly this failure) — but for bands there is no
  cadence owner at all: `gc_manual` or not, commit-triggered or not, band
  snaps are untouchable.
* **GC cost:** every `db_gc_internal` (commit-triggered, tick-triggered,
  or checkpoint) walks *all* snaps' roots in step 2 — the mark set is
  block-deduplicated, but the dead-version pages keep the file (and the
  mark walk) proportional to the *total version history* of every live
  branch, forever.
* **The pins are load-bearing for nothing:** the base pin and the head-pin
  migration protect snaps that the skip already protects; meanwhile
  `a_db_nsnaps` (rendered by sys.txns) and the `gc_next` auto-GC cadence
  count the never-prunable pile, so a branch-heavy node's commit path
  crosses `nsnaps >= gc_next` on every commit and runs a full mark/sweep
  that can reclaim nothing from the majority of the list (the documented
  `gc_next` back-off mitigates frequency, not the O(history) mark cost).

Severity rides on the module's own documentation: branch.h/branch.c sell
branching as O(1) with normal MVCC aging ("dropping un-pins and lets GC
reclaim pages unique to the branch" — even drop only *un-pins*), while the
implementation accumulates the complete version history of every branch
for the process lifetime.

## Reproduction / trigger
1. `a_branch_init_mainline(db)`, `a_branch_create(db, "b", 0, 0, NULL)`.
2. Loop `a_branch_put(db, bid, k, v)` 100K times over a ~1K-key space
   (`retain_versions` irrelevant).
3. Call `a_db_gc`/`a_db_checkpoint` repeatedly: `a_db_nsnaps` never drops
   (check `sys.txns`/`a_debug_nsnaps`), `a_db_freelist_n` stays ~0, and
   the db file grows ~4 pages per put (watch `a_pool_alloc_top`). Dropping
   the branch is the only thing that ever reverses it.

## Suggested fix
Retention must apply per-band, with the pins doing the protecting (which
is what the pins are *for*): in db_gc_internal step 1, replace the blanket
skip with "keep the pinned snaps (base+head), prune each band's unpinned
snaps beyond `retain_versions`", e.g. track a per-band-tx-byte `kept`
counter (the band byte is `s->tx >> 56`) so each branch keeps its own
window. Minimal alternative while db.c is frozen-ish: branch.c's write
paths (`a_branch_put`/`a_branch_del`/`b_apply_named`) can prune their own
band — after the pin migrates, drop unpinned snaps of this band beyond
`retain_versions` via `a_tree_drop_snap` (the same law db.c applies to the
mainline). Either way, branch.c:54-58's "age out like any other MVCC
version" must become true.
