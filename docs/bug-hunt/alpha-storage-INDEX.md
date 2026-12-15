# Alpha storage/tx/backup second-pass audit — cross-module interaction bugs
**Date:** Dec 12, 2026 | **Tree:** ~/Documents/Projects/Alecto (v2.1.2 post-fix) | **Scope:** catalog × version-chains × GC, branch × MVCC × GC, backup × WAL × GC, txn × raft-apply × session-rows, variant/vpage × storage, ledger
**Exclusions honored:** the 226 previously-documented findings (docs/bug-hunt/) are not duplicated; WIP files (src/consensus/*, src/storage/wal.c, pool.c, db.c) are cited read-only as interaction counterparts, never as the report's primary site.

## Tally: 30 bugs (alpha-storage-01 .. alpha-storage-30)

| # | Severity | One-line | Primary file |
|---|----------|----------|--------------|
| 01 | critical | B12 sweep deletes a named COMMITTED txn's vrow but keeps its status → every later writer of that key aborts forever (no writer-side fallback exists) | src/tx/txn.c |
| 02 | high | a_vpage_mark ignores its a_hmap_put failures → sweep frees live vpage blocks (U7's class survived the U7 fix in the callee) | src/storage/vpage.c |
| 03 | high | Per-instance catalog req counters under one fixed client id: a re-opened catalog's submits hit the node dedup table — phantom acks, DDL never enters the log, A_OK returned | src/storage/catalog.c |
| 04 | high | Branch-band snaps are exempt from retention — every branch version lives until drop; file and mark cost grow without bound; the pin-migration contract is dead code | src/storage/branch.c |
| 05 | high | Backup page verifier knows only the two btree magics/CRC offset — the first vpage block below ckpt_top fails the backup as A_ERR_CORRUPT on a healthy db | src/storage/backup.c |
| 06 | high | a_backup_online on a raft-mode source silently skips the WAL export (raftlog-* is not wal-*) — a stale checkpoint copy blessed with A_OK | src/storage/backup.c |
| 07 | medium | pub_batch_classify reports A_OK over merely-PROPOSED publishes; deposition loses them; the B12 sweep then refuses the txn forever (retention + pending-slot leak) | src/tx/txn.c |
| 08 | medium | The B13 ack-time un-commit is observable: readers serve the committed value through the intent path before the ABORTED overwrite lands | src/tx/txn.c |
| 09 | medium | The B4/B5 vrow mask revoked the header's 64-bit-collision premise — a 48-bit vrow/anchor alias permanently aborts every writer of the aliased key | src/tx/txn.c |
| 10 | medium | Reader-side resolve conflates read errors with absence (status_row_load/have_vrow) → stale/absent answers, returned A_OK, for durably-committed txns | src/tx/txn.c |
| 11 | medium | Writer-side same conflation: a transient read error at stage/ack aborts a committable txn or un-commits a committed one | src/tx/txn.c |
| 12 | medium | t_leader_ready_all_groups never checks group 0 (the txn's own status/spill band) — its comment says "every shard group this txn's rows land in"; split-leader clusters stall | src/tx/txn.c |
| 13 | medium | b_apply_named has no rollback — a mid-batch failure leaves a partial merge visible at the branch's own tx, and all later writes chain from it | src/storage/branch.c |
| 14 | medium | b_key_ok's "user keyspace only" misses the catalog/blob/session bands; merges then publish the forged band rows durably into the mainline | src/storage/branch.c |
| 15 | medium | The catalog discards the counter-row read's rc — a transient error reallocates id 1 and wipe-overwrites the live table 1 | src/storage/catalog.c |
| 16 | medium | No name-uniqueness check in create_table — duplicate names accepted; lookup silently binds the lowest id forever | src/storage/catalog.c |
| 17 | medium | bk_open_cfg pins retain_versions=4096 — restores of >4096-tx windows silently break the documented AS OF law | src/storage/backup.c |
| 18 | medium | The 64K-page "never evicts" assumption breaks past MAXTX scale — verify/restore/frontier replays evict dirty pages and physically mutate the backup dir | src/storage/backup.c |
| 19 | medium | Standalone-mode opens drag a WAL into the backup dir: uring probe writes to the exported segment + wal-0000 creation — verify/frontier mutate what they measure | src/storage/backup.c |
| 20 | medium | Restore-in-place: the first checkpoint/write through the returned handle rotates (deletes) the backup's exported tail | src/storage/backup.c |
| 21 | medium | a_txn_put's band guard covers only 0xA/0x7F00-0x7F01 — catalog/blob/branch/session keys ride the replicated txn path unguarded | src/tx/txn.c |
| 22 | medium | a_branch_create's rollback assumes "commit failed = nothing happened" — an engine-15-class unknown-durability failure leaves a durable phantom descriptor | src/storage/branch.c |
| 23 | medium | Branch diff/merge is value-blind for bit-63 indirect cells — identical content conflicts, merges transplant vpage locators, a_branch_get leaks engine internals | src/storage/branch.c |
| 24 | medium | Mainline merges land in fixed 32-op chunks — non-atomic across chunks, no in-progress marker; the engine's own group_ops cap is ignored | src/storage/branch.c |
| 25 | medium | a_tree_scan walks an unpinned ASnap across public callbacks — a committing callback triggers the auto-GC, which frees the snap and recycles the pages under the walk | src/storage/btree.c |
| 26 | low | Two "mainline floors" (btree.c/db.c: 0x80<<56 vs branch.c B_TX_FLOOR 0x81<<56) — the modules disagree on what a mainline snapshot is | src/storage/btree.c |
| 27 | low | BConflictFn carries no presence flags — a src DELETE is indistinguishable from a src put-of-0, so value-based conflict policies cannot be written correctly | src/storage/branch.c |
| 28 | low | cat_get_blob reports A_ERR_CORRUPT for the legal mid-DDL in-flight window (header applied, chunks not) while lookup masks the same state as absent | src/storage/catalog.c |
| 29 | low | The durable mainline marker descriptor is written once, never refreshed — its recorded root points at blocks the GC long since reclaimed | src/storage/branch.c |
| 30 | low | Branch diff/merge materializes both branches plus the referee fully in RAM (three unbounded BVecs) — merges over large keyspaces OOM; the walk is already a streaming merge | src/storage/branch.c |

## Deliberate non-findings (audited, no bug)
* **Ledger conservation (task Q6):** the invariant holds by construction at
  every transition (reserve/post/void book both sides symmetrically);
  `a_ledger_check_conservation` runs at settle in the harnesses; the
  credit/debit halves ride ONE atomic txn so "credit commits, debit
  fails" is unreachable; the B5 gauntlet redesign already replaced the
  spin-budget shape with the pump+deadline model, and a deadline abort
  voids the reserve (the shadow's pending also counts in conservation).
* **Catalog rows at DROP:** descriptor rows are DEL'd and age out through
  ordinary retention; the meta-blob cascade is the documented caller
  contract (Wave-2 hook), not a new bug.
* **Branch band interleaving:** two branches writing the same key range
  chain correctly — per-band tx spaces are disjoint and snap_pred resolves
  each band's head first (verified by construction through the
  tx-descending list invariant).
