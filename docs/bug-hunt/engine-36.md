# BUG-36: txn intent rows live in another group's snapshot range — a group-range snapshot install wipes coordinator-owned rows
**STATUS: DEFERRED — design item intersecting the landed B13/B18 intent-arbitration machinery: the fix is a dual-range wipe or an intent-band key-layout migration (group_range's single contiguous [lo,hi] cannot express the folded 0xA band), a txn-wave-scale change, not a backlog one-liner.**
**Area:** tx/consensus | **File:** src/consensus/cluster.c:16-26 (shard_of) + 266-270 (group_range) + 286-303 (install wipe) vs include/txn.h:84 | **Severity:** medium

## Code
```c
16: u32 a_cluster_shard_of(u64 k, u32 n_groups){
17:     if (n_groups <= 1) return 0;
23:     if ((k >> 60) == 0xAull) k ^= 0xA000000000000000ull;   /* intent fold */
24:     u64 w = A_U64_MAX / n_groups + 1;
25:     return (u32)(k / w);
26: }
```
Physical row key (include/txn.h):
```c
84: static inline u64 a_txn_intent_key(u64 k){ return k ^ 0xA000000000000000ull; }
```
Group snapshot ranges (cluster.c):
```c
266: static void group_range(ANode* n, u32 gi, u64* lo, u64* hi){
267:     u64 w = A_U64_MAX / n->cfg.n_groups + 1;
268:     *lo = (u64)gi * w;
269:     *hi = (gi+1 < n->cfg.n_groups) ? ((u64)(gi+1)*w - 1) : A_U64_MAX;
270: }
```
Snapshot install wipes the whole range before reinstall:
```c
292:     if (a_db_scan(n->db, lo, hi, 0, range_delete_cb, &del)!=A_OK){...}
299:     for (u32 i=0;i<del.len/8 && !del.oom;i++){ a_db_apply(n->db, tag, 1, &op) ... }  /* AWAL_DEL per key */
```

## Why this is a bug
The intent fold routes intent rows (top nibble 0xA) through the raft of the
PLAIN key's group, but the row's PHYSICAL key keeps the 0xA nibble — which lies
inside a different group's contiguous range whenever n_groups ≥ 2 (with
n_groups=2, 0xA000... ≥ 2^63, i.e., group 1's range, while the plain key lives
in group 0). The owning-by-range group's snapshot builder
(io_snapshot_build → a_db_scan of ITS range) collects those intent rows at ITS
last_applied point, and any install (load_snapshot_file /
io_snapshot_install) wipes the entire range and reinstalls from that snapshot —
deleting intent anchor/vrow rows that group 0's raft committed AFTER group 1's
snapshot point. A live txn coordinator then reads its own staged rows as
missing: staged values vanish, resolve-time anchor re-validation
(resolve_anchors_hold) spuriously fails, and committed-intent fallbacks break.
group_range and a_cluster_shard_of disagree for the whole 0xA band: the
"colocation" fix at line 23 addressed routing but not range-ownership.

## Reproduction / trigger
n_groups=2 cluster: run a txn staging intents on a group-0 key (rows land at
0xA...|k, group 1's range), force group 1 to snapshot and then reinstall
(restart, resync, or catch-up snapshot install); the coordinator's intent rows
regress/vanish.

## Suggested fix
Make group_range apply the same 0xA fold for range purposes (treat 0xA-band
keys as part of the folded group's range for snapshot/wipe), or move intent
rows into the owning group's band (a per-group marker nibble instead of a
global 0xA).
