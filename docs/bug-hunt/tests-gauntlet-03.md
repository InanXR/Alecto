# BUG-03: t_btree's "count matches reference" scan is dead code — NULL callback, unchecked counter
**Area:** tests/gauntlet/contracts | **File:** tests/selftest.c:201-208 | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
201:     /* AS OF: old snapshots must see historical state */
202:     CHECK(t->nsnaps > 1, "versions exist");
203:     /* scan the full range: count matches reference */
204:     {
205:         u64 cnt=0;
206:         /* row-level scan via db-like callback: use a_tree_scan with leaf fn */
207:         a_tree_scan(t, a_tree_snap_latest(t), 0, A_U64_MAX, NULL, &cnt);
208:         CHECK(a_tree_count(t, a_tree_snap_latest(t)) == (u64)ref.n, "tree count %llu vs ref %d",
209:               (unsigned long long)a_tree_count(t, a_tree_snap_latest(t)), ref.n);
210:     }
```

## Why this is a bug
The comment claims "scan the full range: count matches reference", but:
1. The `ALeafFn` argument is `NULL` — `a_tree_scan` (src/storage/btree.c:140-243)
   only invokes `fn` when non-NULL (`if (fn && fn(...))`), so no row is ever
   counted and `cnt` stays 0.
2. `cnt` is never asserted anyway — the CHECK that follows uses
   `a_tree_count` (a different, O(n) metadata walk), not the scan.
3. The leaf-range scan path itself is therefore never functionally verified in
   the fuzz test: the 20k-op fuzz only checks `a_tree_get` point reads plus the
   final `a_tree_count`. A scan that visits the wrong key range ([from,to)
   windowing in `an_find`/the `to` bound at btree.c:166-168) or drops leaves
   (the historical 3C bug class this very comment references) would not be
   caught here.

## Reproduction / trigger
Break the `to` computation in `a_tree_scan`'s leaf path
(`while (to < pg->h.n && keys[to] <= chi) to++;` → `<= chi-1`). Every point read
and the count still pass; nothing in selftest notices the scan truncation.

## Suggested fix
Pass a real leaf callback that sums `to-from` into `cnt`, then
`CHECK(cnt == (u64)ref.n, "scan rows ...")` next to the `a_tree_count` check —
which also finally exercises the [from,to) window on a multi-leaf tree.
