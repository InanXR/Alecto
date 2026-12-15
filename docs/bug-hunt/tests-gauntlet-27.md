# BUG-27: The AWAL_NOOP replay fix (db.c:421) has no regression test — test_backup permanently refuses to emit NOOPs
**Area:** tests/gauntlet/contracts | **File:** tests/test_backup.c:64-70, 245-247 vs src/storage/db.c:420-425 | **Severity:** medium

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
test_backup.c header:
```c
 64:  * DEFERRAL (found by inspection while writing this harness, NOT gated
 65:  * here because it is an engine bug outside the wave-2B contract
 66:  * surface): wal.c's wal_replay_cb treats AWAL_NOOP (2) as AWAL_DEL —
 67:  * db_apply_ops skips NOOPs at commit time but recovery replays them as
 68:  * deletes, so any NOOP-carrying tx diverges live-vs-restored. This
 69:  * harness therefore commits only PUT/DEL ops; the NOOP replay bug is
 70:  * reported to the orchestrator for a wave-2C fix.
```
cad_batch comment:
```c
245: /* one cadence batch: ... PUT/DEL only — see the
246:  * NOOP deferral note in the file header. */
```
The fix under test (src/storage/db.c):
```c
420:     for (u32 i=0;i<n;i++){
421:         if (ops[i].op==AWAL_NOOP) continue;   /* v2.1.1: match db_apply_ops —
422:                                                * replaying NOOP as DEL deleted
423:                                                * live keys on any NOOP-carrying
424:                                                * tx (2B's finding: restored-vs-
425:                                                * live divergence) */
```

## Why this is a bug
The NOOP-as-DELETE replay divergence was a real live-vs-restored corruption
bug; it was fixed at db.c:421 — but the only harness that could regression-
test the fix (the differential battery whose whole purpose is "restored ==
live, byte-exact") still *deliberately never writes a NOOP* (line 64-70,
245-247), and no other test in the tree commits AWAL_NOOP through a_db_commit
and then recovers. The fixed code path (`continue` on NOOP in wal_replay_cb)
is therefore 0%-covered: delete the fix and every test in the tree still
passes. This matters concretely because the engine's raft path DOES produce
NOOP-carrying entries (cluster.c:1113 proposes `AWalOp{.op=AWAL_NOOP}` for
GET/SCAN through the log), so any future replay over such a WAL (a restored
raft-node image, or a standalone db that ever logged a NOOP) walks the exact
untested branch.

## Reproduction / trigger
Revert db.c:421 to the old `else { a_tree_delete(...) }` fallthrough: run the
entire test suite — test_backup passes (it never emits NOOPs), no other test
fails. The restored-vs-live divergence class is fully regressible.

## Suggested fix
In test_backup's `cad_batch`, mix in one AWAL_NOOP op every k-th batch (the
header's deferral reason — the engine bug — is fixed now), or add a dedicated
section: commit `[PUT k, NOOP, PUT k2]` in one tx, checkpoint, backup, restore,
and assert `k`/`k2` survive byte-exact both live-recovered and restored. The
comment at 64-70 should be updated to say the fix landed and the case is now
gated.
