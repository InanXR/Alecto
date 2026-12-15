# BUG-50: db_gc_internal counts pinned snapshots against the retention budget — unpinned mainline versions drop early
**STATUS: FIXED — v2.1.2 release wave (the flagged one-liner): pinned snapshots no longer consume the mainline retention budget (db_gc_internal step 1 skips pins like the branch-band exclusion) — pinned snaps used to starve the retain window and drop the unpinned mainline early. Gates: test_tx byte-identical, test_session/test_backup/sim_vals/sim_dbsp/selftest green.**
**Area:** storage | **File:** src/storage/db.c:188-200 | **Severity:** low

## Code
```c
188:     u32 kept = 0;
189:     ASnap* s = db->tree->snaps;
190:     while (s){
191:         ASnap* next = s->next;
196:         if (s->tx >= 0x8000000000000000ull){ s = next; continue; }
197:         if (kept >= db->cfg.retain_versions && s->pins==0) a_tree_drop_snap(db->tree, s);
198:         else kept++;
199:         s = next;
200:     }
```

## Why this is a bug
The retention law is "keep the newest retain_versions mainline versions"
(the header calls them retention slots). A PINNED snapshot (a branch base, a
scan pinned via a_tree pins, branch.c's head pins) consumes one of the
`kept` slots at line 198 even though pins make it undeletable — the pinned
snap occupies the budget, so the loop reaches `kept >= retain_versions` one
snapshot EARLY and drops the next unpinned NEWER-than-budgeted version while
older pinned ones (which the retention window was not meant to count) ride
along. The effect: with r pinned snapshots in the window, only
retain_versions - r of the genuinely newest unpinned versions survive, and
which versions fall out depends on pin placement in the tx-descending list —
retention depth silently varies with pinning instead of with configuration.
(The GC's own comment at db.c:194-195 shows the intended reading — branch
snaps must not "consume mainline retention slots" — but only the branch-band
skip implements it, not the pins==1 case.)

## Reproduction / trigger
retain_versions=2, pin the newest mainline snapshot (branch base), write two
more versions, trigger GC: the second-newest unpinned version is dropped
even though only one unpinned slot was used.

## Suggested fix
Count pinned snaps outside the budget: `if (s->pins){ s = next; continue; }`
before the kept check (or keep them and not increment kept).
