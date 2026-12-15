# BUG-alpha-storage-31: online backup stalls the writer 466-1660ms at a 41MB db — the <100ms gate has no owner in the alpha plan
**Area:** storage/backup | **File:** src/storage/backup.c (a_backup_online) | **Severity:** medium (availability, not correctness) | **Status: OPEN — found by Agent B's Part-E bench_backup_stall; the gate (<100ms) fails at HEAD with no plan owner**

## The measurement
The online-backup stall bench: 466-1660ms of writer-visible stall at
a 41MB database — the copy runs INLINE on this single-threaded host,
so the writer waits for the whole backup window. The alpha plan's
Part-E gate demands <100ms.

## The honest note
The alpha plan (docs/ALPHA-PLAN.md) never assigned this gate an
owner item — A2/B1/B2/C* do not touch backup.c. The bench measured
it, the gate fails, and the number is now the baseline of record.

## The fix direction
Yield-pointed copying (the backup loop calls the env's clock and
yields to the commit path every N pages), or the snapshot-based copy
(the COW tree already gives a stable snapshot — the copy can run
against the pinned snapshot's pages instead of blocking the writer's
commit). Single-threaded hosts need the yield law; the snapshot law
is the better fix.

Owner: the next storage wave (with the recovery-churn item — both
live in the backup/replay path).
