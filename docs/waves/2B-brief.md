WAVE 2B BRIEF — B3: the blob version-fanout contract (F5's real fix)

You are the v2.1.2 wave-2B agent for Alecto (git; check log for HEAD).
SPAWN CONDITION: only after wave 1B (B2) lands — you own the same
files (src/storage/blob.c, src/sim/sim_vals.c's blob axis) and build on
their outcome. The other in-flight agents own session.c/test_session.c
(B7) and the consensus/txn files (2A/B12) — DO NOT TOUCH THOSE.

READ FIRST: docs/V2.1.2-PLAN.md's B3 entry; the F5 verdict in the
v2.1.1 wave-6 commit (the mechanism: a 64KB blob commits ~2,730
lane-row version snaps; the blob db is gc_manual=1 and nothing GCs it
— 171K snaps / 483K blocks at 63 back-to-back puts; the harness
survives only because its window is short; the first checkpoint's
full-GC mark walks the pile = the wedge). Then: src/storage/blob.c
(the put path, the host-cadence hook), src/storage/db.c (gc_manual's
contract, the commit-side trigger, db_gc_internal's retention drop),
src/sim/sim_vals.c's blob axis (the W1D_F5CKPT knob, the window
budgets), the v2.1.1 gauntlet's sess/bk dbs for the pattern.

THE CONTRACT QUESTION: who owns the blob db's version retention?
Three candidates (the plan's list), measure first, land the winner:
(a) the blob db stops being gc_manual — the commit-side trigger
    bounds it; BUT the DST owns the expansion window's reclaim
    timing (gc_manual exists because the auto-GC raced the window).
(b) blob.c drives its own GC cadence per put batch (it already owns
    a host-cadence hook: btx_flush's a_db_maybe_checkpoint call) —
    add the matching a_db_gc cadence: bounded, driven by put-batch
    count, NOT by wall clock.
(c) re-budget the window on VERSION COUNT (n ops or nsnaps), not WAL
    bytes — the window's "a few MB of WAL" budget was the wrong
    metric; the snap fanout is what eats the file.
Measure: put-rate vs snap-fanout vs file growth vs the harness's
window for each candidate; the winner is the one where a LONG blob
soak keeps the file bounded WITHOUT the harness's window crutch.

THEN THE MARK STORM: with the fanout bounded, the first checkpoint's
mark walks a bounded pile. Prove it by arming W1D_F5CKPT=4194304 on
the FIXED contract and running the F5 repro — if THAT goes green, the
F5 finding RETIRES from "workload contract" to "closed" (the plan's
wave-2A success criterion).

GATES (machine law: nice 19, ulimit -v 2000000 for sim_vals,
timeout 2700, ONE process):
1. The duration gate that would have caught F5: a long blob soak
   (thousands of 64KB puts, back-to-back, no window crutch) with the
   file (alloc_top) BOUNDED — the v2.1.1 scratch repro
   (/tmp/alecto-blob_ckpt_repro2.c, REPRO_N=4000-class shapes) is
   the template; build the gate INTO the harness (a new W1D axis or
   an extended window — your choice, classify the knob in
   scripts/audit-knobs.sh if you add one).
2. W1D_F5CKPT=4194304 GREEN on the fixed contract (the F5 repro) —
   or the honest residual with its mechanism if the mark storm needs
   more than the fanout fix.
3. The default battery's sim_vals green (zero FAILs — the count is
   speed-dependent); test_tx byte-identical; 1B's W1D_BCRASH axis
   still green if it landed.
4. Determinism reruns byte-identical.

REPORT: the contract verdict with the measured table (candidates ×
metrics), the landed design, the F5 repro verdict (retired or
residual-with-mechanism), the long-soak gate numbers, byte-identity,
caps compliance, deferrals.
