# BUG-59: the settle check's aborted_seen latch is premature — the zombie re-fire's legal late commit asserted as a lost update
**Area:** sim-harness (test_sim_tx) | **File:** src/sim/sim_tx.c (w_fixups_drive + the p2 settle check) | **Severity:** high (the release battery hard-fails on a legal engine state; found as the α-3 battery's deterministic sim_tx leg failure) | **Found + fixed:** the α-3 close, 2026-12-13 | **The engine: EXONERATED — the fourth false-alarm decomposition (engine-54, seed-11, the sim_vals chain, now this)**

## The chase (every step measured)

1. The α-3 release battery failed its sim_tx leg twice, byte-identically:
   `FAIL 770: p2 seed 31337 settle check: node0 k=100000000005c
   want 4b99492ac5d430b1 got 1/3c7fe40c418e5505`.
2. The first triage misattributed it to the engine-58 memory graze
   (the standalone "green" was a tail-read error — the settle line was
   in that log all along). The loop-shaped standalone reproduced it
   deterministically; unlimited VA too. NOT environmental.
3. No α-3 agent ever gated sim_tx — the battery was its first α-3 run.
   The bisect (7 probes, early-kill oracle): 27b79e0 (read-path) GOOD,
   2443652 (error items 1+2+9) GOOD, b09e15f BAD, and everything after
   BAD. b09e15f's diff is pgwire/sql-only — code sim_tx never executes.
4. The layout proof: the GOOD tree + a 32 KB static pad in pgwire.c
   reproduces the failure (6 settle lines). **The sim's trajectory is
   binary-layout-selected** (an address/env sensitivity that is its own
   finding — the reproducer family), and b09e15f's pgwire growth rolled
   the dice onto a trajectory that reaches this harness bug. The
   engine-58 forensic run (W1D_TAGDUMP+SIMPROG env = a different
   trajectory) was green for the same reason.
5. The tag decode (the splitmix64 inversion, tagfind): at the
   divergence, the node serves **tag 1401's value while the model's
   last-known commit is tag 1394** — a LATER transaction's write visible
   with no acked commit.

## The mechanism (the harness's own comment named the race)

The p2 chaos kills coordinators mid-transaction (kills=155/run). The
model abandons the txn and drives a fixup: an idempotent ABORTED word
PUT over the txn's status row, re-fired until the row durably reads
phase 2. The driver's own comment: *"the abandoned txn's own last
STAGING re-fire (a fresh raft entry fired one step before the TTL) can
commit AFTER our fixup and flip the status back to STAGING — and a
fully-staged, never-resolved txn reads as COMMITTED through the
parallel-commit proof."* That is a LEGAL engine state: the txn's outcome
was genuinely unknown (the coordinator died); the zombie's late commit
wins the status row; its writes are visible. **The harness bug: the
`aborted_seen` latch.** Once the fixup's verify read phase 2 once, the
latch set FOREVER — the abandon's keys left the settle check's dirty
set for good. When the zombie then flipped the row and its commit
became visible, the unmasked key was asserted against the model's
abort worldview: a legal commit-after-unknown-outcome reported as a lost
update. The window: the settle runs between the zombie's flip and the
fixup's next verify (mid-phase), or after a premature latch (the
verify had succeeded earlier, the flip came later).

## The fix (two parts, harness-only, the engine untouched)

1. **The revocable latch** (w_fixups_drive): the fix_state==2 verify now
   runs on EVERY drive; phase 2 holds the latch, a flipped row
   UN-latches (the key re-enters the dirty set) and the fixup re-fires
   until ABORTED durably sticks. The original single-shot verify became
   the permanent-latch bug.
2. **The latefix classification** (the settle check's lost path): before
   failing, the visible value is matched EXACTLY against the watched
   abandons' staged writes (the workload's design — distinct txns never
   stage colliding values, `w_kv_value(tag,key)` is a bijection); a
   match whose status row currently reads anything-but-ABORTED is the
   legal unknown-outcome window: skipped, counted (`s_latefix`, printed
   as `lf=` in the p2 report), the watch un-latched for the re-fire.
   **The strictness holds:** a value no abandon staged, or an abandon
   whose row durably reads ABORTED, keeps the hard failure — the REAL
   lost-update class stays caught (the b09e15f-trajectory's
   lost-write-at-key-0 shape, if it ever recurs at HEAD, still fails
   loudly).

## The gates

- Post-fix, seed 31337, cap 2800: **zero settle, zero double-win, zero
  FINAL lines** — battery-legal (rc=1 = the documented B6/node-open
  residual: FAIL 639 node-open + the determinism-rerun lines, the
  tolerated classes per the loop's own law). The p2 report carries the
  new `lf=` field (this trajectory: lf=0 — the re-roll passed the
  settle law without needing the classification; the classification is
  the guard for the trajectories that reach the shape).
- The full battery re-run is the release gate.

## Honest attribution

The failure was deterministic per binary+env and was chased through two
false theories (the engine-58 graze; then b09e15f's innocent diff) before
the pad experiment proved layout-selection and the tag decode named the
late-commit. The engine's parallel-commit proof, the zombie re-fire, and
the fixup design are all CORRECT — the harness's latch was the bug. The
sim's trajectory sensitivity to binary layout and environment block
(an address-dependence hole in the harness's determinism claim) is
recorded here as its own open question — it made this bug
trajectory-reachable and made the forensic expensive; finding the
address-dependence source is filed with the next-wave items.
