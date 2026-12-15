# BUG-58: the sim env's RAM disk holds every block ever written — a ~5 GB demand the battery caps have masked since wave-2
**Area:** sim-harness / storage-env | **Files:** src/storage/env.c (the ASimFile model), src/storage/pool.c (the reclaim funnel) | **Severity:** high (the release battery's sim_tx leg is marginal by demand-vs-box; the true demand exceeds what this 7.6 GB host can host at all) | **Found:** the α-3 release battery (check-v2, 2026-12-13) | **Disposition: DEFERRED WITH REASON** — the RAM fix was attempted twice in-close and refuted by the batteries both times; the fix plus the masked-read forensic it exposed is the next wave's first item.

## The discovery chain (every step measured)

1. The full α-3 battery (`ALECTO_FTS_DOCS=600 make check-v2`) failed ONE
   leg: `B1 REGRESSION: test_sim_tx (1 settle divergence)` at the
   canonical seed — a caught-up node serving a stale value (the retired
   class's exact signature).
2. Standalone at the same cap (2800 MB): **green** through the settle law
   (rc=1 = the documented node-open residual; the log's own `determinism
   rerun (seed 31337) verified`). The sim is op-deterministic — the
   battery failure was context-dependent, not op-scheduled.
3. Unlimited VA: the divergence **reproduced** at a *different* key
   (environmental) and `/usr/bin/time -v` showed **Maximum RSS
   5,034,800 KB** — on a 7.6 GB box. The run was killed at the 45-min
   timeout.
4. `/proc/PID/smaps` at the plateau: the entire 4.8 GB is one anonymous
   `[heap]` — a malloc'd consumer.
5. RSS probe: **3.5 GB within the first 30 seconds**, peak 5.1 GB at
   t=120 s, then an oscillating 4–5 GB plateau.
6. The bisect: the balloon is **byte-identical at the wave-2 close**
   (`d260d0a`: 3.6 GB @ t=30 s) — it **predates the entire α-3 wave**;
   α-3 is exonerated and every α-3 byte-identity verdict stands.
7. The source: `sim_file_write` mallocs a 4 KB buffer per block written
   into the `pending` hmap; flush promotes to `stable`; **no code path
   ever frees a stable block** (whole-file close only). The sim env is a
   RAM disk holding EVERY BLOCK EVER WRITTEN. sim_tx's COW churn
   plateaus at ~1.25 M blocks ≈ 5 GB; sim_dbsp's 7.7 GB cap and 4.34 GB
   RSS are the same law at higher write volume.
8. The forensic gap of record: the wave-2 calibration (6274974)
   measured `VmPeak 1953/2000 MB` **under its cap** — the clamped
   value, not the demand. The 2800 MB cap has been refusing ~2.2 GB of
   true demand on every battery run since; the engine's NOMEM handling
   (the raft fail-stop law) made the refusals green *most* of the time.
   The "VA-cap graze" closes were naming a masked demand.

## CROSS-REFERENCE (engine-59, same close): the battery failures were NOT this bug

The α-3 battery's two byte-identical sim_tx failures that opened this
forensic were initially attributed to the marginal graze above. The
engine-59 decomposition proved them a DETERMINISTIC harness false-alarm
(the settle check's premature aborted_seen latch asserting a legal
commit-after-unknown — docs/bug-hunt/engine-59.md), reachable on
layout-selected trajectories (the b09e15f dice-roll). The graze
mechanism above remains real and measured (the unlimited-VA run's
divergence at 5.03 GB RSS on a freer box was the genuine box-edge
class) — but the battery failures themselves were engine-59. This
finding's RAM-disk demand and its deferred punch disposition stand
unchanged.

## The attempted fix — refuted twice (the evidence preserved)

**The punch-through**: an optional `AEnv.file_punch` vtable slot; the
sim env frees the dead block's 4 KB buffer; the real env leaves the slot
NULL (zero on-disk change). Two call sites were tried:

1. **Punch-at-push** (`a_pool_block_push_free`): sim_tx at the 2800 cap
   went from the standing green to **5 settle divergences + final-
   convergence failures at both seeds + a determinism-part2 failure** —
   and the run was *fast* (6 min, RSS 1.9 GB: no memory pressure), i.e.
   a genuine correctness break, not a graze.
2. **Punch-at-pop** (`a_pool_block_alloc` — the reuse handout, "safe by
   the COW alloc contract"): still **2 settle divergences + a node-open
   failure** (138/147), and test_backup's e707 image-invariance check
   broke twice (the restore path transiently allocates; a popped block's
   stale bytes vanish from the image).

**The masked-read pattern (the new fact this attempt discovered and
measured):** instrumenting the sim env (the E58_PROBE hole-read logger,
removed after the forensic) showed **468,002 reads of punched blocks —
9,122 distinct blocks, contiguous ranges read 14–104× each, meta blocks
0/1 included**. The engine ROUTINELY reads blocks whose ids sit in the
freelist — pre-punch those reads return stale-but-valid page images and
the run is green; post-punch they return the documented hole (zeros) and
the run corrupts. The bulk of the volume is the pool's 2D read-ahead
prefetching contiguous garbage (tolerant of zeros — noise), but a demand
reader exists too (the pin path's CRC verify fails on holes → the
settle/node-open failures). **Reading a freelist block is either a
latent v2 corruption bug (a demand reader of recycled ids) or a
load-bearing masked behavior (a reader that tolerates stale bytes) —
distinguishing them requires identifying the demand reader, and that is
the next wave's forensic.** Until then, NO punch site is provably safe:
push, pop, and discard all sit upstream of reads the engine actually
performs.

## Why deferred (the honest close)

The alpha release gate is the battery green, which the pre-punch tree
achieves at the standing cap (green standalone ×2 at 2800; the one
battery graze is the documented marginal zone — the cap sits inside the
true demand by construction, on a box that cannot host the demand).
The RAM fix requires the masked-read forensic first (which demand reader
needs freelist-block bytes, and whether that reader is itself a bug);
attempting it in-close broke the engine twice and the refutation evidence
above is the deliverable. The fix design (the vtable punch, hole
semantics, the sim-env free path) is proven sound at the ENV layer —
`sim_file_punch` worked exactly as specified — what is unproven is the
pool's liveness model, and that is not an alpha-close item.

## The next-wave work item (the shape)

1. Identify the demand reader of freelist-block bytes (instrument
   `pool_load` demand misses vs read-ahead `pre` loads; correlate the
   settle-divergence keys' pages with the hole reads).
2. Rule on the masked pattern: latent v2 bug (fix the reader) or
   load-bearing (shrink the punch's liveness claim to match).
3. Land the punch with the ruling as its gate; re-calibrate the sim_tx
   cap to the collapsed plateau (~1.5 GB observed during the punch-at-pop
   window before the divergences); the sim_dbsp cap follows.
4. The re-baselined e707 check (live-content invariance + the stronger
   measure-must-not-mutate law) is drafted in this finding's history if
   the punch lands.

## Honest attribution

The balloon predates α-3 (measured at the wave-2 close; the env model is
original to the sim harness). The battery alarm that surfaced it was the
α-3 release run; the triage consumed the α-3 close's last window and the
evidence chain above is complete and reproducible. This finding is also
the answer the alpha-dbsp-va-spike row anticipated — same root-cause
family, now named, measured, and dispositioned.
