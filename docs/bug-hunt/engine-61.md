# BUG-61 [OPEN]: pub_batch_classify case-2's "documented residual" is storm-reachable — an acked commit's publish retired unfired, a successor batch lands broken, the stale plain serves through the zombie's limbo anchor
**Area:** engine (the publish/batch-classify path — txn.c's pub_batch_classify case 2) | **Found:** the engine-60 forensic's residual decode, 2026-12-14 | **State:** OPEN — engine-side, pre-existing, untouched by the 0.0.2 waves; evidence in the e60 pinrolls

## The decode (from the engine-60 forensic + offline tag brute-force)

`pub_batch_classify` case 2 — documented in txn.c as "a documented
residual, unreachable at the harness's bounded pending-table
occupancy" — **is reached by the storm**: an acked commit's publish
retires UNFIRED, compounded by a successor staging batch landing
broken (an anchor without the extra-row republish). The stale plain
key then serves through the zombie's limbo anchor: a ~1-in-2-rolls
kv face, ONE settle divergence, self-healing.

## The evidence

- The failure message (landed with engine-60's fix) now names anchor +
  status phase on every (a)-side failure — the face is observable.
- The full failure forensic + the offline tag brute-force:
  `/tmp/alecto-e60_pinroll*.log` (the e60-forensic clone's run logs).
- The convergence face (`FAIL 850`) is likewise pre-existing (present
  pre-fix in prog1) and SEPARATE from this class.

## The disposition

OPEN, owner: the next engine pass (the 0.0.2 waves' landings don't
touch it; the harness's bounded occupancy kept it out of every
battery to date — the storm class reached it through the same
trajectory mechanism engine-59/60 documented). The fix law when it
lands: the catch-proof must reproduce the unfired-publish retirement
deterministically (the two-arm pin pattern), and the class dies
across the seed spread.
