# BUG-06: maybe-DEL folds compress into the poss VALUE set (not poss_absent) at all three eviction paths
**Area:** sim/checker | **File:** src/sim/check.c:650, 663-664, 677 | **Severity:** medium

**STATUS: FIXED — wave 6A (295a86c): the checker rebuilt — the fold/psyn rework, synthetic records with real intervals, the causally-connected chunker, the hash memo, the dynamic final pass; teeth permanent in selftest checker_teeth.**

## Code
```c
649:             if (last && r->end <= acked_start){
650:                 poss_add(c, k, r->val);   /* subsumed: its committed value is
651:                                             * still observable by reads that
652:                                             * linearize before the acked write */
653:                 continue;
654:             }
...
663:                 ChkOpRec* ev = keep_maybe[oldest];
664:                 a_hmap_put(c->poss, (ev->key*0x9E3779B97F4A7C15ull) ^ ev->val ^ (ev->key>>32), 1);
...
676:                 if (kept) c->ops[w++] = r;
677:                 else poss_add(c, k, r->val);   /* evicted maybe: value stays possible */
```

## Why this is a bug
All three fold paths push the maybe-write's `val` into `poss` unconditionally — including `ChkOpRec`s whose `op` is `CHK_DEL`. For a DEL the folded effect is *absence* (`poss_absent_add`), not a value; its `val` field is not a value anyone ever observed. Two divergences result once DELs are recorded:

1. **False negatives**: a FOUND read of key k whose `ret` happens to equal the DEL's `val` field is excused at line 365 (`poss_val` true) although no write of that value ever existed.
2. **False positives**: the DEL's absence-explaining power is lost — later not-found reads/final states can no longer be explained by the evicted DEL (the `poss_absent` fallbacks at 363 and 483 don't see it), so a legal history can be flagged as a violation.

Currently latent: no in-tree recorder produces `CHK_DEL` records (sim.c never issues `CL_OP_DEL` — see sim-index-12), and the `r->end <= acked_start` prune at 649 is dead anyway (gave-up writes are updated with `end = quit_at + 1`, sim.c:690). It becomes live the moment any harness or workload records DELs through `a_check_record`.

## Reproduction / trigger
```c
a_check_record(c, t0, t0+1, CHK_DEL, k, 0xDEAD, 1, 0, 1, 1);   /* acked DEL */
a_check_tick(c);                          /* folds: DEL -> poss_add(k, 0xDEAD) */
a_check_record(c, t1, t1+1, CHK_GET, k, 0, 1, 0xDEAD, 2, 1);  /* found 0xDEAD */
a_check_run(c);                           /* read excused by poss_has(k,0xDEAD) */
```

## Suggested fix
Branch on `r->op` at all three sites:
```c
if (r->op == CHK_DEL) poss_absent_add(c, k);
else                  poss_add(c, k, r->val);
```
(line 664's inline hash must do the same for `ev`.)
