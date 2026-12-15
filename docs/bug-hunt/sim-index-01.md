# BUG-01: a_check_run zeroes c->violations — every violation the mid-run folds detect is silently erased
**Area:** sim/checker | **File:** src/sim/check.c:747-749 (erase) vs 613 (accumulate) + 669-685 (evidence compaction) | **Severity:** critical

**STATUS: FIXED — wave 6A (295a86c): the checker rebuilt — the fold/psyn rework, synthetic records with real intervals, the causally-connected chunker, the hash memo, the dynamic final pass; teeth permanent in selftest checker_teeth.**
**Status: FIXED (v2.1.2 wave 6A)** — a_check_run now preserves the fold verdicts (`u64 folded = c->violations; ... c->violations += folded;`) and the permanent selftest vector `checker_teeth` (sim-index-01) proves it: the vector's stale read is detected by the fold, folded away, and still reported by the final pass. Pre-fix the vector returned 0 (the made-to-fail run is in the wave-6A report).

## Code
```c
747: u64 a_check_run(AChecker* c){
748:     g_dfs_pool = 32000000ull;   /* final pass: bounded but thorough */
749:     c->violations = 0;
```
Mid-run folds accumulate into the same counter and then destroy the evidence:
```c
613:         c->violations += check_key_chunked(c, recs, n);
...
669:         size_t w = 0;
670:         for (size_t i=0;i<c->n;i++){
...
682:             if (r->op==CHK_PUT) poss_add(c, k, r->val);  /* folded acked write */
683:             if (r->op==CHK_DEL) poss_absent_add(c, k);   /* folded acked delete */
...
685:         c->n = w;
```

## Why this is a bug
`a_sim_run` (sim.c:629) calls `a_check_tick` every 64 ticks. Each tick runs the full Wing-Gong DFS per quiet key and **adds** detected violations to `c->violations` (line 613). In the same tick, the compaction loop (669-685) drops every resolved op of the key — keeping only the synthetic baseline and ≤8 maybe-writes — because "Resolved writes folded away here were fully checked in this fold."

At end of run, `a_check_run` executes `c->violations = 0` and re-checks only the *retained* history. The records that produced the mid-run violation are gone from `c->ops`, so the violation is structurally impossible to re-detect, and the counter that recorded it is reset. Net effect: **any linearizability violation that is detectable only before the final pass is silently discarded** — e.g. a stale read sandwiched between two acked writes that all resolve inside one fold window: the fold finds it (no poss entries exist yet), counts it, then folds all three ops away. The final pass sees only the baseline synth and passes; `a_sim_run`'s `rc=1` gate never fires.

This is exactly the "can the checker MISS violations" question: the answer is yes, for every violation resolved before the last tick. `g_unverified` is not incremented either — the erasure is fully silent.

## Reproduction / trigger
Run any kernel-battery seed with a mid-window stale read (e.g. leader serves an old snapshot after acking a newer write, both ops resolved before a fold tick). The fold at sim.c:629 detects it, `c->violations` becomes ≥1 mid-run, then `a_check_run` resets it and returns 0 — the run passes. Instrument: print `c->violations` inside `a_check_tick` after line 613 and after `a_check_run` returns.

## Suggested fix
Accumulate fold-detected violations in a separate monotonic counter (`c->fold_violations`) that `a_check_run` adds into instead of resetting:
```c
u64 a_check_run(AChecker* c){
    g_dfs_pool = 32000000ull;
    u64 folded = c->violations;      /* keep the mid-run verdicts */
    c->violations = 0;
    ... per-key DFS ...
    c->violations += folded;
    return c->violations;
}
```
(or equivalently: never reset, and make a_check_run's per-key loop add rather than replace).
