# BUG-03: poss_absent is time-unscoped — one folded acked DEL excuses every future absent read and masks final-state lost writes
**Area:** sim/checker | **File:** src/sim/check.c:363-364 (read excusal), 483-485 (final-state excusal), 683 (pollution) | **Severity:** high

**STATUS: FIXED — wave 6A (295a86c): the checker rebuilt — the fold/psyn rework, synthetic records with real intervals, the causally-connected chunker, the hash memo, the dynamic final pass; teeth permanent in selftest checker_teeth.**
**Status: FIXED (v2.1.2 wave 6A)** — folded acked DELs fold into the same possibly-final synthetic records (a synthetic DEL with its real interval), placed by the DFS per read and for the terminal constraint; poss_absent is now fed only by evicted MAYBE DELs (unbounded LP: sound). Two extra holes fell out of the same class and closed with it: the unconditional baseline (the old code kept the last-PUT baseline even when a newer acked DEL or a later read proved the register moved past it — the baseline was the third unscoped excusal) is now gated on the same possibly-final predicate, and the final_maybe branch only fires for maybe-DELs. The permanent selftest vector `checker_teeth` (sim-index-03) proves the lost-write costume now reports.

## Code
```c
363:             int poss_del = !ko->o[i].found && poss_absent_has(d->chk, d->key);
364:             if (expect_found != ko->o[i].found && !poss_val && !poss_del) continue;
...
483:         if (absent && poss_absent_has(c, k))
484:             d.final_maybe = 1;   /* a FOLDED acked DEL explained absence mid-
485:                                    * history; it also explains an absent final */
...
683:             if (r->op==CHK_DEL) poss_absent_add(c, k);   /* folded acked delete */
```

## Why this is a bug
Mirror image of the poss-value hole, with a worse final-state consequence:

1. **Absent reads**: once key k ever had an acked DEL folded, `poss_absent_has(k)` is true forever. Any later not-found read is placeable regardless of the register state in the DFS — including a read whose interval is entirely after a *newer* acked PUT (a lost write the client observes). The DFS at 364 compares only `expect_found != found`, and the key-global `poss_del` short-circuits it.

2. **Final state**: `check_key_impl` arms the terminal constraint with `final_val = -1` (ABSENT) when the observed end state is absent, and the search must end there. Line 483-485 sets `final_maybe = 1` whenever an old folded DEL exists, so the search "succeeds" even though the last tracked write is an acked PUT — the acked write's disappearance (a lost_acked/durability bug) is never counted in `c->lost_acked` or `c->silent_corruptions`. The `a_check_final_state_quorum` path that would have caught it is dead (see sim-index-09).

Trigger chain: `DEL k` acked (folded at tick T, `poss_absent_add(k)`), then `PUT k=v` acked, run ends with k absent on the quorum. The final-pass search places the baseline PUT but `final_maybe` excuses the absent end state → rc 0/2 never reported → the gate passes on a lost acknowledged write.

## Reproduction / trigger
Seed any kernel battery run where a key is deleted early and rewritten later; kill the final holder of the write before the end-state scan (or use the W1D_BCRASH axis). Instrument `d.final_maybe` at check.c:483.

## Suggested fix
Same horizon treatment as the value set: a folded DEL may only explain absence up to the START of the next acked write (and for the terminal constraint, only if no acked write survived it). Track `poss_absent_until[k]` = start of the last folded successor write and gate lines 363 and 483 on it.
