# BUG-45: the old chunker's tail chunks fabricated VIOLATIONS for legal histories — the unscoped poss excusal had been papering over them
**Area:** sim/checker | **File:** src/sim/check.c (old check_key_chunked: prefix + straddle split; found by the v2.1.2 6A make-to-fail vectors) | **Severity:** high

**STATUS: FIXED — wave 6A (295a86c): the checker rebuilt — the fold/psyn rework, synthetic records with real intervals, the causally-connected chunker, the hash memo, the dynamic final pass; teeth permanent in selftest checker_teeth (per-defect citations in the 6A commit).**
**Found:** v2.1.2 wave 6A, building sim-index-04/05's proof vectors.

## Code (the old split)
```c
int lim = base + 40 < n ? base + 40 : n;      /* position-based prefix  */
u64 cut = 0;
for (j=base;j<lim;j++) if (recs[j]->end && min-end) cut = ...;
for (j=lim;j<n;j++){ if (recs[j]->start < cut) nlim=j+1; else break; }
```
The prefix was POSITION-based, not time-based: a chunk's 40 records could straddle a quiescent gap, and the leftover tail `[base', n)` formed its own chunk WITHOUT the writes that explained its reads.

## Why this is a bug
A chunk that contains reads but not their (non-overlapping, sequential) acked write has NO legal placement for them: the register inside the chunk never holds the value they observed, no excusal applies, and check_key_impl counts a **fabricated violation for a fully legal history**. Repro (v2.1.2 6A probe, pre-fix tree): 20 sequential absent reads + one PUT + 55 found reads on one key = **1 false violation**; a 257-record legal variant = 2. The false-positive direction was invisible for the whole v2.1 history because the time-unscoped `poss` (sim-index-02) excused everything anyway — **remove one wrong and the other surfaces: the "0 violations" headline survived because two wrongs cancelled.** Any fix of the poss defects without this one would have flooded every chaos gate with fake violations.

## Suggested fix (landed in 6A)
Chunks are maximal causally-connected components (records chain while their intervals overlap; a gap in the union of intervals is the only sound split); across a split the LAST acked write carries (the register state entering the next window) plus up to 8 hovering maybes; a component wider than the loader's 64-record bound is a forced split, reported through g_unverified and truncated_history. Post-fix probe: the same legal histories read 0 violations, and sim-index-05's stale record-257 still reads 1.
