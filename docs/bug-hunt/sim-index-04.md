# BUG-04: chunked overlap can hand the DFS up to 80 records but check_key_impl loads only 40 — the rest are silently unverified
**Area:** sim/checker | **File:** src/sim/check.c:726 (chunk cap), 391 (load cap), 376 (dead flag) | **Severity:** high

**STATUS: FIXED — wave 6A (295a86c): the checker rebuilt — the fold/psyn rework, synthetic records with real intervals, the causally-connected chunker, the hash memo, the dynamic final pass; teeth permanent in selftest checker_teeth.**
**Status: FIXED (v2.1.2 wave 6A)** — the chunker is rebuilt around causally self-contained components (records chain while their intervals overlap; a gap is the only sound split; the last acked write and up to 8 hovering maybes carry across a split; the loader cap is the full KeyOps.o[64] with all fixed arrays sized for it). A component wider than 64 is a forced split, counted in g_unverified with truncated_history set — and both now have readers: every chaos gate prints the unverified census (a_check_unverified / a_check_truncated in cmd/alecto_sim.c), and the permanent selftest vector `checker_teeth` (sim-index-04) asserts the overflow window is never silent (pre-fix: 0 violations AND 0 unverified for a history whose records 41-42 were never checked). The fix also exposed and closed the sibling defect the vectors found: sim-index-45 (the old chunker's tail chunks fabricated VIOLATIONS for legal histories — the old unscoped poss had been papering over them).

## Code
```c
711: static u64 check_key_chunked(AChecker* c, ChkOpRec** recs, int n){
712:     u64 v = 0;
713:     if (n <= 40) return check_key(c, recs, n);
...
720:     while (base < n){
721:         int lim = base + 40 < n ? base + 40 : n;
722:         if (lim < n){
723:             u64 cut = 0;
724:             for (int j=base;j<lim;j++) if (recs[j]->end && (cut==0 || recs[j]->end < cut)) cut = recs[j]->end;
725:             int nlim = lim;
726:             for (int j=lim;j<n;j++){ if (recs[j]->start < cut) nlim = j+1; else break; }
...
727:             if (nlim > lim + 40) nlim = lim + 40;
728:             c->final_active = saved_active && (nlim >= n);
729:             v += check_key(c, &recs[base], nlim-base);
```
The DFS loader stops at 40 ops no matter what `n` says:
```c
376:     if (n > 40) { c->truncated_history = 1; /* split handled by caller chunks */ }
...
391:     for (int i=0;i<n && j<40;i++){
```

## Why this is a bug
The chunker's overlap extension (725-726) grows the chunk with every later record whose interval straddles the cut, and the only cap is `nlim <= lim + 40` (727) — so `check_key` regularly receives 41..80 records under bursty concurrency. `check_key_impl` then loads only the first 40 into the search (line 391), and records 41..80 of the chunk are never added to `ko`, never added to `required`, and never constrain the DFS. Their violations — stale reads, lost writes, anything — are silently undetected, and the fold that ran the check then compacts those records away (they are "fully checked in this fold" per the comment at 633). The `truncated_history` flag set at 376 has **no reader anywhere in the tree** (grep: only this line), and `g_unverified` is not incremented for these records, so nothing surfaces the truncation.

The comment at 708-710 claims the chunking exists precisely because "n > 40 CORRUPTS memory" — the chunker itself violates the invariant it was written to enforce.

## Reproduction / trigger
Any key whose per-fold history exceeds 40 ops with interleaved intervals: the first chunk carries `min(#straddlers+40, 80)` records; ops at chunk offsets 41.. are skipped. Instrument: in `check_key_impl`, count `n - j` after the load loop when `j == 40 && i < n`.

## Suggested fix
Either bound the chunk at the loader (make the overlap extension stop at 40 total: `if (nlim > lim) nlim = lim;` and re-derive `cut` accordingly), or make the loader handle its full input (cap `n` at 64 = `KeyOps.o[64]` and assert). Also give `truncated_history` a reader: report it as `g_unverified` at minimum.
