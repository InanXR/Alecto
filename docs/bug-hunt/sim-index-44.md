# BUG-44: the Wing-Gong memo is a linear scan — budget exhaustion costs ~visits²/2 comparisons, violating the file's own "exhaustion must be CHEAP" law
**Area:** sim/checker | **File:** src/sim/check.c (old memo_hit: linear array + realloc doubling) | **Severity:** medium

**STATUS: FIXED — wave 6A (295a86c): the checker rebuilt — the fold/psyn rework, synthetic records with real intervals, the causally-connected chunker, the hash memo, the dynamic final pass; teeth permanent in selftest checker_teeth (per-defect citations in the 6A commit).**
**Found:** v2.1.2 wave 6A, running sim-index-04's vector against the fixed loader: a 40-concurrent-read window exhausted the 200K-visit budget and then spent MINUTES in the memo itself.

## Code (the old memo)
```c
static int memo_hit(DFS* d, u64 a, u64 b, u64 c){
    for (size_t i=0;i<d->memo_n;i++)            /* O(n) per call */
        if (d->memo[i].a==a && ...) return 1;
    if (d->memo_n == d->memo_cap){ ... realloc ... }
    d->memo[d->memo_n++] = ...;
```

## Why this is a bug
The whole design of the bounded DFS rests on exhaustion being cheap: `g_dfs_pool` is shared per fold tick precisely so that one pathological key cannot dominate a run ("exhaustion must be CHEAP", the file's own comment on g_dfs_pool). With the linear memo, reaching the budget means ~200K entries, and every probe scans them: ~2x10^10 comparisons — minutes to hours of wall time on exactly the concurrent windows the budget exists to bound. A 32-concurrent-read window (probe, 6A) ran past a 60-second timeout without finishing its "bounded" check. Any history big enough to exhaust the budget was also slow enough to stall every gate.

## Suggested fix (landed in 6A)
Open-addressed hash set of (pos, mask, val) with power-of-two capacity, load-factor growth, and a c==0 empty marker (the stored c is val+2, never 0). Exhaustion of the full 200K budget is now ~200K O(1) probes — milliseconds. The 40-read window that stalled pre-fix now exhausts instantly and is reported through g_unverified (bounded verification, honest).
