# BUG-05: a_check_run buckets each key at 256 records — longer histories are silently truncated with no signal
**Area:** sim/checker | **File:** src/sim/check.c:762-766 | **Severity:** medium

**STATUS: FIXED — wave 6A (295a86c): the checker rebuilt — the fold/psyn rework, synthetic records with real intervals, the causally-connected chunker, the hash memo, the dynamic final pass; teeth permanent in selftest checker_teeth.**
**Status: FIXED (v2.1.2 wave 6A)** — the final pass collects each key's history into one dynamically sized buffer (malloc'd once, reused per key), so no per-key truncation exists at any size; the bucket is also deterministically sorted before the chunker (synthetic fold records carry older starts and enter c->ops at fold time, which the chunker's split logic assumes). The permanent selftest vector `checker_teeth` (sim-index-05) drives 257 records through the final pass and requires the record-257 violation to be seen.

## Code
```c
761:     for (u64 kid=1; kid<=maxid; kid++){
762:         ChkOpRec* recs[256]; int n=0;
763:         for (size_t i=0;i<c->n && n<256;i++){
764:             u64 v; a_hmap_get(bykey, c->ops[i]->key, &v);
765:             if (v==kid) recs[n++] = c->ops[i];
766:         }
767:         if (n==0) continue;
768:         c->violations += check_key_chunked(c, recs, n);
769:     }
```

## Why this is a bug
The final pass caps each key's bucket at 256 `ChkOpRec*`. A key that stays in-flight at every fold tick (a hot key under 16 clients hammering `key_space=200`) never becomes "quiet", so `a_check_tick` never compacts it and it accumulates the full run's records. At `a_check_run`, records 257+ are simply not placed in `recs[]` — no flag, no `g_unverified`, no `truncated_history`. `check_key_chunked` then verifies a prefix of the history and the rest of the run's operations on that key are never checked by the final pass at all.

Note the contrast: `check_key_chunked` exists specifically to handle `n > 40` correctly, so the 256 cap is not a sizing constraint — it is an arbitrary silent truncation one level up. With the fold-evidence-erasure bug (sim-index-01) the records dropped here are also the only copies of the evidence.

## Reproduction / trigger
Soak seed with fault windows: a partitioned key with a client retrying accumulates one record per timeout/give-up cycle; long soaks (multi-minute vtime) exceed 256 records on contended keys. Instrument: `n == 256 && i < c->n` at line 763.

## Suggested fix
Dynamic per-key collection (the `a_check_tick` bucketing code at 580-600 already builds growable per-key buckets — reuse it), or at minimum count the overflow into `g_unverified` and set `truncated_history`.
