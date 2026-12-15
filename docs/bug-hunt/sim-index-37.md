# BUG-37: weighted-fusion min-max normalization is position-sensitive to NaN — a NaN in slot 0 silently zeroes the entire source's contribution
**Area:** sim/index | **File:** src/index/hybrid.c:187-208 | **Severity:** low-medium

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census took the real-code items — see the census table in the plan for each fix and gate.**

## Code
```c
187:         f32 mn = hyb_score(&sources[s], 0);
188:         f32 mx = mn;
189:         for (u32 i = 1; i < sources[s].n; i++){
190:             f32 v = hyb_score(&sources[s], i);
191:             if (v < mn) mn = v;
192:             if (v > mx) mx = v;
193:         }
...
201:             double norm = 0.0;
202:             if (span > 0.0){
203:                 double x = (double)hyb_score(&sources[s], i);
204:                 if (sources[s].kind == 0)
205:                     norm = ((double)mx - x) / span;      /* smaller dist = better */
206:                 else
207:                     norm = (x - (double)mn) / span;      /* larger bm25 = better */
208:             }
```

## Why this is a bug
`hyb_score` never filters NaN, and the min/max scan at 187-193 seeds from index 0. If slot 0 holds NaN (a vector hit whose stored distance decoded to NaN — the rerank path reads f16 codes that a torn page could yield NaN for), `mn = mx = NaN`, every comparison at 191-192 is false, so `span = NaN`; `span > 0.0` at 202 is false and **norm stays 0.0 for every entry of the source** — the whole source silently contributes nothing, including its perfectly finite hits. If instead the NaN sits at index k>0, mn/mx are the finite extremes, `span > 0`, and the NaN row gets `norm = NaN` → fused NaN → correctly sorted last by `hyb_gt`. So identical data produces two different fusions depending only on *which position* holds the NaN — and the worse variant (whole source dropped) is the one where the NaN is most visible (rank 1).

The file header only promises NaN handling for the *output* ordering ("NaN fused values order last (worst) via the explicit comparator; no degenerate input can crash the merge") — it does not document that an input NaN at position 0 disables the source, and a caller fusing vector+FTS cannot tell that one poisoned top hit zeroed the entire vector leg of the ranking.

## Reproduction / trigger
```c
AVecHit v[2] = { {1, NaN}, {2, 1.0f} };
AHybSource sv = { .kind=0, .n=2, .hits=v };
a_hyb_weighted(&sv, 1, (f32[]){1.0f}, 2, out, &n);  /* out is empty: all norms 0 */
```
move the NaN to index 1 and both rows fuse with the finite scale intact.

## Suggested fix
Seed mn/mx from the first *finite* entry (or accumulate with `if (v < mn)` only after an isnan(v) skip), so a NaN row can never define the scale: `if (isnan(v)) continue;` inside the 190 loop and a finite-seek at 187.
