# BUG-16: the blob crash axis, the collected-blob law and the heal-loudness claim are all gated OFF by default — the header's "asserted at EVERY settle" charter is not what runs
**Area:** sim/sim_vals | **File:** src/sim/sim_vals.c:1844 (crash gate), 2028-2036 (GC state flip), 2489-2496 (reader law), 1888-1908 (heal); charter: lines 44-52 | **Severity:** medium

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
1843:     if (!w->bdb) return A_OK;
1844:     if (!getenv("W1D_BCRASH")) return A_OK;    /* gated (see above)    */
```
Forced GC flips the shadow's state without ever verifying the engine collected:
```c
2026:         a_blob_gc(st);
2027:         w->s_blob_gc++;
2028:         for (u32 s = 0; s < SV_NBLOB; s++){
2029:             if (w->blb[s].state != 1) continue;
2030:             if (w->blb[s].refs == 0){
2031:                 /* collectable and collected: state flips, reads NOTFOUND*/
2032:                 w->blb[s].state = 2;
2033:             }
2034:             int vrc = sv_blob_verify_one(w, s, msg, cap);   /* state==1 only */
```
and every reader session skips non-live slots:
```c
2489:             for (u32 s = 0; s < SV_NBLOB; s++){
2490:                 if (w->blb[s].state != 1) continue;
2491:                 char bmsg[160];
2492:                 if (sv_blob_verify_one(w, s, bmsg, sizeof bmsg) != A_OK){
```
The file header nevertheless claims (lines 44-52): "Invariants asserted at EVERY settle and at the final gate ... a torn put leaves orphan chunk rows ... a live blob reading CORRUPT after recovery would be a data-loss bug ... every collected blob reads NOTFOUND" and the heal comment says "bheal > 0 ... keeps the run loud".

## Why this is a bug
`sv_blob_verify_one`'s state≠1 branch (the "collected blob must read NOTFOUND / GC resurrection" law, lines 1599-1608) is only reachable from `sv_blob_crash_cycle` — which returns immediately without `W1D_BCRASH` (default off). All three reader loops (1960-1967, 2042-2048, 2489-2496) `continue` past state-2 slots, and the churn GC at 2028-2032 *assumes* collection rather than asserting it: if `a_blob_gc` fails to collect a zero-ref blob, the shadow still flips to state 2 and the blob's survival is never probed — the shadow silently diverges from the store. Likewise the heal path (1893-1908) can restore a lost acked commit (`s_blob_heal++`) with **no gate on `bheal`** — tests/test_sim_vals.c only checks `frag=0/bp=0/bgc=0/brd=0` coverage (test_sim_vals.c:984-998), so "keeps the run loud" is false: an F4-class acked-commit loss heals silently and the battery passes.

## Reproduction / trigger
Default `./bin/test_sim_vals` — `sv_blob_crash_cycle` never executes; force `W1D_BCRASH=1` and the whole axis activates. For the GC-assumption: corrupt `a_blob_gc` to a no-op — no check in the default battery notices.

## Suggested fix
Run the collected-blob NOTFOUND probe in `sv_blob_verify_one`'s callers for state-2 slots at settle (cheap: it's a blob_size call), gate `bheal == 0` in the default battery (a nonzero heal on an honest-drive crash axis is an F4 signal), and state the W1D_BCRASH gating in the header instead of the every-settle claim.
