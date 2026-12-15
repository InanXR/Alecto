# BUG-14: sv_trk_step/sv_frag_put swallow sv_trk_compact's A_ERR_CORRUPT — the V3 compaction-window check is discarded on the full-page path
**Area:** sim/sim_vals | **File:** src/sim/sim_vals.c:1219-1234 (step), 1398-1414 (frag) | **Severity:** high

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
sv_trk_step's put path (draw<45), on page-full:
```c
1219:         int rc = a_vpage_put(pool, t->blocks[page], sv_scratch, len, &slot);
1220:         int compacted = 0;
1221:         if (rc < 0){
1222:             w->s_vfull++;
1223:             if (sv_trk_compact(w, id, page, NULL, 0) == A_OK){
1224:                 compacted = 1;
...
1234:             if (rc < 0) return A_OK;   /* hard-full: slot stays deleted */
```
and sv_frag_put:
```c
1398:     if (rc < 0){
1399:         w->s_vfull++;
1400:         if (sv_trk_compact(w, id, page, NULL, 0) == A_OK){
1401:             compacted = 1;
...
1414:         if (rc < 0) return A_OK;              /* page hard-full: skip    */
```
Compare the draw<85 path, which propagates:
```c
1284:         if (t->n_tomb[page] > 0){
1285:             int rc = sv_trk_compact(w, id, page, NULL, 0);
1286:             if (rc != A_OK) return rc;
1287:         }
```

## Why this is a bug
`sv_trk_compact` is the V3 invariant check: it byte-compares every live slot against the OLD block inside the copy-forward window (lines 1086-1106), matches the live multiset on the new block, checks phantom slots and the free-space law — and returns `A_ERR_CORRUPT` with a caller-provided message on any breach. When the full-page put path invokes it, the result is tested only for `== A_OK`; on corruption it falls through to `if (rc < 0) return A_OK;` (the put's original failure), so **a detected compaction-window corruption is silently downgraded to "page hard-full"**. The invariant V3 ("compaction never corrupts a concurrent reader's slot") is asserted on this exact path — put-time compaction under tombstone pressure is the frag script's stated purpose (lines 1329-1331: "overflow forces the put-time compaction path") — and the failure is counted nowhere (`s_cmp`, `s_vfull`, no violation counter moves).

## Reproduction / trigger
Inject a vpage corruption that trips `sv_trk_compact`'s window compare while a draw<45/frag put fills the page: the run continues green. Differential proof: the same corruption hit via the draw<85 branch fails the run (rc propagated at 1286).

## Suggested fix
```c
int crc = sv_trk_compact(w, id, page, NULL, 0);
if (crc == A_OK){ compacted = 1; ...retry... }
else if (crc != A_OK) return crc;      /* corruption propagates */
```
in both call sites (1223 and 1400).
