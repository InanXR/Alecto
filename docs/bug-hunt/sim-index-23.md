# BUG-23: chaos replay's bit-for-bit compare is indexed by feed position but the control log has gaps — one ctl-host crash permanently disables the entire crash-recovery differential
**Area:** sim/sim_dbsp | **File:** src/sim/sim_dbsp.c:607 (replay compare), 588+629-630 (append), 652 (sync hook same bug) | **Severity:** medium-high

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
Entries are appended only when the CTL handle emitted them, but indexed by absolute feed position:
```c
588:     ent->fpos = w->cmp_pos;              /* feed position (alignment key) */
...
629:     if (w->cmp_target == 0)
630:         return vlog_append(w, &w->vlog[vid], idx, rows);   /* ctl only */
```
The replay compare assumes `e[i]`'s fpos == i:
```c
603:     if (w->cmp_replay){
604:         /* replayed suffix: must equal the control's recorded emission for
605:          * the same feed position, bit for bit (crash-recovery (c)) */
606:         const W4ViewLog* vl = &w->vlog[vid];
607:         if (w->cmp_pos < vl->n && vl->e[w->cmp_pos].fpos == w->cmp_pos){
608:             if (vl->e[w->cmp_pos].idx != idx ||
609:                 !zeq(&vl->e[w->cmp_pos].rows, rows)){
...
615:         } else {
616:             w->st.replay_cmp_skip++;       /* control was down here once */
617:         }
```

## Why this is a bug
`vlog[]` is a dense array of the ctl's *recorded* emissions. When the ctl host is down (chaos close, node kill), those feed positions produce no entries — the array gets a hole. After the first hole, `vl->e[cmp_pos]` no longer lines up: for every subsequent feed position the entry at that index carries a *different, later* fpos, so the `fpos == cmp_pos` guard fails and the compare is skipped — **not just for the gap, but for every position after it, for the rest of the run**. Invariant (c) — "the view state restored from the durable checkpoint ... matches the never-restarted control BIT FOR BIT, including every re-emitted delta of the replayed suffix" — is the workload's core crash-recovery claim, and after any ctl-host crash it silently reduces to `replay_cmp_skip++` with no comparison at all. The counter itself is never surfaced (the report format at 2025-2048 has no skip field) and no gate reads it, and the same O(1)-lookup assumption is repeated in `sync_hook` (652).

## Reproduction / trigger
Kill the ctl host once mid-run (its scheduled crash class), then force a chaos-host crash: every replayed emission takes the 616 path. Instrument `st.replay_cmp_skip` before/after.

## Suggested fix
Resolve the entry by fpos (the entries are append-ordered: binary-search `vl->e` for `fpos == cmp_pos`, or store the map position→entry-index), or make the ctl append placeholder entries while down so positions stay dense.
