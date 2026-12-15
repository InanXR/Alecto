# BUG-18: TOOBIG on a retry is treated as "still in flight" — the flight lingers into a watch instead of being rejected like launch-time TOOBIG
**Area:** sim/sim_vals | **File:** src/sim/sim_vals.c:671-687 (submit), 719-741 (drive) | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
Launch rejects permanently:
```c
894:         if (sv_submit(w, f) == A_ERR_TOOBIG){
895:             f->state = 0;                   /* never left the client      */
896:             w->key_busy[key] = 0;
897:         }
```
Retry keeps the flight alive on the same rc:
```c
731:     for (int i = 0; i < SV_MAX_FLY; i++){
732:         VFly* f = &w->fly[i];
733:         if (f->state != 1) continue;
734:         if (f->retry){
735:             int rc = sv_submit(w, f);
736:             if (rc != A_OK && rc != A_ERR_TOOBIG) f->retry = 1;
737:         } else if (w->now > f->deadline){
738:             f->state = 2;                  /* watch: settle decides       */
739:         }
740:     }
```

## Why this is a bug
`sv_submit` returns `A_ERR_TOOBIG` as a *permanent framing-cap rejection* (line 683-686: "framing cap: permanent reject"). On the retry path (redirect re-submits with `f->klass==1`), the condition at 736 explicitly *excludes* TOOBIG from re-arming `f->retry`, so the flight sits in state 1 with `retry==0` until the deadline, then becomes a **watch** — and the watch resolver then reads the cluster to decide landed/dropped for an op that was never (re-)submitted and whose earlier attempt may have been the one that hit the cap. If the *first* submission already committed (redirect only means "not leader at that instant"), the watch resolves "landed" — correct; but if the first attempt never left the coordinator and the resubmit hits TOOBIG (same bytes, same cap — deterministic), the op is dead yet the harness still spends a full watch cycle on it and the shadow can absorb a "dropped" for an op that a correct client library would have rejected at submit time (launch-time symmetry). The bookkeeping difference also starves `s_vrej` (the permanent-reject counter only counts launch-path rejects).

## Reproduction / trigger
A var-class flight with vlen at the framing cap whose first submit gets granted==2 (leader change): the retry at 735 returns TOOBIG; the flight becomes a watch at the deadline instead of freeing its slot immediately.

## Suggested fix
```c
if (rc == A_ERR_TOOBIG){ f->state = 0; w->key_busy[f->key] = 0; continue; }
```
in the retry loop, matching line 894-897.
