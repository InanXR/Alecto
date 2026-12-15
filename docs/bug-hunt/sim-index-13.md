# BUG-13: OOM inside the event transport is reported as A_OK — silently dropped packets and events
**Area:** sim/sim | **File:** src/sim/sim.c:66-70 (heap), 102-133 (send hook) | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
 65: static void ev_push(ASim* s, Ev* e){
 66:     if (s->hn == s->hcap){
 67:         size_t nc = s->hcap ? s->hcap*2 : 4096;
 68:         Ev* nh = (Ev*)realloc(s->heap, nc*sizeof(Ev));
 69:         if (!nh) return;            /* event silently dropped */
 70:         s->heap = nh; s->hcap = nc;
 71:     }
...
123:     for (int c=0;c<copies;c++){
124:         Ev e = { .t = s->now + lat, .seq = 0, .kind = EV_PKT,
125:                  .buf = (u8*)malloc(len), .len = len, .dst = dst, .src = src };
126:         if (!e.buf) return A_OK;   /* "delivered" — but nothing was queued */
```

## Why this is a bug
Both OOM paths return success while losing data the rest of the simulation believes was delivered: `ev_push`'s silent drop loses a *timeout/tick/chaos* event (a lost EV_TIMEOUT stalls a client op until a later event rescues it; a lost EV_TICK stops node ticking until the next one), and `sim_send_hook` returning `A_OK` after a failed `malloc` tells the sender the datagram is in flight — the receiver never gets it, and the client's pending table waits out the full op timeout. Under the documented 2 GB machine cap (which the wave notes say is actually hit: sim_vals.c F6), these are reachable paths, and they corrupt fault-injection accounting (`st.pkt_delivered++` at 131 counts the copy that was never queued, line 126's early return happens *before* the counter but after `copies` may have already delivered one of two duplicates — a duplicate pair where the second malloc fails leaves a correctly counted half-delivery, but the single-copy case miscounts).

## Reproduction / trigger
Machine-cap pressure runs (W1D_BLOBBIG / W1D_F5CKPT repro envs documented in sim_vals.c's header).

## Suggested fix
Return `A_ERR_NOMEM` from the send hook (the caller path in transport.c treats send failure as a retry-able condition) and count drops in a new `st.pkt_oom` counter; for `ev_push`, at least count the drop and keep a healthy headroom (grow the heap eagerly).
