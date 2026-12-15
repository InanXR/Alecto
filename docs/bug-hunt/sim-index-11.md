# BUG-11: client quick-resend's attempt counter is never incremented — the 12-attempt cap is dead code; stacked timeout events also double-count retries
**Area:** sim/sim | **File:** src/sim/sim.c:250-264 (resend), 675-681 (handler) | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
250: static void client_resend(ASim* s, Client* c, u32 quick_attempt){
...
257:     int rc = A_ERR_IO;
258:     if (len) rc = a_transport_send(c->xport, c->target, 0, PM_CLIENT_REQ, buf + A_HDR, len);
259:     if (rc!=A_OK && quick_attempt < 12 && s->now <= s->quit_at){
260:         Ev e = { .t = s->now + 25000, .dst = 1, .kind = EV_TIMEOUT,
261:                  .a = (u32)(c - s->clients) };
262:         ev_push(s, &e);
263:         (void)quick_attempt;
264:     }
265: }
```
The handler re-fires the quick path with the same constant:
```c
677:             if (e.dst){   /* quick resend after transport congestion */
678:                 if (c->inflight && s->now <= s->quit_at)
679:                     client_resend(s, c, 1);
680:                 break;
681:             }
```

## Why this is a bug
The bound `quick_attempt < 12` intends "retry a congested send at most 12 times", but the handler always passes `1` and the function increments nothing (`(void)quick_attempt;` at 263 is the tell). Every failed quick resend schedules another quick resend every 25 ms until `quit_at` — unbounded (up to the run horizon), each one a fresh transport send. Combined with the main `EV_TIMEOUT` path, one op also accumulates multiple live timeout events: `client_fire` pushes one (241), every redirect pushes another (308-310), every retry pushes another (276-278). Each pending event that fires while the op is still in flight calls `client_retry`, so a single op can burn several of its 24 retries in adjacent events — ops give up (become maybe-writes) far earlier than the 250 ms×24 cadence the config suggests, silently weakening the checker's coverage (more ok=2 maybes, fewer resolved reads).

## Reproduction / trigger
Set `pkt_drop_pct=100` on a short run: the quick-resend chain fires every 25 ms until `quit_at` (count `EV_TIMEOUT` events with `dst==1`), instead of stopping after 12.

## Suggested fix
Track the attempt count on the Client (`c->quick_tries++`, pass it through the event's `a` or a per-client counter) and stop scheduling at 12; only push a new EV_TIMEOUT from a redirect/retry after consuming (removing) the previous one (e.g. tag events with the req_id and discard stale ones).
