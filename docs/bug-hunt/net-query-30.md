# BUG-30: HTTP — `sess_out`/`sess_send_all` pipeline: flush-attempt condition in the arrow sweep is a tautology (companion of net-query-15)
**Area:** net | **File:** src/net/arrow_flight.c:1053-1057 | **Severity:** low

## Code
```c
1053:     for (u32 i = 0; i < s->nsess; i++){
1054:         AArrowSession* q = &s->sess[i];
1055:         if (q->out_n && (pf[i + 1].revents & POLLOUT || q->out_n))
1056:             if (sess_flush(s, q) != A_OK) q->dead = 1;
1057:     }
```

## Why this is a bug
Same always-true predicate as http.c:1249 (`q->olen && (revents & POLLOUT || q->olen)` reduces to `q->out_n`), copied into the arrow sweep. The `pf[i+1].revents & POLLOUT` test — the whole point of building the poll mask with `POLLOUT` at line 1024 — is dead. Every sweep unconditionally attempts a full `sess_flush` on every non-empty session; combined with BUG-29's all-or-nothing write, the dead check also gives false confidence that writability is being respected. Poll masks at line 1024 include `POLLOUT` only when `out_n` was nonzero *at sweep start*, so responses queued mid-sweep by `sess_pump` are also flushed under a stale mask — harmless only because the condition is a tautology anyway.

## Reproduction / trigger
Static simplification (`x && (y || x) == x`). Runtime: a session with pending output whose fd never reports POLLOUT still calls `sess_flush` every sweep.

## Suggested fix
`if (q->out_n && (pf[i + 1].revents & (POLLOUT | POLLERR | POLLHUP)))`.
