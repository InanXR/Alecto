# BUG-15: HTTP sweep pass-2 flush condition is a tautology — the POLLOUT check is dead code
**Area:** net | **File:** src/net/http.c:1246-1252 | **Severity:** low

## Code
```c
1246:     /* pass 2: flush pending output */
1247:     for (u32 i = 0; i < s->n_sess; i++){
1248:         ASess* q = &s->sess[i];
1249:         if (q->olen && (pf[i + 1].revents & POLLOUT || q->olen)){
1250:             if (sess_send_all(q) != A_OK){ q->dead = 1; q->close_after = 1; }
1251:         }
1252:     }
```

## Why this is a bug
The guard simplifies to `q->olen && (... || q->olen)` ≡ `q->olen` — the `pf[i + 1].revents & POLLOUT` test is dead code. Beyond the logic smell, this masks a real index-desynchronization: pass 1 may shrink `s->n_sess` (WebSocket takeover swaps the *last* session into a freed slot, http.c:1028/1240-1245), after which `pf[i+1]` belongs to a different (or taken-over) fd. The intended behavior — "flush only sessions the poll reported writable" — is not what executes; instead every session with pending output gets a `send()` attempt each sweep (mostly harmless EAGAIN, but the writability gating the code was written for is gone and the stale `revents` of a *different* connection can decide the branch in the one place it still matters: nothing, since `|| q->olen` short-circuits it).

## Reproduction / trigger
Static: `q->olen && (X || q->olen)` is `q->olen`. Dynamic: observe that a session whose fd is not writable (no POLLOUT in `revents`) still calls `sess_send_all` every sweep.

## Suggested fix
```c
if (q->olen && (pf[i + 1].revents & (POLLOUT | POLLERR | POLLHUP)))
```
and re-derive the pf/sess alignment after takeover (or re-poll) — or drop the condition honestly and document unconditional flush attempts.
