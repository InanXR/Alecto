# BUG-30: a_auth_refresh_use's overlay path ignores row_del's failure — a non-leader "consumes" a token that stays live cluster-wide
**STATUS: FIXED — v2.1.2 backlog sweep batch 12 (the overlay consume propagates the non-leader BUSY — un-tombstones and refuses like the durable path; the legitimate same-leader in-flight-put NOTFOUND window is preserved). Dedicated deposed-leader regression deferred: the fixture has no leadership-migration machinery — the fix mirrors the durable-path discipline the existing follower-BUSY gate already pins.**
**Area:** auth | **File:** src/auth/auth.c:1035-1046 | **Severity:** medium

## Code
```c
1035:     for (u32 i = 0; i < a->n_rtm; i++){
1036:         if (a->rtm[i].kind != kind || a->rtm[i].slot != slot) continue;
1037:         if (!a->rtm[i].live || memcmp(a->rtm[i].token, token, 32) != 0)
1038:             return A_ERR_NOTFOUND;               /* tombstone or mismatch  */
1039:         u64 tid = a->rtm[i].tid, uid = a->rtm[i].uid;
1040:         u32 role = a->rtm[i].role;
1041:         a->rtm[i].live = 0;                      /* tombstone               */
1042:         memset(a->rtm[i].token, 0, 32);
1043:         (void)row_del(a, kind, slot);            /* already consumed        */
1044:         if (out){ out->tenant_id = tid; out->user_id = uid; out->role = role; }
1045:         return A_OK;
1046:     }
```

## Why this is a bug
row_del is a catalog submit; on a non-leader node it is refused synchronously
with A_ERR_BUSY (the durable path just below, line 1060-1061, correctly treats
that as "not consumed" and returns the error). The overlay path at line 1043
discards the return code: it marks the token consumed IN THIS PROCESS and
returns A_OK with claims. Nothing durable happened — the row is still live in
the raft log and on the leader. The caller believes the one-shot token was
consumed (and it can never be used on this node again), while any other node
— or this node after a restart (the overlay is in-RAM only) — accepts the same
token and mints a fresh JWT. The one-shot rotation guarantee ("a second use
fails", file header lines 78-81) is broken across nodes precisely in the
multi-node deployments refresh tokens exist for.

## Reproduction / trigger
Send the refresh request to a follower (route the request to any non-leader
node), get A_OK; replay the same token against the leader — it succeeds again.

## Suggested fix
Check row_del's rc in the overlay path: on failure, un-tombstone and return the
error (let the caller retry at the leader), matching the durable path's
discipline.
