# BUG-44: a_auth_refresh_issue returns TOOBIG AFTER the durable row landed — an unclaimable live refresh token
**STATUS: FIXED — v2.1.2 backlog sweep batch 12 (the overlay slot is reserved BEFORE the durable row_put — a full overlay refuses with nothing left behind). Dedicated regression deferred: the leaked row is internal catalog state behind a hash-chosen cell — not externally observable without the cell or restart machinery; the fix is a pure reorder.**
**Area:** auth | **File:** src/auth/auth.c:992-1019 | **Severity:** low

## Code
```c
 992:     u8 row[80];
 993:     u32 len = enc_rt(row, tenant_id, user_id, role, tok, now);
 994:     rc = row_put(a, kind, slot, row, len);
 995:     if (rc != A_OK) return rc;
996:
997:     /* insert: overwrite a tombstone at the same cell if present, else
998:      * replace the OLDEST tombstone when full, else append              */
999:     u32 dst = a->n_rtm;
1000:     if (dst >= A_AUTH_MAX_RT_LIVE){
1001:         dst = A_AUTH_MAX_RT_LIVE;                 /* find oldest tombstone */
1002:         for (u32 i = 0; i < a->n_rtm; i++)
1003:             if (!a->rtm[i].live){ dst = i; break; }
1004:         if (dst == A_AUTH_MAX_RT_LIVE) return A_ERR_TOOBIG;
1005:     }
...
1018:     memcpy(token_out, tok, 32);
1019:     return A_OK;
```

## Why this is a bug
The durable row is committed at line 994 BEFORE the in-handle overlay insert
is attempted. When the overlay is full with no tombstone, line 1004 returns
A_ERR_TOOBIG and the caller NEVER receives tok — but the row is live in the
catalog: the token exists durably, is a valid one-shot credential, and nobody
holds it. The grid cell stays occupied (it counts against the 3200-cell cap)
until some restart's durable-path use consumes it — which can never happen
legitimately since the bytes never left the node. That is both a security
hygiene problem (valid unclaimed credentials accumulating) and a capacity
leak against the documented 3200-token cap.

## Reproduction / trigger
Fill all 256 overlay slots with live tokens (no tombstones), then issue one
more: durable row_put succeeds, TOOBIG returned, token bytes lost.

## Suggested fix
Validate/reserve the overlay slot BEFORE row_put (or on TOOBIG after the
commit, immediately row_del the just-written token).
