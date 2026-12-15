# BUG-13: Gauntlet OLTP derives req ids from the lagging ack counter — session-contract violation: dedup silently drops writes and mints phantom acks
**Area:** tests/gauntlet/contracts | **File:** scripts/gauntlet_v2.sh:1901-1911 vs src/consensus/cluster.c:1088-1092 | **Severity:** high

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census one-liners — the monotone OLTP req base, the pin-balance law on the live oracle, the all-rows denied-key walk, EINTR retries, send-ALL backpressure, the real-env write bound.**

## Code
```c
1900:         /* 1. mixed OLTP: 8 writes spread over the shard groups */
1901:         for (u32 i = 0; i < 8; i++){
1902:             u64 k = a_rng_below32(&g_rng, 256);
1903:             u64 v = a_rng_next(&g_rng);
1904:             u32 grp = (u32)((g_band | k) >> 63);   /* the contiguous split */
1905:             int lead = leader_of(grp);
1906:             if (lead < 0) continue;
1907:             (void)a_node_client_submit(g_node[lead], 0xC4E1,
1908:                                    1000000000ull + c_acked * 16 + i,
1909:                                    CL_OP_PUT, g_band | k, v,
1910:                                    NULL, ack_cb, NULL);
1911:         }
```
Dedup hit path (src/consensus/cluster.c):
```c
1088:     ARMsg* d = dedup_lookup(n, client_id, req_id);
1089:     if (d){
1090:         if (cb) cb(ctx, d);
1091:         return A_OK;
1092:     }
```

## Why this is a bug
The session contract (include/txn.h:89-91, restated in cluster.c:737-739)
requires a client's req ids to be strictly increasing and never reused. The
gauntlet derives them from `c_acked` — a *lagging* counter that only advances
when ack callbacks fire. Two failure shapes:
1. **Zero-ack round ⇒ identical req ids**: if no ack lands during a whole round
   (leadership churn under the kill cadence, full pending table, BUSY rejects),
   round N+1 resubmits the exact req ids `1e9 + C*16 + i` with *different*
   keys/values. For any of those (client, req) pairs already completed,
   `dedup_lookup` returns the memoized response: the new write is **silently
   dropped**, and `ack_cb` fires with `granted==1` from the *stale* response —
   `c_acked++` counts a **phantom ack for a write that never entered the log**.
   The phantom acks then advance the req-id window again, hiding the stall.
2. **Still-pending ⇒ duplicate proposal**: if round N's submits are pending
   (not yet completed ⇒ dedup miss) when round N+1 reuses the same ids, the
   leader proposes a **second entry with the same (client, req)**. Local
   submits carry `o.client = 0` (a_node_client_submit memsets the op), so the
   apply-time session-row zombie check does not exist for this traffic; the op
   double-applies with two different values (apply order decides the final
   value, not round order), and both pendings complete → two acks → c_acked
   inflates by 2 per submit.
Both corrupt the gauntlet's ground truth: `c_acked` feeds the EV_MARK durability
row (`g_marker_v = c_acked`), so the --expect regression law itself can be
inflated by phantom acks.

## Reproduction / trigger
Run a kill round with a fast kill timer; instrument `a_debug` zombie drops and
compare `c_acked` at round end against the number of `a_node_client_submit`
calls that returned A_OK *and* were fresh (not dedup hits). Under chaos, zero-
ack rounds are common (a single BUSY round with a deposed leader suffices).

## Suggested fix
Use a monotone submit counter: `static u64 next_req = 1000000000ull; ...
a_node_client_submit(..., next_req++, ...)` — the session contract only needs
strictly-increasing per client; deriving ids from an un-acked counter is the
defect. (The marker submit at line 2009 already derives from g_marker_v, which
is monotone — only the OLTP path is broken.)
