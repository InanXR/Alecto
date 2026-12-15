# BUG-31: q_refill multiplies elapsed-us by the QPS rate in u64 — long idle tenants overflow the bucket math
**STATUS: FIXED — v2.1.2 backlog sweep batch 12 (elapsed clamped where the gain already saturates; the 2^64/1000-microsecond clock-jump regression in test_auth_wasm — pre-fix FAILS with the spurious BUSY throttle).**
**Area:** auth | **File:** src/auth/auth.c:1198-1209 | **Severity:** low

## Code
```c
1198: static void q_refill(AAuth* a, u64 tid, AAuthQ* q){
1199:     if (!a->env) return;
1200:     u64 now = a->env->now_us;
1201:     if (now > q->last_us){
1202:         u64 gain = (now - q->last_us) * (u64)A_AUTH_QPS_RATE;
1203:         u64 cap  = (u64)A_AUTH_QPS_BURST * 1000000ull;
1204:         q->micro = (q->micro + gain > cap) ? cap : q->micro + gain;
1205:         q->last_us = now;
1206:     }
```

## Why this is a bug
`(now - last_us) * RATE` is a raw u64 multiply with no overflow check. With
the persisted quota row's `last_us` anchor far in the past (a tenant idle for
months in real deployments, or instantly under the sim's virtual clock, which
jumps by stall/days at a time), the product exceeds 2^64 and wraps:
`gain` becomes a small or arbitrary value, so the bucket is under-refilled
(tenant spuriously throttled, A_ERR_BUSY despite an empty bucket being a
billing-visible denial) or, when the wrap lands high, gets clamped to cap —
inconsistent either way with the documented "restart recomputes the refill
identically from (micro, last_us)" law (auth.c:96-100).

## Reproduction / trigger
Persist a quota row at t0, advance the env clock by > 2^64/RATE microseconds
(sim: single large a_env time jump), then a_auth_quota_check.

## Suggested fix
Clamp the elapsed time first: `u64 elapsed = now - q->last_us; if (elapsed >
cap / RATE) gain = cap; else gain = elapsed * RATE;`
