# BUG-22: a_txn_get failures silently skip key assertions — even in the clean phase where sim_vals treats the same rc as a hard failure
**Area:** sim/sim_tx | **File:** src/sim/sim_tx.c:1226-1230 | **Severity:** low

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
1226:         for (u32 g = 0; g < W_KV_KEYS && !bad; g++){
1227:             if (dirty[g]) continue;
1228:             u64 v = 0; int present = 0;
1229:             if (a_txn_get(probe, w_kv_key(g), &v, &present) != A_OK)
1230:                 continue;
```

## Why this is a bug
Any non-A_OK `a_txn_get` — IO error, BUSY pool wedge, CORRUPT row — silently skips that key on that node, with no counter (compare `s_read_skip` in sim_vals.c:2372-2379, which at least counts, and its clean-phase tripwire at 2374-2378 which fails the run). In sim_tx there is no clean-phase distinction at all: an entire node's key space can be skipped every settle (e.g. a wedged pool returning BUSY for every resolve) and the settle reports clean. The same holds for the account loop's `a_txn_get` at 1299 (rc ignored entirely — `field[fl]` reads whatever `v/present` were left as: `present` stays 0, `field` gets 0 and is compared against the shadow — actually asserting "absent" for a row that merely failed to read).

The 1299 case is worse than a skip: a transient read error turns into a *wrong* observation (absent) that can either mask a real divergence or fabricate a false one, depending on the shadow.

## Reproduction / trigger
Make `a_txn_get` return BUSY for one node (pool wedge, the wave-documented xport class): every settle passes; with the 1299 path the account fields compare as 0 against a nonzero shadow and the failure is misattributed as a durable divergence.

## Suggested fix
Count skips (`s_read_skip++`) and fail in the clean phase exactly like sim_vals; at 1299, propagate the rc instead of fabricating `field=0/present=0`.
