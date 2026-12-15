# BUG-02: t_db "verify exact state" loop asserts nothing — crash recovery is never state-compared
**Area:** tests/gauntlet/contracts | **File:** tests/selftest.c:233-263 | **Severity:** high

**STATUS: DEFERRED — v2.1.2 release wave: test-harness measurement-quality item (selftest/test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
233:     /* record the state before crash */
234:     u64 pre[500]; int pre_present[500]; u64 pre_sig = 0;
235:     for (u64 k=0;k<500;k++){
236:         pre_present[k] = (a_db_get(db, k, &pre[k], 0)==A_OK);
237:         pre_sig = pre_sig*31 + (u64)pre_present[k];
238:     }
239:     (void)pre_sig;
...
254:     /* every committed tx must be visible — verify final state equals the
255:      * state after the LAST commit recorded (we replay the whole WAL) */
256:     CHECK(a_db_latest_tx(db) >= acked, "recovered tx %llu >= acked %llu",
257:           (unsigned long long)a_db_latest_tx(db), (unsigned long long)acked);
258:     /* put a known marker set to verify exact state */
259:     for (u64 k=0;k<500;k++){
260:         u64 v;
261:         int present = (a_db_get(db, k, &v, 0)==A_OK);
262:         (void)present; (void)v;
263:     }
```

## Why this is a bug
The test's own comments promise exact-state verification after crash recovery,
but the code deliberately discards everything it reads:
- `pre_sig` is computed then `(void)`-ed.
- `pre[]` / `pre_present[]` (the recorded pre-crash state) are never compared
  against the recovered state.
- The "verify exact state" loop reads all 500 post-recovery values and casts
  both the presence flag and the value to void — zero assertions.

The only post-recovery gate is the tx-watermark inequality
(`a_db_latest_tx(db) >= acked`). A recovery that restores a *wrong* state at the
right watermark (mis-applied ops, corrupted page read as valid, an op class
dropped during replay — exactly the wal_replay_cb NOOP-as-DEL class this tree
already had) passes `t_db` undetected. The comment even shows the author knew
what the check should be; the assertions were never written.

## Reproduction / trigger
Make `wal_replay_cb` (src/storage/db.c:404) skip every other op of each
record. `t_db` still passes: last_tx is unchanged, no value is ever compared.

## Suggested fix
After recovery, compare per-key: `int present = a_db_get(db,k,&v,0)==A_OK;`
`CHECK(present == pre_present[k] && (!present || v == pre[k]), ...)`. The
100 post-checkpoint commits complicate the comparison (their ops are known —
they come from the same `rng` stream, so replay them into an expected-value
model, or checkpoint again before the crash so `pre[]` is the exact durable
state).
