# BUG-21: transfer rows are verified on exactly one caught-up node, and field 6 (user_data) is never compared at all
**Area:** sim/sim_tx | **File:** src/sim/sim_tx.c:1327-1358 | **Severity:** low-medium

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
```c
1327:         for (u32 i = 0; i < w->n_tfr && !bad; i++){
1328:             WTfr* tr = &w->tfrs[i];
1329:             if (tr->verified || tr->busy) continue;
...
1342:             u64 f[7]; int pp[7];
1343:             for (u32 fl = 0; fl < 7; fl++)
1344:                 a_txn_get(probe, w_tfr_key(tr->row.id, fl), &f[fl], &pp[fl]);
1345:             u32 ph_got = (u32)((f[5] & 0xFFFFFFFFull) >> 30) & 3u;
1346:             u32 ph_want = (u32)((tr->row.flags >> 30) & 3u);
1347:             if (f[1] != tr->row.debit_account ||
1348:                 f[2] != tr->row.credit_account ||
1349:                 f[3] != tr->row.amount.lo || f[4] != tr->row.amount.hi ||
1350:                 ph_got != ph_want){
...
1358:             tr->verified = 1;
1359:         }
```

## Why this is a bug
1. **Single-node verification**: `tr->verified` is a per-transfer global, set to 1 the first time *any* caught-up node passes the check (1358). The per-node loop (`for id` at 1210) runs (c) only for `!tr->verified`, so every later node — including all nodes that joined after the transfer committed — skips the rows. The equal-prefix law (e) at 1231-1245 only cross-checks the `W_KV_KEYS` band, never the `W_LG_TFR` band, so a transfer row that diverged between replicas (a torn apply on one node, a bad snapshot restore) is invisible: (c) checked it exactly once, on whichever node happened to be scanned first. The (b) account-field check cross-compares only via the assembled-vs-shadow compare on the reference node (1308-1313 also gated by `adirty`), not the tfr rows themselves.
2. **user_data never compared**: `f[6]` is fetched (1344) and dropped — the transfer's `user_data` (stored at 464, `req.user_data = req.id`) is never verified against `tr->row.user_data`, so corruption or loss of that field passes every gate.

## Reproduction / trigger
Corrupt a tfr row's field 1 on a non-reference replica after its first verification: no check fires (account sums unaffected; (e) doesn't cover the band). Same for any user_data divergence on any replica.

## Suggested fix
Move the `tr->verified = 1` latch out of the per-node loop (verify on every caught node until the run ends, or track a per-node verified mask), and add `|| f[6] != tr->row.user_data || pp[6] == 0` to the compare at 1347.
