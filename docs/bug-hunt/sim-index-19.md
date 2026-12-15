# BUG-19: a failed ledger shadow-apply leaves the flight live forever with its accounts excluded from every settle — s_consv counts a failure no gate ever reads
**Area:** sim/sim_tx | **File:** src/sim/sim_tx.c:470-482 (mutate-then-check), 573-579 (zombie), 1104-1108 (gate that doesn't fire) | **Severity:** medium-high

**STATUS: DEFERRED — v2.1.2 release wave: sim-harness measurement-quality item (test-tool code, not shipped product), evidenced in the release census (V2.1.2-PLAN); owner: the v0.x hardening pass.**

## Code
The cap check runs *after* the shadow has already been mutated:
```c
473:     if (f->tfr_op == 0){
474:         for (u32 i = 0; i < f->n_req; i++){
...
476:             if (a_ledger_reserve(&w->acct[f->req[i].debit_account],
477:                                  &w->acct[f->req[i].credit_account],
478:                                  &row, &f->req[i], &err) != 0 ||
479:                 w->n_tfr >= W_TFR_CAP){
480:                 snprintf(why, cap, "shadow reserve replay failed err=%d",
481:                          (int)err);
482:                 return A_ERR_CORRUPT;
```
The finalize path on failure:
```c
573:         case WK_LEDGER:
574:             if (w_ledger_shadow_apply(w, f, why, sizeof why) != A_OK){
575:                 w->s_consv++;             /* leave the slot live: the run
576:                                            * fails loudly at the step's
577:                                            * conservation gate anyway */
578:                 return;
579:             }
```
and the step gate the comment relies on:
```c
1104:     ALedgerErr err;
1105:     if (a_ledger_check_conservation(w->acct, w->n_acct, &err) != 0){
1106:         w->s_consv++;
1107:         return A_ERR_CORRUPT;
1108:     }
```

## Why this is a bug
The claimed loud failure never happens: the shadow-apply was *skipped*, so the shadow ledger is unchanged and `a_ledger_check_conservation(w->acct, ...)` at 1105 still holds — the run does not fail. What actually happens on every subsequent step: `a_txn_commit(f->t)` (1077) returns A_OK again (already committed), `w_finalize_commit` re-enters, the apply fails again, `s_consv++` — forever. The flight is never freed (`w_flight_free` only runs on success) and `w_release_ledger_busy` is never called, so its accounts stay `acct_busy` → `adirty` at every settle (1179) → their durable rows are **excluded from all assertion forever**, precisely the divergence the shadow/cluster disagreement would show. `s_consv` is only ever *printed* (`cv=%llu`, report line 1569); tests/test_sim_tx.c gates step rc, check rc, drain, convergence — never the counter.

The reachable trigger is the cap race at 476-479: two concurrent reserve flights with `n_tfr == W_TFR_CAP-1` both pass the launch check (811); the first finalize fills the log; the second mutates the shadow via `a_ledger_reserve` and *then* hits the cap check, returning CORRUPT — after the shadow was already mutated and with no WTfr row recorded, so the shadow and cluster diverge on an account nobody can ever assert.

## Reproduction / trigger
Drive the ledger with `tx_ledger_accounts` high and soak until `n_tfr` reaches 4096 with two reserve flights in flight (W4A_STEPDBG shows the slot stuck; report shows `cv=` climbing every step).

## Suggested fix
Check the cap before mutating (`if (w->n_tfr + f->n_req > W_TFR_CAP) return CORRUPT;` ahead of the loop), and on any shadow-apply failure release the busy accounts, free or convert the flight to an abandon, and return A_ERR_CORRUPT from the step (a conservation-class failure is a hard invariant per the file's own (b) law).
