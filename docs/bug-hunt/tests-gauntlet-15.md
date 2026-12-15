# BUG-15: Gauntlet ledger abort path never voids the shadow reservation — stranded pending/credits accumulate and the phase decays to a silent no-op
**Area:** tests/gauntlet/contracts | **File:** scripts/gauntlet_v2.sh:761-797 | **Severity:** medium

**STATUS: FIXED — wave B4+B5 (dde9529): the gauntlet rebuilt — seed-first readiness, the ledger stride + monotone req ring, the void-on-abort, the all-ten-surface demand gates, the ws_drain carried-state machine.**

## Code
```c
761:     if (a_ledger_reserve(&g_acct[d], &g_acct[c], &row, &t, &e) != A_LGR_OK)
762:         return;
...
777:     int rc = a_txn_commit(tx);
778:     for (int spin = 0; rc == A_ERR_BUSY && spin < 4000; spin++){
779:         drain_udp_all();
780:         tick_all();
781:         rc = a_txn_commit(tx);
782:         if (rc == A_OK) break;
783:     }
784:     if (rc != A_OK){
...
790:         (void)a_txn_abort(tx);
791:         a_txn_free(tx); c_txn_busy++; return;
792:     }
793:     a_txn_free(tx);
794:     if (a_ledger_post(&g_acct[d], &g_acct[c], &row, &e) != A_LGR_OK)
795:         return;
796:     c_ledger_ok++;
```

## Why this is a bug
`a_ledger_reserve` (src/tx/ledger.c:158-201) mutates the shadow immediately:
`credit->credits_posted += amount` and `debit->pending_out += amount`. The
commit-failure path (784-792) aborts the raft txn but never calls
`a_ledger_void` — the reservation is stranded forever:
- The conservation identity `sum(debits)+sum(pending) == sum(credits)` still
  holds (a lone reserve is identity-preserving), so the end-of-run gate
  `a_ledger_check_conservation(g_acct, ...)` at line 2027/2065 **cannot detect
  it** — the gate is structurally blind to stranded reservations.
- Each stranded reserve permanently decays the debit account's availability
  (`avail_ok` = debits+pending ≤ credits, ledger.c:182-186) and inflates the
  credit account with money that never existed durably. Under the kill cadence
  `c_txn_busy` accumulates (the driver even prints txn_busy=N), so after enough
  failed commits the reserve at 761 starts failing INSUFFICIENT and
  `ledger_round` silently returns at 762 — no counter increments, no gate.
- Same class at 794: a failed post also leaves the reservation stranded.
The phase therefore degrades to "no transfers, conservation trivially green",
and nothing distinguishes that from a healthy run (see BUG-16: `c_ledger_ok`
is never gated nonzero).

## Reproduction / trigger
Run kill rounds with `GDRV_TIMING=1`: `txn_busy` grows every round; each busy
event strands 1..10 credits of pending. After ~100 busy events on the same
debit account, reserves fail INSUFFICIENT and `ledger=` in the final report
stagnates while `conservation=0` (pass).

## Suggested fix
On the failure path call `a_ledger_void(&g_acct[d], &g_acct[c], &row, &e)`
before `a_txn_abort` (the row is still in RESERVED phase), and on post-failure
likewise. Additionally gate `c_ledger_ok > 0` in the driver's final check so a
fully-decayed ledger phase cannot pass silently.
