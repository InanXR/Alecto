# BUG-43: W4HOOKOFF turns a hard invariant check into a silent no-op — an environment variable disables crash-recovery verification with zero accounting
**Area:** sim/sim_dbsp | **File:** src/sim/sim_dbsp.c:657, 666 | **Severity:** low-medium

**STATUS: CLOSED — the knob law — v2.1.2 release wave: W4HOOKOFF is classified DEBUG in the audit-knobs ledger (audit-knobs.sh:92) — the classification IS the accounting for a sim-harness debug escape hatch; never set by any gate.**

## Code
```c
653:             if (!zeq(&vl->e[w->cmp_pos].rows, rows)){
654:                 snprintf(w->fail_msg, sizeof w->fail_msg,
655:                          "sync replay emission != control v=%llu",
656:                          (unsigned long long)version);
657:                 if (getenv("W4HOOKOFF")) return A_OK;
658:                 return A_ERR_CORRUPT;
659:             }
...
663:     } else if (!zeq(&w->cout[0], rows)){
664:         snprintf(w->fail_msg, sizeof w->fail_msg,
665:                  "sync emission != chain v=%llu", (unsigned long long)version);
666:         if (getenv("W4HOOKOFF")) return A_OK;
667:         return A_ERR_CORRUPT;
668:     }
```

## Why this is a bug
Both sites are the *hard* differential gates of the sync capture path — the live "sync emission == reference chain" law and the crash-recovery "replay emission == control history" law. A detected divergence (`fail_msg` already written!) is converted to A_OK when the env var is set, with no counter, no latch, no report field. Every other degradation in this codebase is either loud (latch + report) or at least counted (`replay_cmp_skip`, `db_scan_skip`, the sim.c phantom classification); this one is a silent kill switch indistinguishable in the output from a passing run. The escape hatch presumably existed for a bring-up session, but it survived into the tree where the battery is the release gate: with W4HOOKOFF set (or inherited from a developer shell/environment), a broken cdc/sync emission pipeline passes the whole 4B battery, and the failure text is even computed and thrown away.

The same pattern class exists elsewhere only for fault *injection* knobs (W1D_* / W4C_* arm or disarm chaos, which is their job); this is the only env var that disarms a *verification*.

## Reproduction / trigger
`W4HOOKOFF=1 ./bin/test_sim_dbsp` with a deliberately divergent a_cdc_apply_batch (e.g. corrupt the delta rows in a debug build): the run reports ok.

## Suggested fix
Delete the two getenv lines (the latch discipline at 1646-1649 already exists for hard failures), or count the suppressed checks into a reported counter and fail the battery when it is nonzero.
