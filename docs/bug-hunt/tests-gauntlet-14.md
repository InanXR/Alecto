# BUG-14: Gauntlet ledger phase reuses client 0x1ED6E with req bases 2 apart while each txn consumes ~11 reqs — overlapping (client, req) ranges
**Area:** tests/gauntlet/contracts | **File:** scripts/gauntlet_v2.sh:753-765 vs src/tx/txn.c:640-656 | **Severity:** high

**STATUS: FIXED — wave B4+B5 (dde9529): the gauntlet rebuilt — seed-first readiness, the ledger stride + monotone req ring, the void-on-abort, the all-ten-surface demand gates, the ws_drain carried-state machine.**

## Code
```c
753:     t.id = 1 + c_ledger_try++;   /* unique per attempt: the client dedup
754:                                     replays the first failure forever if
755:                                     the id only advances on success */
...
765:     ATxn* tx = a_txn_begin(g_node[lead], 0x1ED6E, 1000000ull + t.id * 2, &clock);
```
Per-txn req consumption (src/tx/txn.c):
```c
640:     u32 n = t->n_puts, r = 0;
642:     if (pub[i]) t->rows[r++] = ...
643:     for (u32 i = 0; i < n; i++)
644:         t->rows[r++] = (ATxnRow){ intent_vrow_key(t->ks[i], t->id), t->vs[i] };
645:     for (u32 i = 0; i < n; i++)
646:         t->rows[r++] = (ATxnRow){ a_txn_intent_key(t->ks[i]), t->id };
647:     t->rows[r++] = (ATxnRow){ status_spill_key(t->id, 1), t->id };
648:     t->rows[r++] = (ATxnRow){ status_spill_key(t->id, 2), a_hlc_encode(t->hlc) };
649:     for (u32 i = 0; i < n; i++)
650:         t->rows[r++] = (ATxnRow){ status_spill_key(t->id, 3 + i), t->ks[i] };
651:     t->rows[r++] = (ATxnRow){ a_txn_status_key(t->id), ... };
653:     t->n_rows = r;
655:     for (u32 i = 0; i < r; i++) fire_row(t, i);   /* each: req = t->next_req++ */
```

## Why this is a bug
Every ledger transfer is a 2-intent txn on ONE fixed client id (0x1ED6E). The
stage fires 2 vrows + 2 anchors + 2 intent-list spills + 2 status spills +
status = 8 rows, plus up to 2 predecessor publishes; the resolve fires 3 more
(`COMMITTED` status + 2 plain publishes) — ~11-13 req ids consumed from
`next_req = 1000000 + t.id*2`. The next transfer's base is only +2 higher
(`t.id = 1 + c_ledger_try++`), so **every subsequent ledger txn's req range
overlaps ~9-11 reqs of its predecessor's range on the same client** — a direct
violation of the session-row/dedup contract ("req counter must be strictly
increasing per client") that txn.h:89-91 mandates and txn.c:115-118 relies on
("Every submit consumes a fresh req id (session contract: strictly increasing
per client ...)").
Consequences, per dedup_lookup (cluster.c:1088):
- Overlapped rows of transfer N+1 hit the memoized response of transfer N:
  the row **never enters the log**, and `ack_cb` sets `SUB_OK` from the stale
  granted response — the txn's commit machinery then believes rows replicated
  that don't exist, and can resolve COMMITTED while the durable ledger rows
  (the folded hash encodings) are absent.
- The phase's output counters can't see it: `c_ledger_ok` increments off the
  shadow-side post (which happens after the "successful" commit), and nothing
  durable is ever verified (see BUG-15/16). DEDUP_SLOTS=8192 makes the stale
  entries reliably present.
Note the 4A sim workload got this right (one fresh client id per ATxn,
`w->cid_ctr++`); the gauntlet's ledger phase is the outlier.

## Reproduction / trigger
Add a counter on `dedup_lookup` hits with client 0x1ED6E during a gauntlet
round: hits appear as soon as two ledger rounds commit back-to-back on the same
leader (req bases 1000002/1000004 vs consumed ranges ~1000002..1000013).

## Suggested fix
Give each ledger txn a fresh req base with headroom: track
`static u64 lg_req = 1000000ull;` and pass `lg_req; lg_req += 4096;` per txn
(matches the workload's discipline), or allocate a fresh client id per txn like
sim_tx does. Keep `t.id` unique for the *txn id* — but decouple it from the req
base.
