# BUG-alpha-storage-07: pub_batch_classify reports A_OK while publish rows are only PROPOSED — deposition then loses them, and the B12 sweep refuses that txn forever (retention leak)
**Area:** tx | **File:** src/tx/txn.c:393-403 (classify), 1042-1045 (the A_OK transition) × src/tx/txn.c:1332-1343 (the sweep gate) | **Severity:** medium

## Code
```c
// src/tx/txn.c:393-403 — classify: PENDING counts as fine:
static int pub_batch_classify(ATxn* t){
    u32 ri = t->resolve_at;
    int stuck = 0;
    for (u32 i = ri + 1; i < t->n_rows; i++)
        if (t->sub_state[i] == SUB_FAILED) stuck = 1;
    if (!stuck) return 0;          // ← SUB_PENDING rows are "not stuck"
    ...
}

// src/tx/txn.c:1041-1045 — the A_OK transition over PENDING publishes:
            for (u32 i = ri + 1; i < t->n_rows; i++) pub_fire(t, i);
            switch (pub_batch_classify(t)){
                case 0:
                    t->state = TXS_COMMITTED;
                    return A_OK;    // ← caller acked while entries are
                                    //   merely proposed (uncommitted)

// The B18 law's own premise (txn.c:369-373): "A not-leader reject is
// synchronous and never proposes, so the flag is set only on acceptance"
// — acceptance into the LOCAL log is treated as durability. Raft
// disagrees: a proposed entry that never replicates is truncated away by
// the next leader and never applies.

// src/tx/txn.c:1332-1343 — the B12 sweep then refuses this txn forever:
                if (c->phase == A_TXN_COMMITTED){
                    u64 plain = 0, vr = 0;
                    int hp = a_db_get(db, keys[q], &plain, 0)==A_OK;
                    int hv = a_db_get(db, intent_vrow_key(keys[q], c->txn),
                                      &vr, 0)==A_OK;
                    /* the plain row must already answer what the intent
                     * path would ... */
                    if (!hp || (hv && plain != vr)) ok = 0;   // ← hp==0 forever
                }
```

## Why this is a bug
Two modules' contracts compose into a leak:

1. **The publish loss itself.** At the ack transition the commit decision
   is durable (status row applied — B13), and the plain-key publishes are
   *availability* rows. `pub_batch_classify` returns 0 ("fine, report
   A_OK") when no publish row is `SUB_FAILED` — i.e. also when rows are
   `SUB_PENDING`, meaning "proposed into the local leader's log". If the
   leader is deposed before those entries commit, the next leader
   truncates them; they never apply; the pending-table slots never fire
   (they are only cleared by a snapshot install of that group —
   cluster.c:676-681); and since the txn already reported A_OK and set
   `TXS_COMMITTED`, **nothing ever re-fires them** — the B18 completion
   loop only runs while the txn reports BUSY (`pub_wait`), and
   `a_txn_commit` short-circuits on `TXS_COMMITTED` (txn.c:959).
2. **The retention deadlock.** For such a txn, the plain key never
   receives the value, the anchor still names the txn, and its status row
   reads COMMITTED with a live vrow. When the B12 sweep reaches it, the
   per-key verify demands the plain row (`!hp ⇒ ok = 0`) — which can
   never become true, because the only writer of that plain row (the lost
   publish, or a successor that would first republish) is gone. The txn's
   spills/vrows/status are **unsweepable forever** — the exact unbounded
   txn-band row pile the B12 retention law exists to bound, reintroduced
   through the publish-loss window. (Bug alpha-storage-01 shows the same
   verify gate turning into a writer poison; here it is the retention side
   that wedges.)

The value itself is not lost to readers — the intent path (anchor +
COMMITTED status + vrow) still answers — but the module's own documentation
(btree-side availability, "the plain row a committed value, never a hole")
is violated for guard-fallback readers, the pending table leaks up to
`n_puts+1` slots per occurrence, and the sweep leaks rows permanently.

## Reproduction / trigger
1. 3-node cluster; begin a 1-key txn, drive `a_txn_commit` until the ack
   transition fires the publish batch, and A_OK returns while the publish
   entry is still `SUB_PENDING` (sub_state inspectable in a debugger, or
   force the follower-ack delay long).
2. Depose the leader before the publish entry commits (partition the
   quorum mid-round).
3. Pump: the publish never applies; `[retain] ... namfail=` grows forever
   in `CHQDBG` output as the sweep refuses the txn on every poll; the
   pending-table occupancy grows by the lost entries.

## Suggested fix
Do not treat PENDING as durable at the A_OK transition: either keep
reporting BUSY until every publish row has an ack (`SUB_OK`/`SUB_DROPPED`)
— matching the "A_OK does not wait for their acks" law only in that acks
have *landed*, not that entries have merely been accepted — or at minimum
have the B18 completion loop remain armed for `TXS_COMMITTED` txns with
PENDING/lost publishes (re-enter `pub_wait` when a pending fires
`SUB_FAILED` after A_OK), so the rows re-fire under `pub_decide` and the
sweep's verify can eventually pass. The pending-slot cleanup itself is
cluster-side (excluded WIP), but the txn-side decision to ack over
proposed-but-uncommitted availability rows is made here.
