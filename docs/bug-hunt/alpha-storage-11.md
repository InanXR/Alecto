# BUG-alpha-storage-11: Writer-side resolution has the same error conflation — a transient read error at stage/ack time aborts a committable txn or un-commits a committed one
**Area:** tx | **File:** src/tx/txn.c:608,611,637 (stage_and_fire), 807-815 (resolve_anchors_hold), 932 (resolve_fire) | **Severity:** medium

## Code
```c
// src/tx/txn.c:607-616 — stage-time conflict pass:
        u64 who = 0;
        if (a_db_get(db, a_txn_intent_key(t->ks[i]), &who, 0) != A_OK)
            continue;                          /* key uncontested */
                                                  // ↑ BUSY on a CONTESTED key's
                                                  //   anchor read == "proceed
                                                  //   blindly"
        u64 w = 0;
        if (a_db_get(db, a_txn_status_key(who), &w, 0) != A_OK){
            /* limbo anchor ... never overwrite what we cannot resolve */
            t->state = TXS_ABORTED;
            return A_ERR_BUSY;                  // ↑ BUSY == limbo == terminal abort
        }
...
// src/tx/txn.c:637:      if (a_db_get(db, intent_vrow_key(t->ks[i], who), &vc, 0) != A_OK){
//                             t->state = TXS_ABORTED; return A_ERR_BUSY; }

// src/tx/txn.c:803-816 — the ack-time arbitration:
static int resolve_anchors_hold(ATxn* t){
    ADb* db = a_node_db(t->node);
    for (u32 i = 0; i < t->n_puts; i++){
        u64 a = 0;
        if (a_db_get(db, a_txn_intent_key(t->ks[i]), &a, 0) == A_OK &&
            a == t->id)
            continue;
        u64 pv = 0;
        if (a_db_get(db, t->ks[i], &pv, 0) == A_OK && pv == t->vs[i])
            continue;         /* successor published us: committed */
        return 0;              // ← any read error == "anchors lost" == un-commit
    }
    return !raced_owners_lost(t);
}

// src/tx/txn.c:930-939 — resolve_fire's pre-flight, same shape:
        if (a_db_get(db, a_txn_intent_key(t->ks[i]), &a, 0) != A_OK || a != t->id){
            /* our write was stolen by an earlier-timestamp writer ... */
            fire_aborted_status(t);
            t->state = TXS_ABORTED;
            return A_ERR_BUSY;
        }
```

## Why this is a bug
The writer twin of alpha-storage-10, with worse state transitions. Every
arbitration read treats `!= A_OK` as a protocol fact rather than an I/O
fact:

* **stage_and_fire:608** — a BUSY read of a *contested* anchor is
  indistinguishable from "key uncontested": the txn proceeds to clobber
  an anchor it could not read. The blind staging path is exactly what the
  B13 raced-owner machinery exists to catch later — but the subsequent
  status read at :611 can ALSO fail with BUSY, and *that* failure is
  treated as "limbo anchor" → **terminal ABORT of a perfectly committable
  txn on a transient error**, the same `A_ERR_BUSY` the caller would
  otherwise pump through.
* **resolve_anchors_hold** — the B13 atomic arbitration: any error on the
  anchor read or the plain-value read returns "anchors lost" → the txn
  **un-commits** (status overwritten ABORTED, txn.c:1005-1009) — a commit
  whose decision was already durable gets retracted because a pin failed
  to allocate. This is not a rare-failure fantasy: the code base itself
  documents eviction-flush-failure → `A_ERR_BUSY` as a measured event
  (db.c's "200K 2Q desync" note), and the ack transition runs after a
  batch of allocations just sized the pool.
* **resolve_fire's pre-flight** — same shape, aborts on error.

Note the two failure directions are *inconsistent with each other*:
blind-proceed at :608 but terminal-abort at :611/:637, and both are
inconsistent with the reader path (alpha-storage-10). None of the three
matches the fail-stop law the rest of the file states explicitly for the
apply side ("a record that cannot fully apply must abort LOUDLY" — an
error propagates; a *missing* row is a fact; the two are never exchanged).

## Reproduction / trigger
Same fault model as alpha-storage-10, pointed at the coordinator instead
of the reader: with the leader-ready gate passed, inject one
`a_pool_pin`-level BUSY on the anchor/status read inside
`stage_and_fire` (or on `resolve_anchors_hold`'s first anchor read, one
pump after the COMMITTED status row applied) — the txn terminal-aborts /
un-commits with `A_ERR_BUSY`, and the caller's retry discipline (fresh
txn, fresh HLC) silently loses a commit that had no conflict at all.

## Suggested fix
Three reads, three honest outcomes: `A_OK` → fact; `A_ERR_NOTFOUND` →
protocol fact (uncontested / limbo / absent); anything else → propagate
the error and let the caller's existing BUSY-pump retry the *same* state
machine pass (all these call sites already sit inside the documented
`while (rc == A_ERR_BUSY) { pump(); rc = a_txn_commit(t); }` loop —
returning the raw error costs nothing and preserves idempotence, since
nothing was fired on a failed read).
