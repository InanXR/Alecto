# BUG-alpha-storage-08: The B13 ack-time un-commit is observable — readers serve the committed value through the intent path during the window before the ABORTED overwrite lands
**Area:** tx | **File:** src/tx/txn.c:998-1009 (the un-commit) × src/tx/txn.c:263-284,530-558 (the intent path) | **Severity:** medium

## Code
```c
// src/tx/txn.c:994-1009 — the ack transition decides ABORT (un-commit)
// AFTER the COMMITTED status row is applied locally:
        if (!t->pub_wait){
            if (!resolve_anchors_hold(t)){
                /* a racing writer's clobber ordered before our commit
                 * entry: it won the key. Un-commit before anything
                 * observable escapes — no publish has fired and the
                 * caller never saw A_OK. Overwrite the status row
                 * ABORTED with the same best-effort contract as
                 * a_txn_abort (fire-and-forget; ...) */
                fire_aborted_status(t);
                t->state = TXS_ABORTED;
                return A_ERR_BUSY;
            }
```

## Why this is a bug
The B13 law's claim — "un-commit before anything observable escapes" — is
false for the reader half of this module's own protocol. The sequencing:

1. The COMMITTED status row's ack fires *inside the local apply of the
   status entry* (the whole point of B13) — so by the time
   `resolve_anchors_hold` runs, the status row, the intent anchors, and
   the intent value rows are **applied and visible** on this node, and —
   by raft replication — on the followers.
2. `resolve_anchors_hold` can still fail (a racing clobber ordered before
   our commit entry) and the txn un-commits: `fire_aborted_status(t)`
   proposes the ABORTED overwrite — **a fresh raft round trip**
   (propose → quorum → apply), milliseconds at best, and best-effort
   ("fire-and-forget; the workload's fixup backstop re-lands it if the
   submit is refused on a deposed coordinator").
3. In that window, any `a_txn_get` on the staged key resolves exactly as
   the protocol prescribes for a COMMITTED txn: anchor names the txn,
   `status_row_load` succeeds (spills applied), phase COMMITTED, vrow
   present → **`out == 1`, the intent value is served with
   `present = 1`**.
4. The ABORTED overwrite then applies; the next reader resolves
   `out == 0` → the plain row → the *old* value (or absent). The value
   the previous reader observed has vanished, and no write the caller
   acked ever existed.

For a database whose header advertises strict serializability, step 3→4 is
a monotonicity violation visible to clients: a value observed at time T is
gone at T+ε with no abort or tombstone in between. The caller of the
un-committed txn never saw A_OK, so no *acked* write is lost — but the
engine's own reader contract ("a reader that sees the intents can check
the status row and resolve the value", txn.h:24-27) is exactly the path that
observes the retraction. The pre-flight aborts in `resolve_fire`
(txn.c:930-947) do not have this window — the status row hasn't fired yet;
only the ack-time un-commit does.

## Reproduction / trigger
1. Two coordinators on one group, racing on one key with
   earlier/later HLCs such that the loser's clobber is log-ordered before
   its own commit entry (the B13 racing-pair shape).
2. A third client spins `a_txn_get` on the key while the loser's commit
   batch settles.
3. Observe a read returning the loser's value (present=1) followed, one
   pump later, by reads returning the pre-txn value — with the loser's
   `a_txn_commit` never having returned A_OK.

## Suggested fix
Make the retraction atomic with the decision: instead of a best-effort
`fire_aborted_status` *after* the committed status is already applied, fold
the arbitration into the status entry itself — e.g. have the ack transition
first overwrite the status row **in the same local apply** it already owns
(the status row is the txn's own row; `a_db_apply` on the local db before
any reader can interleave is exactly what the single-threaded engine
permits), or gate the reader's COMMITTED resolution on the plain-key
publish (making publishes part of the commit point). Minimal honest
alternative: keep the window but make the un-commit's overwrite
synchronous-with-ack (re-enter the BUSY loop until the ABORTED row is
durably applied before returning to the caller), so the observable
retraction window shrinks to the replication latency and is at least
bounded by the coordinator's own retry loop rather than "fire-and-forget".
