# BUG-alpha-storage-01: The B12 retention sweep permanently poisons every quiescent key it touches — writers hard-abort on the deleted vrow while the kept status row still reads COMMITTED
**Area:** tx | **File:** src/tx/txn.c:1327-1356 (sweep) × src/tx/txn.c:632-644 (stage_and_fire) | **Severity:** critical

## Code
```c
// src/tx/txn.c:1327-1345 — the sweep's per-key gate (runs only for keys
// whose anchor still names the txn, only for COMMITTED phase):
        int named = 0, ok = 1;
        for (u32 q = 0; q < c->n_intents && ok; q++){
            u64 anch = 0;
            if (a_db_get(db, a_txn_intent_key(keys[q]), &anch, 0)==A_OK &&
                anch == c->txn){
                named = 1;
                if (c->phase == A_TXN_COMMITTED){
                    u64 plain = 0, vr = 0;
                    int hp = a_db_get(db, keys[q], &plain, 0)==A_OK;
                    int hv = a_db_get(db, intent_vrow_key(keys[q], c->txn),
                                      &vr, 0)==A_OK;
                    if (!hp || (hv && plain != vr)) ok = 0;
                }
            }
        }

// src/tx/txn.c:1350-1356 — the fires: spills and VROWS are deleted
// unconditionally; the status anchor is kept precisely when `named`:
        int all = 1;
        for (u32 q = 0; q < 2 + c->n_intents; q++)
            if (retain_submit(n, status_spill_key(c->txn, q))!=A_OK) all = 0;
        for (u32 q = 0; q < c->n_intents; q++)
            if (retain_submit(n, intent_vrow_key(keys[q], c->txn))!=A_OK) all = 0;
        if (!named && all)
            retain_submit(n, a_txn_status_key(c->txn));

// src/tx/txn.c:632-644 — a later writer staging the same key:
        } else if (ph == A_TXN_COMMITTED){
            /* publish the predecessor's committed value to the plain key
             * BEFORE overwriting its anchor ... */
            u64 vc = 0;
            if (a_db_get(db, intent_vrow_key(t->ks[i], who), &vc, 0) != A_OK){
                t->state = TXS_ABORTED;
                return A_ERR_BUSY;   /* committed status, unreadable value:
                                       do not touch */
            }
            pub[i] = 1;
            pub_v[i] = vc;
        }
```

## Why this is a bug
The B12 retention law (include/txn.h:148-199) documents a *swept-txn reader
contract* — "anchor-named readers ... the spills are gone, so the status load
fails and the resolve falls back to out=2 -> plain row" — and keeps the status
row alive while any anchor names the txn so "an anchor whose status row is
absent is a limbo anchor the conflict law refuses to overwrite". The design
covers **readers**. It forgot **writers**.

The interaction chain, all inside txn.c's own two modules:

1. Txn T commits key k (the common case: T is the *last* writer of k, so
   `anchor(k) == T` forever — anchors are per-key and only a later writer
   moves them; "Intent ANCHOR rows themselves are never swept").
2. T ages out of the retention window, is collected by
   `a_txn_retention_poll`: `named=1` (anchor names T), the per-key verify
   passes (plain row == vrow value), so the sweep **deletes T's spills and
   vrow(k)** but **keeps the status row** (named ⇒ no status DEL).
3. The *next* writer W of k runs `stage_and_fire`: it reads `anchor(k) → T`,
   reads the status word directly (not `status_row_load`!) — the word row is
   still there, `ph == A_TXN_COMMITTED` — then reads
   `intent_vrow_key(k, T)` which the sweep just deleted → hard
   `t->state = TXS_ABORTED; return A_ERR_BUSY`.
4. W can never recover: no path removes another txn's anchor except a
   staging batch's anchor overwrite, which W can never reach (it aborts
   before the row-build); the sweep will never delete the status row while
   `named`; the vrow never comes back. **Every subsequent `a_txn_commit`
   touching k returns A_ERR_BUSY with the txn terminal-ABORTED, forever.**

Note the asymmetry that makes this reachable: `status_row_load` (reader
path) requires the identity *spills*, so readers correctly fall to limbo →
plain after the sweep. `stage_and_fire` reads the status **anchor word**
alone, which survives, so the writer path confidently walks into the
deleted vrow. The sweep itself proved the plain row holds the published
value before deleting the vrow — the writer fallback that reads that plain
row was simply never built.

This is not exotic: it fires for **every committed txn that is the last
writer of its key and then goes quiet for longer than the retention window**
(`A_TXN_RETAIN_DEF_US` = 5 v-seconds; every production daemon calls
`a_txn_retention_poll` from `a_node_tick` — src/consensus/cluster.c:1930).
After the window, the key is permanently unwritable through the txn layer
while plain-key writes (bypassing ATxn) keep working — a silent, per-key
write outage.

## Reproduction / trigger
1. Two+ node cluster, one shard group; begin/commit txn T writing key k
   through `a_txn_put`/`a_txn_commit` (leave the anchor on T — no successor).
2. Pump the retention poll past the window (`a_txn_retention_poll` with
   `now_us` advanced > `retain_us`; verify with
   `a_txn_debug_swept`/`CHQDBG` that T was swept while `named`).
3. Begin a new txn W on the same key and call `a_txn_commit` in the
   documented BUSY loop: it returns `A_ERR_BUSY` with `TXS_ABORTED` on the
   first stage pass — and on every retry, forever. `a_txn_get(k)` still
   returns the committed value (reader fallback works); only writers die.

## Suggested fix
In `stage_and_fire`'s `A_TXN_COMMITTED` branch, fall back to the plain row
when the vrow is unreadable — the sweep's own per-key verify
(txn.c:1332-1343) guarantees the plain row already carries exactly the
value the vrow held, which is the value the predecessor-publish must
reproduce:

```c
} else if (ph == A_TXN_COMMITTED){
    u64 vc = 0;
    if (a_db_get(db, intent_vrow_key(t->ks[i], who), &vc, 0) != A_OK){
        if (a_db_get(db, t->ks[i], &vc, 0) != A_OK){
            t->state = TXS_ABORTED;
            return A_ERR_BUSY;   /* genuinely unbacked: do not touch */
        }
        /* swept-but-named predecessor: the B12 verify proved the plain
         * row carries the published value; republish from it. */
    }
    pub[i] = 1;
    pub_v[i] = vc;
}
```
(Long term: the sweep should not delete a named key's vrow, or
`stage_and_fire` should use `status_row_load` so a swept-named txn reads as
limbo — but the plain-row fallback above is the minimal, provably-correct
one-liner.)
