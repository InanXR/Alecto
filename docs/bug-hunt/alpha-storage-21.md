# BUG-alpha-storage-21: a_txn_put's reserved-band guard covers only the intent and status bands — catalog, blob, and branch band keys ride the replicated txn path unguarded
**Area:** tx | **File:** src/tx/txn.c:439-444 (guard) × 648-660 (row build / raft submit) | **Severity:** medium

## Code
```c
// src/tx/txn.c:439-444 — the only band discipline on txn writes:
    /* band discipline: reserved-nibble keys would alias their own intent
     * row, and a plain write into the status bands could clobber a status
     * row */
    if (a_txn_is_intent(k)) return A_ERR_TOOBIG;                          // 0xA… nibble
    if (k >= 0x7F00000000000000ull && k <= 0x7F01FFFFFFFFFFFFull)
        return A_ERR_TOOBIG;                                              // status + spill bands only

// What is NOT rejected — every other module's reserved space:
//   A_BLOB_BAND   0x7C00000000000000   (blob manifests/chunks)
//   A_CAT_BAND    0x7D00000000000000   (catalog descriptors + counter)
//   A_BRANCH_BAND 0x7E00000000000000   (branch descriptor lanes)
//   session rows  gi*w + (w>>1) + client  (the replicated dedup watermark)

// src/tx/txn.c:648-660 — and the accepted key is then submitted through
// the ordinary raft client path (replicated, durable):
    for (u32 i = 0; i < n; i++)
        t->rows[r++] = (ATxnRow){ a_txn_intent_key(t->ks[i]), t->id };
    ...
    for (u32 i = 0; i < n; i++)
        t->rows[r++] = (ATxnRow){ t->ks[i], t->vs[i] };      // ← the publish lands the band key
```

## Why this is a bug
The previous audit's systemic pattern #5 said it plainly: "User data can
write into the blob store, branch state, and catalog key spaces. The txn
layer guards its own band; no other layer does." — and BUG-R3 reported
the a_db_commit/SQL surfaces. But the **txn coordinator's** guard is
itself incomplete, and it is a *different gate with a different fix*:
`a_txn_put` blocks exactly two bands (the intent nibble it needs for its
own bookkeeping, and the 0x7F00/0x7F01 status/spill band whose comment
explains why), and lets everything else through — where the row build
then publishes it through raft, i.e. with *more* durability and
*cluster-wide replication* than the raw a_db_commit surface R3 described:

* a txn writing `A_CAT_BAND` can clobber the catalog counter or any
  descriptor row *concurrently with a serialized DDL statement* — the
  catalog's collision discipline (single DDL stream, counter polled
  between creates) has no answer to a parallel-commit writer landing
  between its submits;
* a txn writing `A_BLOB_BAND` can forge/pivot manifests (the id-witness
  row itself is writable) — see alpha-storage-14 for the same class via
  branches;
* a txn writing a **session row** (`gi*w + (w>>1) + client`) can raise
  another client's dedup high-water — every future entry of the victim
  client with `req <= last` is then zombie-dropped at apply while being
  acked granted (the alpha-storage-03 mechanism, weaponizable);
* a txn writing `A_BRANCH_BAND` lanes can forge branch descriptors
  (engine-18 already notes branch descriptor rows are not raft-routed —
  but here the *txn layer* would happily route them).

The guard's own comment shows the blind spot: it reasons only about "a
plain write into the status bands" — the bands the txn layer itself
consumes — never about the other reserved ranges in the same key space.

## Reproduction / trigger
1. `a_txn_begin` on any node; `a_txn_put(t, 0x7D00000000000000 /* the
   catalog counter row */, 0x7FFFFFFF)`; commit — A_OK, replicated.
2. `a_catalog_create_table` on any node now sees counter = 0x7FFFFFFF and
   fails TOOBIG (or, with a crafted small value, re-bases id allocation
   onto live tables). Same one-liner against a session-row key freezes
   the victim client's subsequent submits as zombies.

## Suggested fix
Extend the guard to the reserved ranges the engine documents (the
constant set already exists across the headers):

```c
    if (k >= A_BLOB_BAND) return A_ERR_TOOBIG;        /* 0x7C…, 0x7D…, 0x7E… */
    if (a_txn_is_intent(k)) return A_ERR_TOOBIG;      /* 0xA… */
    if (k >= 0x7F00000000000000ull && k <= 0x7F01FFFFFFFFFFFFull)
        return A_ERR_TOOBIG;
    /* session rows: reject the per-group session sub-range (needs the
     * group layout — an a_node_is_session_key(k) helper in cluster.h is
     * the clean shape). */
```
(Shares the R3 follow-up's list; the txn.c gate is its own site and must
carry its own check — "another layer guards it" is exactly the
assumption the previous audit flagged as the systemic pattern.)
