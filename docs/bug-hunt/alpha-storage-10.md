# BUG-alpha-storage-10: Reader-side resolution conflates transient read errors with absence — a BUSY/CORRUPT pool moment serves stale/absent data for a durably COMMITTED txn
**Area:** tx | **File:** src/tx/txn.c:459-473 (status_row_load), 501 (have_vrow), 559-572 (the fallback) | **Severity:** medium

## Code
```c
// src/tx/txn.c:459-473 — status_row_load: any error == "no status":
static int status_row_load(ADb* db, u64 who, ATxnStatusRec* s){
    memset(s, 0, sizeof *s);
    u64 w = 0;
    if (a_db_get(db, a_txn_status_key(who), &w, 0) != A_OK) return 0;   // ← BUSY/CORRUPT == missing
    ...
    if (a_db_get(db, status_spill_key(who, 1), &v1, 0) != A_OK || v1 != who)
        return 0;                                                        // ← same
    if (a_db_get(db, status_spill_key(who, 2), &v2, 0) != A_OK) return 0;
    ...
}

// src/tx/txn.c:495-501 — the vrow read, same conflation:
            ATxnIntentRec I; memset(&I, 0, sizeof I);
            I.txn_id = who;
            ...
            int have_vrow = a_db_get(db, intent_vrow_key(k, who), &I.v, 0) == A_OK;  // ← BUSY == phantom

// src/tx/txn.c:528-572 — the consequences:
            int out = 0;
            a_txn_resolve(&I, have ? &S : NULL, &t->own, &out);
            if (out == 1 && have && S.phase == A_TXN_COMMITTED){
                ...
                if (!have_vrow)
                    out = 0;   /* phantom: unbacked COMMITTED */      // ← demotes on transient error
                else if (v) *v = I.v;
            }
            ...
            if (out == 0 || out == 2){
                /* ... serve the plain row — the last committed value. */
                int rc = a_db_get(db, k, v, 0);                        // ← possibly stale/absent
                if (present) *present = (rc == A_OK);
                return A_OK;                                           // ← A_OK with degraded data
            }
```

## Why this is a bug
`a_db_get` has three distinguishable outcomes — `A_OK`,
`A_ERR_NOTFOUND`, and error (`A_ERR_BUSY` from an eviction flush failure
under memory pressure — the exact failure db.c's own header documents as
real ("eviction flushes failed on malloc, btree mapped the alloc failure
to A_ERR_BUSY"); `A_ERR_CORRUPT` from a CRC tripwire) — and the resolve
path collapses all of them into "absent":

* A BUSY on the **status row** read → `status_row_load` returns 0 → the
  reader treats a COMMITTED txn as coordinator-unknown (limbo) → serves
  the **plain row** — which, during the commit's phase-2 window (the
  publishes are availability rows that may not have applied yet), holds
  the *pre-txn* value or nothing. The reader returns A_OK with stale or
  absent data for a write that is raft-durable at the commit point and
  fully readable through the intent path it just failed to load.
* A BUSY on the **vrow** read (after a successful anchor+status load —
  the reads happen in sequence, so pool pressure can absolutely hit the
  third pin) → `have_vrow == 0` → the B1 phantom-demotion fires → same
  stale/absent plain-row answer, again with `A_OK`.
* The error is *swallowed*: `a_txn_get` returns `A_OK` in all these
  cases, so the caller cannot even retry-on-error — the degraded answer
  is indistinguishable from a genuine one. (Contrast the sim harnesses,
  which treat `a_txn_get` rc as hard-failure territory —
  tests-gauntlet-11/sim-index-22 previously flagged the *harness* side of
  error-swallowing; this is the engine side of the same coin.)

The fail-stop law the rest of the tree follows ("A_ERR_BUSY is a retry
signal, never a value") is inverted here: the resolve layer treats
`A_ERR_BUSY` — the one code that means "try again and you'll get the
truth" — as "there is no truth", picks the fallback, and reports success.

## Reproduction / trigger
1. Cluster with a committed txn T on key k whose plain-key publish has
   not yet applied (the documented B13/B18 phase-2 window — the gauntlet
   even has a name for it: `LGS_VERIFY`).
2. Force pool pressure so an `a_pool_pin` eviction flush fails once
   (malloc fault) exactly on the status-row or vrow read inside
   `a_txn_get(k)` (no fault-injection hook exists in-tree — extend the
   harness, or shrink the node db's pool to make 2Q eviction constant and
   use a poisoned flush).
3. `a_txn_get` returns A_OK with the *old* value (or present=0) while
   the intent path holds the committed value durably; a retry a moment
   later returns the correct value — the first answer was silently wrong.

## Suggested fix
Distinguish NOTFOUND from error at each resolve read and propagate:

```c
    int rc1 = a_db_get(db, a_txn_status_key(who), &w, 0);
    if (rc1 != A_OK && rc1 != A_ERR_NOTFOUND) return rc1;   /* caller retries */
    if (rc1 != A_OK) return 0;
```
— same pattern for the spill, vrow, and plain-row reads; on the vrow
specifically, `have_vrow` should be `1` only on `A_OK`, `-1` (error →
propagate) on failure, and the phantom demotion at txn.c:550-551 should
fire only on a genuine `A_ERR_NOTFOUND`.
