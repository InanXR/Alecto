# BUG-alpha-storage-12: t_leader_ready_all_groups never checks group 0 — the txn's own status/spill rows — while its comment and name claim "every shard group this txn's rows land in"
**Area:** tx | **File:** src/tx/txn.c:585-595 (× the row layout at txn.c:648-660, cluster.c:811-812) | **Severity:** medium

## Code
```c
// src/tx/txn.c:585-595 — the readiness gate:
static int t_leader_ready_all_groups(ATxn* t){
    /* every shard group this txn's rows land in must be client-ready:
     * the parallel staging/resolve passes read the coordinator's local db
     * and manufacture rows from what they see — running them below an
     * established term reads the stale durable-commit world while the
     * rows land in the fresh term (B1 v2.1.2). */
    for (u32 i = 0; i < t->n_puts; i++)
        if (!a_node_leader_ready(t->node, a_node_shard_of(t->node, t->ks[i])))
            return 0;
    return 1;
}

// src/tx/txn.c:648-660 — the rows the txn actually fires (order):
    for (u32 i = 0; i < n; i++)
        t->rows[r++] = ... pub ...                    // group of k
    for (u32 i = 0; i < n; i++)
        t->rows[r++] = ... intent_vrow_key(...)       // folds with k → group of k
    for (u32 i = 0; i < n; i++)
        t->rows[r++] = ... a_txn_intent_key(t->ks[i]) // group of k
    t->rows[r++] = { status_spill_key(t->id, 1), ... }   // ← GROUP 0 (0x7F01 band)
    t->rows[r++] = { status_spill_key(t->id, 2), ... }   // ← GROUP 0
    for (u32 i = 0; i < n; i++)
        t->rows[r++] = { status_spill_key(t->id, 3 + i), ... }  // ← GROUP 0
    t->rows[r++] = { a_txn_status_key(t->id), ... }      // ← GROUP 0
```
(and cluster.c:811-812 derives every session/status key from
`A_TXN_STATUS_BASE = 0x7F00…`, which shards to group 0 — txn.c's own
retention poll codifies it: "status rows and spills all ride group 0".)

## Why this is a bug
The gate's comment states the invariant: "every shard group **this txn's
rows land in** must be client-ready" — the B1 fix's whole point is that
coordinator-side reads/manufactures need an established term in *every*
group the txn writes. But the loop only checks the groups of the *user
keys*. Every txn also fires 2 + n_intents + 1 rows into **group 0**
(status spills + status anchor), regardless of where its keys live.

Two consequences, both real in split-leader clusters (which the tree
itself treats as the normal shape — the gauntlet's B5 note: "This
cluster's elections are seed-deterministic and SPLIT (g0 and g1 always
have different leaders)"):

1. **Stale-view row manufacture, the exact B1 class, via group 0.** A
   coordinator that is leader-ready for its key groups but below an
   established term in group 0 passes the gate; `stage_and_fire`'s
   conflict pass reads anchors/status through group 0's stale durable
   view ("reads the stale durable-commit world while the rows land in the
   fresh term") — the precise interleaving the comment says the gate
   exists to prevent, just via the band the loop forgot.
2. **Liveness, not just safety.** A single-key group-1 txn on a node that
   leads group 1 but not group 0 passes the gate, fires its group-1 rows,
   and then its group-0 submits are refused not-leader → `SUB_FAILED` →
   re-fired on every `a_txn_commit` call → the txn reports A_ERR_BUSY
   **forever** (until the node happens to win group 0 or the deadline
   aborts it). In a split-leader cluster there may be *no* moment where
   one node leads both — the sim's `w_leader_all` workaround and the
   gauntlet's vrow steering are the smoking guns that the engine gate was
   never sufficient on its own.

## Reproduction / trigger
1. Two-group cluster with deliberately split leadership (the default sim
   election shape); drive a single-key txn whose key shards to group 1,
   on the group-1 leader.
2. The stage rows for group 0 keep failing not-leader; `a_txn_commit`
   spins A_ERR_BUSY until the TTL abort — while a coordinator that also
   led group 0 (or with the gate extended) commits immediately.

## Suggested fix
One line, matching the comment to the code:

```c
    if (!a_node_leader_ready(t->node, 0)) return 0;   /* the txn band's home */
    for (u32 i = 0; i < t->n_puts; i++)
        ...
```
(the group-0 status/spill rows exist for every txn, so the check is
unconditional, not `n_groups > 1`-gated).
