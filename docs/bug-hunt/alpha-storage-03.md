# BUG-alpha-storage-03: The catalog's per-instance req counters reuse (client, req) pairs this node's dedup table has already completed — the dedup replay answers phantom acks and the DDL silently never enters the log
**Area:** storage | **File:** src/storage/catalog.c:75-77,89,109-114,314 × src/consensus/cluster.c:1309-1313,1114-1121 | **Severity:** high

## Code
```c
// src/storage/catalog.c:75-77, 89, 109-114, 314:
#define A_CAT_CLIENT_ID   0xCA7u      /* catalog client id; away from the sim's
                                        * transport clients (32..63) ... */
...
    u64    next_req;      /* strictly increasing submit ids (dedup safety) */
...
static int cat_submit(ACatalog* c, u8 op, u64 k, u64 v){
    u64 req = ++c->next_req;           // ← starts at 0 in EVERY a_catalog_open
    c->n_submitted++;
    return a_node_client_submit(c->node, c->client_id, req, op, k, v, NULL,
                                cat_cb, c);
}
...
    c->client_id = A_CAT_CLIENT_ID;    // a_catalog_open: same constant, every instance

// src/consensus/cluster.c:1309-1313 — the local submit gate, before anything
// is proposed:
    ARMsg* d = dedup_lookup(n, client_id, req_id);
    if (d){
        if (cb) cb(ctx, d);            // ← replays the OLD ack (granted=1 for a
        return A_OK;                   //   completed PUT) — the row is NEVER
    }                                  //   PROPOSED, and the submit returns A_OK

// src/consensus/cluster.c:1114-1121 — the table it consults:
static ARMsg* dedup_lookup(ANode* n, u32 client_id, u64 req_id){
    u32 slot = (u32)((client_id * 0x9E3779B1u) ^ (u32)((req_id*0x85EBCA77ull)>>32)) % DEDUP_SLOTS;
    ...                                 // per-node table, entries live for the
}                                      // node's lifetime (filled by reply_pending)
```

## Why this is a bug
This is the exact class the gauntlet's B5 fix documented and fixed for the
*gauntlet's own* ledger phase ("The client dedup table replays a completed
(client, req) with its OLD ack — the row is never proposed, yet
fire_row's ack_cb marks it SUB_OK: the state machine advanced on phantom
acks (fabricated commits with rows missing from the log)" —
scripts/gauntlet_v2.sh's LG_REQ_STRIDE fix) — and the catalog is the
remaining unfixed instance of it.

The session contract is "req counter must be strictly increasing **per
client**" (cluster.h:57, txn.h:89-91). The catalog implements it **per
ACatalog instance**: `next_req` is a calloc'd field, so every
`a_catalog_open` restarts the counter at 0 under the same fixed
`client_id = 0xCA7`. The node's dedup table is keyed `(client_id,
req_id)` and never forgets a completed pair. Interaction chain:

1. Any catalog instance on node N submits `(0xCA7, 1..K)` — the dedup
   table fills with those pairs (via `reply_pending` at apply time).
2. A **second** `a_catalog_open` on the same node — a re-opened handle
   after `a_catalog_close`, a per-connection catalog, an embedder/daemon
   refactor that constructs a fresh ACatalog without restarting the
   process — submits `(0xCA7, 1)`. (The same instance keeping its
   counter is safe; the hazard is precisely instance *replacement* on a
   node whose dedup table remembers the old instance's pairs.)
3. `dedup_lookup` hits: the old `granted=1` ack is replayed
   synchronously, `a_node_client_submit` returns `A_OK`, **and the row is
   never proposed**.
4. `cat_cb` counts it in `c->n_acked`; `cat_put_blob`'s submit loop sees
   `A_OK` at every step; `a_catalog_create_table` returns **A_OK** — and
   the descriptor rows, chunk rows, and the counter bump are simply not
   in the log. The table does not exist on any replica. The catalog's
   first K statements after any re-open are fabricated commits.

Note the catalog's own header (catalog.c:24-26: "local submits do not
stamp client/req into the raft op, so no session row is written for
catalog traffic") is accurate for the scalar path — which is why the
apply-side zombie machinery never fires for catalog traffic; the
submit-side dedup replay is the collision that does fire, and nothing in
the catalog re-derived its req discipline when that table landed.

## Reproduction / trigger
1. One node, catalog instance A: create two tables (submits
   (0xCA7, 1..~30)); pump to apply.
2. `a_catalog_close(A); B = a_catalog_open(same node);`
   `a_catalog_create_table(B, &def, &id)` → A_OK.
3. Pump: the table is absent on every replica; `B->n_acked` counted the
   phantom replays (each `cat_submit` returned A_OK with the OLD ack).
   Repeating with the id-counter row observable shows no new catalog
   rows in the band.

## Suggested fix
Make the req space monotonic across all catalog instances on the node —
the client id is the wrong axis to vary (the dedup table is per-node, so
per-instance client ids only move the collision, not remove it):

```c
static u64 g_cat_req_base;                    /* process-global, per node */
...
    c->next_req = ++g_cat_req_base << 20;     /* or an a_node-local counter;
                                                 strictly increasing across
                                                 instances, stride >> any
                                                 one statement's row count */
```
(Any node-scoped monotonic base works; the essential property is that a
fresh ACatalog never re-uses a `(0xCA7, req)` pair this node has
completed. Mirror the gauntlet's LG_REQ_STRIDE reasoning for the stride.)
