# BUG-alpha-storage-14: b_key_ok's "user keyspace only" guard misses the catalog, blob, and session-row bands — branch writes can forge replicated-band rows and merges publish them durably into the mainline
**Area:** storage | **File:** src/storage/branch.c:512-513 (guard) × 538-551 (put), 809-826 (merge-to-mainline publish) | **Severity:** medium

## Code
```c
// src/storage/branch.c:512-513 — the module's only band guard:
/* user keyspace only: the branch band is module-private */
static int b_key_ok(u64 k){ return k < A_BRANCH_BAND ? A_OK : A_ERR_TOOBIG; }

// band constants in tree:
//   A_BLOB_BAND   0x7C00000000000000   (blob.h)      ← PASSED by b_key_ok
//   A_CAT_BAND    0x7D00000000000000   (catalog.h)   ← PASSED by b_key_ok
//   A_BRANCH_BAND 0x7E00000000000000   (branch.h)    ← the only thing blocked
//   session rows  gi*w + (w>>1) + client              ← well below 0x7E00…, PASSED

// src/storage/branch.c:538-551 — a branch put/del writes ANY such key as a
// raw, unreplicated band row:
int a_branch_put(ADb* db, u64 branch_id, u64 k, u64 v){
    int rc = b_key_ok(k);
    ...
    u64 tx = b_band_base(s->id) | (++s->seq);
    rc = a_tree_insert(t, tx, k, v, &ns);      // no raft, no WAL

// src/storage/branch.c:809-826 — merging that branch into the mainline
// republishes the forged band rows through the DURABLE commit path:
    if (ds->id == A_BRANCH_MAINLINE){
        /* durable path: chunked WAL commits */
        ...
            o.op = AWAL_PUT; o.k = P.k[pi]; o.v = P.v[pi];   // ← the catalog/blob/session key
            ...
            if (n) rc = b_commit(db, n, ops);                // a_db_commit — durable, replicated

// src/storage/branch.c:619-623 — and the merge/diff collector sweeps the
// whole sub-band range in:
static int b_collect(ATree* t, const ASnap* head, BVec* out){
    int rc = a_tree_scan(t, head, 0, A_BRANCH_BAND-1, bleaf_cb, out);  // [0, 0x7DFFFF…] — includes 0x7C… and 0x7D…
```

## Why this is a bug
branch.c advertises its data surface as "user keyspace only" and enforces
exactly one boundary — the branch's own band (≥ 0x7E00…). Everything
*below* that is accepted, including three other modules' reserved key
spaces:

* **the catalog band (0x7D…)** — a branch put can fabricate descriptor
  rows, counter rows, or (via the fold layout) any `A_CAT_BAND ^ pay`
  key. Merging that branch into the mainline commits the forged rows
  through `a_db_commit` — i.e. **replicated, durable catalog corruption
  that bypasses the serialized DDL discipline entirely** (the catalog's
  collision rule, catalog.c:42-50, assumes a single DDL stream; a merge
  landing band rows has no such discipline). A forged counter row
  re-bases `a_catalog_create_table`'s id allocation; a forged descriptor
  blob makes `a_catalog_lookup` serve an attacker-chosen schema.
* **the blob band (0x7C…)** — fabricated manifest/chunk rows can alias a
  live blob's prefix26 and pivot `a_blob_get` onto the forged chunks (the
  witness row is itself forgeable by the same mechanism), or plant
  zero-ref manifests that `a_blob_gc` will happily "collect" and delete
  chunk rows for.
* **session rows** (`gi*w + (w>>1) + client`, cluster.c:811-812) — a
  forged high-water session row makes the apply-time dedup
  (`req <= last`) drop a legitimate client's next N entries as zombies —
  the same silent-loss mechanism as alpha-storage-03, but attacker-chosen
  and durable after a merge.

This is kin to the previously-reported BUG-R3 ("No user-key validation
against reserved bands — a_db_commit and SQL paths"), but it is a
**different gate with a different fix**: R3's sites are the raw commit
and SQL surfaces; this is branch.c's *own* validation function, whose
declared purpose ("user keyspace only") it fails to implement, and whose
failure is laundered into durable, replicated writes by the merge path —
an escalation R3's sites do not have (they at least require the caller to
already hold the db handle; here a named-branch API consumer — the
module's documented public surface — can do it).

## Reproduction / trigger
1. `a_branch_put(db, bid, A_CAT_BAND /* the counter row */, 999)` —
   accepted (b_key_ok passes).
2. `a_branch_merge(db, bid, 0, NULL, NULL)` — the counter row lands
   durably in the mainline via `b_commit`.
3. `a_catalog_create_table` now allocates id 1000 and `a_catalog_lookup`
   scans ids 1..999 — the catalog's id space is corrupt with A_OK at
   every step.

## Suggested fix
Make the guard match its comment:

```c
static int b_key_ok(u64 k){
    /* user keyspace only: the branch band is module-private, and the
     * blob/catalog bands below it are other modules' replicated state */
    if (k >= A_BLOB_BAND) return A_ERR_TOOBIG;          /* 0x7C…, 0x7D…, 0x7E…, … */
    u64 w = A_U64_MAX / n_groups + 1;                    /* session rows (needs
                                                            the group layout or a
                                                            cluster helper) */
    ...
}
```
At minimum reject `k >= A_BLOB_BAND`; session-row exclusion needs the
group arithmetic (an `a_node_session_key()`-style cluster helper, or a
coarser "reject keys with the high byte 0x7C-0x7F and the session
sub-range" law documented in branch.h).
