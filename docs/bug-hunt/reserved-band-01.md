# BUG-R3: No user-key validation against reserved bands — a_db_commit and SQL paths write into blob/branch/catalog key space
**Area:** storage/tx | **File:** src/storage/db.c:496, src/tx/txn.c:435-436 | **Severity:** high
**STATUS: DEFERRED — v2.1.2 release wave (design item, honestly scoped): the suggested a_db_commit guard is WRONG for this architecture — the reserved-band writers themselves (blob.c chunk/manifest rows at 0x7C, branch state at 0x7E, session rows, the catalog) funnel through the SAME a_db_commit entry the guard would protect (blob.c:205 commits all four slots through it; B2/B3 hardened that path). Band rejection belongs at the API ownership boundary: an internal-commit entry for the band writers + user-key validation on the public entry — an every-caller audit, not a patch-release one-liner. The txn layer guards its own bands (0x7F00/0x7F01) as the pattern to follow. Owner: the v0.x API hardening pass.**

## Code
The txn layer (src/tx/txn.c:435-436) correctly rejects user keys in the reserved bands:
```c
if (k >= 0x7F00000000000000ull && k <= 0x7F01FFFFFFFFFFFFull)
    return A_ERR_TOOBIG;
```

But the **raw KV path** (`a_db_commit` in src/storage/db.c) has NO key validation:
```c
int a_db_commit(ADb* db, u32 n_ops, const AWalOp* ops, u64* tx_out){
    // ... no key validation whatsoever
    a_wal_append(db->wal, tx, ops, n_ops);
    db_apply_ops(db, tx, n_ops, ops);  // any key accepted
```

And the **SQL layer** (`INSERT INTO t VALUES (k, v)`) has no band validation either.

## Why this is a bug
The key space has reserved bands:
- `0x7C…` — blob store chunks and manifests (A_BLOB_BAND)
- `0x7E…` — branch state
- `0x7F00…` — txn status anchors
- `0x7F01…` — txn identity/intent spills
- `0xC0+` — session rows
- Catalog band — table metadata

The txn layer rejects 0x7F00-0x7F01. **Nothing rejects 0x7C (blob), 0x7E (branch), the catalog band, or the session band.** A user PUT through the raw KV API or through SQL with key in these bands:
- Corrupts blob chunk data → blob reads return garbage or fail
- Corrupts branch state → branch operations misbehave
- Corrupts catalog metadata → table definitions destroyed
- Corrupts session rows → session state lost

The txn layer's guard for 0x7F00-0x7F01 proves the design intent (reserved bands should be protected) — but the protection covers only 2 of the 6 reserved bands, and only on the txn path, not on the direct commit path.

## Reproduction
```c
AWalOp op = { .op = AWAL_PUT, .k = 0x7C00000000000001ull, .v = 0xdeadbeef };
a_db_commit(db, 1, &op, &tx);  // corrupts blob chunk 1's key
```
Or through SQL if the key column is the first column and the table's band is the catalog band.

## Suggested fix
Add a central `a_key_reserved(u64 k)` check in `a_db_commit` (and the SQL insert path):
```c
static int a_key_reserved(u64 k){
    return (k & 0xFF00000000000000ull) >= 0x7C00000000000000ull; // 0x7C, 0x7D, 0x7E, 0x7F
}
```
This blocks the top 4 reserved nibbles. Catalog and session bands may need separate checks depending on their exact encoding.
