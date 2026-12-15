# BUG-alpha-storage-28: a_catalog_get reports A_ERR_CORRUPT for a legal mid-DDL window — the header row applies before the chunk rows, so a by-id read between applies looks "torn"
**Area:** storage | **File:** src/storage/catalog.c:141-176 (put order), 180-202 (get), 697-699 (lookup masking the same signal) | **Severity:** low

## Code
```c
// src/storage/catalog.c:165-176 — the put order: header FIRST, then chunks,
// each its own raft entry:
    int rc = cat_submit(c, CL_OP_PUT, hdr, len);          /* length header */
    if (rc != A_OK) return rc;
    for (u32 i = 0; i < n; i++){
        ...
        rc = cat_submit(c, CL_OP_PUT, A_CAT_BAND ^ (pay + 1 + i), w);
        ...
    }

// src/storage/catalog.c:180-202 — the reader, and its loud verdict on the
// window between those entries' applies:
static int cat_get_blob(ACatalog* c, u64 table_id, u32 kind, u32 base_slot,
                        u8* buf, u32 cap, u32* len_out){
    ...
    int rc = cat_rd(c, A_CAT_BAND ^ pay, &hdr_v);
    if (rc != A_OK) return rc;                            /* A_ERR_NOTFOUND */
    ...
    u32 n = cat_nchunks(len);
    for (u32 i = 0; i < n; i++){
        u64 w;
        rc = cat_rd(c, A_CAT_BAND ^ (pay + 1 + i), &w);
        if (rc != A_OK) return A_ERR_CORRUPT;   /* torn blob: chunk missing */
        ...

// src/storage/catalog.c:697-699 — while the name reader silently masks the
// same signal as absence:
    for (u64 id = 1; id <= counter; id++){
        ATableDef d;
        if (a_catalog_get(c, id, &d) != A_OK) continue;   /* dropped/torn id */
```

## Why this is a bug
`cat_put_blob` deliberately submits the length-header row before the
chunk rows ("descriptor rows first: a torn attempt leaves a retryable
partial blob", catalog.c:34-38) — each submit its own raft entry, so each
applies individually. Between the header's apply and the last chunk's
apply, the band holds a header naming `len` chunks with fewer chunks
present — the exact shape `cat_get_blob` was written to reject loudly as
"A_ERR_CORRUPT: torn blob". So the *same physical window* that the write
side documents as a legal, retryable in-flight state is reported by the
read side as **corruption**:

* `a_catalog_get(table_id, …)` (the public by-id read — the sysview
  re-registration's descriptor check at catalog.c:652, any planner probe
  of a known id, an operator tool) returns `A_ERR_CORRUPT` for a
  mid-create table on a healthy cluster. Under the file's own fail-stop
  law ("A_ERR_CORRUPT — checksum/magic failure — loud, never silent",
  alecto.h:64), a CORRUPT return is the one code operators treat as
  "stop and investigate the file" — firing it for a transient apply
  window is a false alarm with real operational cost (and it invites
  exactly the kind of `NOZOMBIE`-style ignore-the-alarm reflex the
  codebase elsewhere refuses to permit).
* `a_catalog_lookup` masks the same signal into absence ("dropped/torn
  id — continue"), so the *same table* simultaneously reads as
  "corrupt" through one public API and "absent" through another,
  depending on which reader races the applies. The inconsistency between
  the two readers is the tell that neither semantic was chosen
  deliberately.

The crash-torn case (a genuine half-put that will never complete) does
deserve CORRUPT; the in-flight case is distinguishable — the catalog
just doesn't distinguish it.

## Reproduction / trigger
1. Two+ node cluster; from the leader, create a table with enough columns
   that the descriptor spans ≥ 2 chunk rows.
2. While the create's submits are still applying (pump slowly), call
   `a_catalog_get(c, id_of_new_table, &d)` from another handle that
   learned the id out-of-band → `A_ERR_CORRUPT`; in the same window,
   `a_catalog_lookup(c, same_name, &d)` → `A_ERR_NOTFOUND`.

## Suggested fix
Make the in-flight window read as "not yet": in `cat_get_blob`, when a
chunk row is missing, distinguish `A_ERR_NOTFOUND` on the chunk read
(still in flight / torn — return NOTFOUND so callers poll, per the
header's own "pump and re-poll" discipline, catalog.c:18-21) from an
actual read error (propagate). Reserve `A_ERR_CORRUPT` for a chunk that
*reads* with a bad CRC or a header whose `len` exceeds the layout's
bounds — the checks the function already does at :187-189. The
retryability claim at catalog.c:34-38 stays true either way; the reader
just stops crying corruption for the state the writer knowingly creates.
