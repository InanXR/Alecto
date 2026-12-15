# BUG-alpha-storage-15: a_catalog_create_table discards the counter row's read error — a transient read failure reallocates id 1 and silently overwrites the existing table 1's descriptor
**Area:** storage | **File:** src/storage/catalog.c:118-124 (cat_rd), 330-333 (create), 617-618, 693-694, 729-730 (same pattern) | **Severity:** medium

## Code
```c
// src/storage/catalog.c:118-124 — the read helper:
static int cat_rd(ACatalog* c, u64 k, u64* v){
    /* a_tree_get stores through v on a hit, so presence probes must pass a
     * real cell */
    u64 dummy;
    if (!v) v = &dummy;
    return a_db_get(cat_db(c), k, v, 0);   /* latest local snapshot */
}

// src/storage/catalog.c:329-333 — id allocation on a discarded read:
    /* id allocation is submit-side from the counter row (discipline above) */
    u64 counter = 0;
    (void)cat_rd(c, A_CAT_BAND, &counter);     /* NOTFOUND => 0 */   // ← BUSY/CORRUPT also => 0
    u64 id = counter + 1;
    if (id > A_CAT_MAX_TABLES) return A_ERR_TOOBIG;
    ...
    /* descriptor rows first ... then the counter LAST */
    int rc = cat_put_blob(c, id, A_CAT_META_TABLE, 0, blob, len);    // ← wipes+writes table `id`'s rows
    ...
    rc = cat_submit(c, CL_OP_PUT, A_CAT_BAND, id);                  // ← counter := id (REGRESSES the counter)

// The same discarded read gates the sysview band check and both readers:
// catalog.c:617-618 (sv_bands_ok), 693-694 (a_catalog_lookup), 729-730 (a_catalog_count)
```

## Why this is a bug
`A_ERR_NOTFOUND` on the counter row is a legal, expected outcome (fresh
database). `A_ERR_BUSY` (eviction flush failure — db.c documents this as
a real, measured event) or `A_ERR_CORRUPT` (CRC tripwire on the page
holding the counter row) are *errors*. The `(void)` cast erases the
distinction, and the catalog then acts on the fabricated value 0:

* **create_table with counter actually N:** the failed read leaves
  `counter = 0`, so the catalog allocates **id 1** — and
  `cat_put_blob(c, 1, …)` *wipe-first* deletes whatever rows sit at
  `A_CAT_BAND ^ cat_pay(1, 0, *)` — the real table 1's descriptor — and
  overwrites them with the new table's bytes. The follow-up counter PUT
  then writes `id` (= 1) into the counter row, **regressing the catalog's
  id space from N to 1**: tables 2..N become invisible to
  `a_catalog_lookup`/`a_catalog_count` (which scan `[1, counter]`) while
  their rows linger in the band; table 1's schema is silently replaced;
  every subsequent create collides with the orphaned ids until the
  counter climbs back past N.
* **a_catalog_lookup / a_catalog_count / sv_bands_ok:** the same
  discarded read shrinks the scan window to `[1, 0]` — the lookup returns
  NOTFOUND for every table (the planner resolves no FROM targets) and the
  sysview band-collision check skips *all* existing tables, so a
  registration under a colliding band sails through the exact gate that
  exists to stop it.

Note the neighboring read paths in the same file *do* propagate
(`cat_get_blob` returns `rc`, `cat_del_blob` returns NOTFOUND vs. errors
at the header probe) — the counter sites are the ones where the author
reasoned "NOTFOUND is fine" and threw the rc away with the bathwater.

## Reproduction / trigger
1. Cluster with ≥ 3 tables (counter row = 3), catalog on the leader.
2. Fault the `a_pool_pin` behind the counter-row read once (shrink the
   node db's pool so a 2Q eviction flush fails, or inject a CRC error on
   that page) during `a_catalog_create_table`.
3. The create returns A_OK with `id_out = 1`; the previously-existing
   table 1 is gone (overwritten), `a_catalog_lookup("old_table_2")` now
   returns NOTFOUND, and `a_catalog_count()` returns 1.

## Suggested fix
Distinguish the outcomes at every counter-row read:

```c
    u64 counter = 0;
    int crc = cat_rd(c, A_CAT_BAND, &counter);
    if (crc != A_OK && crc != A_ERR_NOTFOUND) return crc;   /* loud, retryable */
```
(same shape at catalog.c:617-618, 693-694, 729-730; `a_catalog_lookup`
should propagate rather than report NOTFOUND, since a missing counter on
a live catalog is itself impossible-equal.)
