# BUG-alpha-storage-16: a_catalog_create_table never checks name uniqueness — duplicate names are accepted and lookup silently serves the lowest id forever
**Area:** storage | **File:** src/storage/catalog.c:325-350 (create, no name check) × 690-725 (lookup, first match) | **Severity:** medium

## Code
```c
// src/storage/catalog.c:325-350 — create validates the def, never the namespace:
int a_catalog_create_table(ACatalog* c, const ATableDef* def, u64* id_out){
    if (!c) return A_ERR_IO;
    if (!cat_def_valid(def)) return A_ERR_CORRUPT;
    /* id allocation is submit-side from the counter row (discipline above) */
    u64 counter = 0;
    (void)cat_rd(c, A_CAT_BAND, &counter);
    ...
    return A_OK;                 // ← a second "users" table is happily created

// cat_def_valid (catalog.c:294-305) checks name LENGTH and column shape —
// nothing about uniqueness.

// src/storage/catalog.c:690-705 — lookup resolves by first match, ascending id:
int a_catalog_lookup(ACatalog* c, const char* name, ATableDef* out){
    ...
    for (u64 id = 1; id <= counter; id++){
        ATableDef d;
        if (a_catalog_get(c, id, &d) != A_OK) continue;   /* dropped/torn id */
        if (strcmp(d.name, name) == 0){
            if (out) *out = d;
            return A_OK;                                    // ← first (lowest-id) match wins, silently
        }
    }
```

## Why this is a bug
The catalog is the system of record for the SQL surface: `a_catalog_lookup`
is how the planner resolves every `FROM` (the file's own header says so),
and table names are its only join key. Nothing anywhere in the write path
checks that the name is unused:

* Two `CREATE TABLE users (…)` statements both return A_OK with different
  ids.
* Every subsequent name resolution — queries, `ALTER`, the sysview
  registration's band-collision pass (which probes by *id*, never by name)
  — silently binds to the **lowest-id** table with that name; the second
  table is unreachable by name for the process lifetime, yet its rows,
  RLS/index/ledger meta blobs (`a_catalog_put_meta` is keyed by the id the
  *caller* obtained from create), and its band all exist and are
  replicated.
* The failure is the worst kind of silent: no error at DDL time, no error
  at query time, just a permanently mis-bound name. A retry loop that
  treats "table missing" by re-creating it (a standard bootstrap pattern)
  manufactures the duplicate on its second pass if the first create's acks
  were still in flight when the poll ran — and the documented catalog
  discipline ("poll the counter row between creates") makes exactly that
  window legal.

This is the storage-layer twin of engine-29 (auth.c's duplicate usernames
— "first-match login makes the second account a takeover vehicle"), which
the previous audit fixed on the auth side; the catalog's own name key has
the same shape and was never audited for it.

## Reproduction / trigger
1. `a_catalog_create_table(cat, &{name:"users",…}, &id1)` → A_OK.
2. `a_catalog_create_table(cat, &{name:"users",…}, &id2)` → A_OK,
   `id2 != id1`, no error, no warning.
3. `a_catalog_lookup(cat, "users", &d)` always returns table `id1`;
   `a_catalog_count` returns 2; there is no API to even *discover* that
   `id2` shares the name short of scanning `a_catalog_get` over the whole
   id range.

## Suggested fix
One lookup before the submit sequence (it rides the same serialized-DDL
discipline the id counter already relies on):

```c
    ATableDef existing;
    if (a_catalog_lookup(c, def->name, &existing) == A_OK)
        return A_ERR_BUSY;              /* (or A_ERR_CORRUPT — pick a code and
                                         * document it in catalog.h) */
```
placed after `cat_def_valid` in `a_catalog_create_table`. (For the
async window: the discipline already requires the counter row to be
applied before the next create — the name lookup lands on the same
applied view.)
