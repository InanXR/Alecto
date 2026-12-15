# BUG-35: catalog meta-kind slots ≥ 4096 silently alias lower slots — cat_meta_args_ok has no upper bound and cat_pay masks
**Area:** storage | **File:** src/storage/catalog.c:130-133 + 741-746 (with 388/185-202 readers) | **Severity:** medium

## Code
```c
130: static u64 cat_pay(u64 table_id, u32 kind, u32 slot){
131:     return ((table_id & 0xFFFFFFull) << 20) | ((u64)(kind & 0xFF) << 12) |
132:            (u64)(slot & 0xFFF);
133: }
...
741: static int cat_meta_args_ok(u64 table_id, u32 kind, u32 slot){
742:     if (!cat_id_ok(table_id)) return 0;
743:     if (kind < A_CAT_META_RLS || kind > 0xFF) return 0;  /* kind 0 is the
744:                                                      * descriptor space */
745:     if (slot % A_CAT_SLOT_STRIDE != 0) return 0;          /* base-slot grid */
746:     return 1;
747: }
```
Writers additionally guard (cat_put_blob):
```c
148:     if ((u64)base_slot + 1 + n > 4096) return A_ERR_TOOBIG;
```

## Why this is a bug
The slot field is 12 bits (0..4095) by construction (the & 0xFFF in cat_pay and
the `pay + 1 + i` chunk addressing), but cat_meta_args_ok only checks the
modulo-64 grid — any slot ≥ 4096 that is a multiple of 64 (4160, 8192, ...)
passes. Writers are saved by cat_put_blob's 4096 cap, but the READERS are not:
cat_get_blob/cat_del_blob compute `pay = cat_pay(table_id, kind, base_slot)`
which masks the slot down, so `a_catalog_get_meta(..., slot=4160)` silently
reads/deletes the blob stored at slot 64, and slot 8192 aliases slot 256, etc.
A caller using the documented "64-stride grid" with a legitimately larger slot
variable gets the WRONG blob (or deletes another subsystem's blob: RLS
policies, ledger bindings, auth rows all share this meta grid) with A_OK —
silent cross-object corruption, no error.

## Reproduction / trigger
a_catalog_put_meta(c, tid, kind, 64, blob) then
a_catalog_get_meta(c, tid, kind, 4096+64, buf...) → returns the slot-64 blob.
a_catalog_del_meta at 4096+64 deletes it.

## Suggested fix
Add `if (slot >= 4096) return 0;` to cat_meta_args_ok (and keep the existing
put-side cap).
