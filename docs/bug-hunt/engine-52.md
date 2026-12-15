# BUG-52: bgc_row trusts 4-alignment of manifest rows — a stray chunk-band row with low bits set corrupts the GC candidate list
**STATUS: FIXED — 2B's landing (the blob GC rewrite): bgc_row validates structurally — slot-0 manifest bases bound by A_BLOB_MAX_SIZE, slot-1 refcount rows cross-checked against the manifest's chunk count, both failing A_ERR_CORRUPT loud; slots 2/3 explicitly skipped by design. The stray-row corruption vector is closed and the B3 soak's reffed-survival + byte laws (123/123, the 2000-put keep-all byte-verified) gate it.**
**Area:** storage | **File:** src/storage/blob.c:435-465 | **Severity:** low

## Code
```c
435: static int bgc_row(void* ctx, u64 k, u64 v){
436:     ABlobGcScan* g = (ABlobGcScan*)ctx;
437:     if (g->rc != A_OK) return 1;
438:     u32 slot = (u32)(k & 3);            /* manifest bases are 4-aligned */
439:     if (slot == 0){
440:         g->cur_pfx = (k & ~(A_BLOB_BAND | (1ull << 55))) >> 29;
441:         g->cur_len = v;
442:         g->have_len = (v <= A_BLOB_MAX_SIZE);
443:         if (!g->have_len){ g->rc = A_ERR_CORRUPT; return 1; }
444:     } else if (slot == 1){
445:         if (!g->have_len){ g->rc = A_ERR_CORRUPT; return 1; }
...
458:             g->c[g->n].prefix = g->cur_pfx;
459:             g->c[g->n].len = g->cur_len;
460:             g->n++;
461:         }
462:         g->have_len = 0;                /* group complete */
```
Scan range (blob.c:472-474):
```c
472:     int rc = a_db_scan(st->db,
473:                        A_BLOB_BAND | (1ull << 55),
474:                        A_BLOB_BAND | (1ull << 56), 0, bgc_row, &g);
```

## Why this is a bug
The GC assumes every row in [BAND|1<<55, BAND|1<<56) is a manifest row whose
low 2 bits are a slot 0..3. That range is one contiguous keyspace: a manifest
key is BAND|1<<55|(prefix<<29)|slot, and prefix uses 26 bits (29..54), so
keys with bits 2..28 set beyond the prefix/slot layout — e.g. a prefix-collided
or simply differently-derived band row (the header's own "prefix26 << 29"
leaves bits 55's neighborhood fine, but any writer that places a row in the
manifest sub-band WITHOUT the 4-alignment invariant, or a torn manifest whose
slot bytes differ) reaches bgc_row with slot==0 and value garbage: line 440
then mis-derives cur_pfx/cur_len, and the refcount==0 branch (line 449) adds a
candidate whose (prefix,len) pair does not correspond to a real manifest —
a_blob_gc deletes base+0..3 and `blob_chunk_key(prefix, w)` rows for it
(blob.c:478-492): deletes of arbitrary computed keys inside the blob band.
There is no magic check on the "manifest" rows being accumulated (contrast
every other codec in this file, which validates A_AUTH/blob magic words), so
the sweep trusts keyspace layout alone.

## Reproduction / trigger
Any row written into the manifest sub-band whose key is not a 4-aligned
manifest base (a bitflip flipping a prefix bit keeps alignment — but flipping
the low bits, or a future writer using the band) makes bgc_row treat it as a
len/refcount pair and delete the derived keys.

## Suggested fix
Validate v against the manifest codec (or at least re-read and magic-check the
full 4-slot group at candidate time before deleting, as the sweep's own
delete path could via a_blob-style header magic).
