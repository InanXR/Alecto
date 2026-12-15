# BUG-8: vsize() truncates the encoded size to u32 per node — undersized output buffer → heap overflow in vemit
**STATUS: FIXED — v2.1.2 backlog sweep batch 5 (vsize u64 end to end).**
**Area:** storage | **File:** src/storage/variant.c:610-630 + 765-799 | **Severity:** high

## Code
```c
610: static u32 vsize(const JVal* v){
...
618:         case AVAR_OBJ: {
619:             u64 s = 5 + 11ull * v->n;
620:             for (u32 i=0;i<v->n;i++) s += vsize(v->kids[i]);
621:             return (u32)s;                      /* <-- truncation */
622:         }
623:         case AVAR_ARR: {
624:             u64 s = 5 + 8ull * v->n;
625:             for (u32 i=0;i<v->n;i++) s += vsize(v->kids[i]);
626:             return (u32)s;
627:         }
628:     }
```
Sizing/allocation against it:
```c
765:     u64 total = 4ull + meta_size + vsize(root);
767:     if (total > A_VAR_MAX_BYTES) return A_ERR_TOOBIG;
768:     if (!*out || *cap_io < (u32)total){
769:         u8* nb = (u8*)realloc(*out, (size_t)total);
...
795:     rc = vemit(&e, root, vals0, &cur, ar);
...
797:     if ((u64)(cur - buf) != total) return A_ERR_CORRUPT;   /* checked AFTER emit */
```

## Why this is a bug
vsize sums child sizes in u64 but returns each level's total cast to u32. For a
document whose encoded value section reaches ≥ 2^32 bytes, the root's vsize
wraps small; `total` then passes the A_VAR_MAX_BYTES (1 MiB) cap check and the
buffer is realloc'd to the wrapped size, after which vemit writes the real
(gigabytes of) content into it — a heap overflow. The drift check at line 797
runs only after the writes. Reaching vsize ≥ 2^32 needs roughly 600-700 MB of
JSON input (arrays give ~6.5x output/input amplification; there is no input
length cap in a_variant_from_json — only per-string and per-container
A_VAR_MAX_BYTES caps).

## Reproduction / trigger
a_variant_from_json on a ~700 MB nested-array JSON document (single call, no
prior cap rejects it: strings and per-array fanout stay under 1 MiB each).

## Suggested fix
Make vsize return u64 (or add a saturating overflow check returning
A_ERR_TOOBIG), and cap the input length at the API entry.
