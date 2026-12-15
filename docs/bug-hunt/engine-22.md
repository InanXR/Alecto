# BUG-22: cdc_restore source-row guard `rd_take(r, n_src * 24)` wraps in u32 — corrupt checkpoint drives an unbounded OOB read loop
**STATUS: FIXED — v2.1.2 backlog sweep batch 7 (u64 source-fold bound; forged-checkpoint regression in test_dbsp — pre-fix the harness SIGSEGVs).**
**Area:** stream | **File:** src/stream/cdc.c:386-395 | **Severity:** high

## Code
```c
386:     if (rd_take(&r, 4) != A_OK){ free(pl); return A_ERR_CORRUPT; }
387:     u32 n_src = rd_u32(&r);
388:     if (rd_take(&r, n_src * 24) != A_OK){ free(pl); return A_ERR_CORRUPT; }
389:     for (u32 i = 0; i < n_src; i++){
390:         u64 k = rd_u64(&r);
391:         i64 w = (i64)rd_u64(&r);
392:         u64 val = rd_u64(&r);
...
```
rd_take:
```c
233: static int rd_take(Rd* r, u32 n){
234:     if ((u64)r->pos + n > r->len) return A_ERR_CORRUPT;
```

## Why this is a bug
`n_src * 24` is computed in u32 and wraps for n_src >= 0x2AAAAAAB
(0x2AAAAAAB*24 mod 2^32 = 4). The single wrapped guard at line 388 passes, and
the loop at 389 runs `n_src` (≈715 million) iterations calling rd_u64 — which
performs NO bounds check of its own (line 237-238 read and advance blindly) —
walking ~17 GB past the heap-allocated checkpoint payload before it either
faults or exhausts the loop, writing garbage rows into v->src the whole way.
The checkpoint bytes come from replicated catalog rows: a corrupted or
hostile-written chunk (the payload is opaque to the catalog; only the outer
meta row is CRC'd at the storage layer) reaches every node's restore path via
a_cdc_register_view.

## Reproduction / trigger
Write a view checkpoint whose source-fold count field is 0x2AAAAAAB (torn
chunk, bitflip, or a malicious raft proposal), then a_cdc_register_view on any
node: cdc_restore loops OOB.

## Suggested fix
```c
if (rd_take(&r, 4) != A_OK){...}
u32 n_src = rd_u32(&r);
if ((u64)n_src * 24 > (u64)r.len - r.pos) return A_ERR_CORRUPT;
```
and add a per-row rd_take inside the loop (or bound n_src by payload_len/24).
