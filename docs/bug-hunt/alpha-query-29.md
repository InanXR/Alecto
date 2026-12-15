# BUG-29: a_sess_scan walks the entire 65536-slot overlay hash twice per scan — a fixed ~130K-iteration tax on every in-transaction range read
**Area:** query | **File:** src/query/session.c:272-287 | **Severity:** low (per-call performance defect on a hot read path)

## Code
```c
267: int a_sess_scan(ASession* s, u64 lo, u64 hi,
268:                 int (*fn)(void* ctx, u64 k, u64 v), void* ctx){
...
272:     u32 cap = 0;
273:     for (u32 i = 0; i < OV_CAP; i++){                 /* pass 1: count */
274:         OvEnt* e = &s->ov[i];
275:         if (e->state == 1 && e->k >= lo && e->k <= hi) cap++;
276:     }
277:     OvEnt* em = NULL;
278:     if (cap){
279:         em = (OvEnt*)malloc(cap * sizeof(OvEnt));
280:         if (!em) return A_ERR_NOMEM;
281:         u32 n = 0;
282:         for (u32 i = 0; i < OV_CAP; i++){             /* pass 2: fill */
283:             OvEnt* e = &s->ov[i];
284:             if (e->state == 1 && e->k >= lo && e->k <= hi) em[n++] = *e;
285:         }
286:         qsort(em, n, sizeof(OvEnt), mc_cmp);
287:     }
```
with `OV_CAP = 1<<16 = 65536` (session.c:70-72, sized at 2x the 32K
op ceiling).

## Why this is a bug
Every in-transaction scan — including the hottest read pattern of a
session API (point/small-range GETs via scan, pgwire-style range
reads) — performs two full 65536-entry passes over the overlay hash
(~130K iterations plus two dependent branches each) plus a
`malloc`/`qsort` of the in-range entries, regardless of how few
buffered ops exist. A transaction with 3 buffered PUTs pays the same
tax as one with 30,000. The design comment that motivates the hash
("maintained incrementally on put/del (no per-read buffer re-scan at a
32K-op ceiling)", session.c:33-35) is exactly what the scan then
throws away: the incremental structure is walked in full per read.
On a session doing thousands of small scans inside one tx this is a
2-3 order-of-magnitude overhead versus the op count, and the buffer
itself (`s->ops[0..n_ops)`) is already in chronological order, so a
merge over `n_ops` (or a maintained sorted view) would be O(n_ops).

## Reproduction / trigger
Profile any session workload: `a_sess_begin; (a_sess_put xN);
a_sess_scan(...)` — the two OV_CAP loops dominate for N up to hundreds
of ops; visible as constant scan cost independent of N.

## Suggested fix
Single pass with a growable array, or better: since `mc_row` only
needs the in-range PUTs in key order and the op buffer is chronological,
walk `s->ops[0..n_ops)` (O(n_ops) ≤ 32K, typically tiny), collect
in-range keys, and let `ov_find` deduplicate newest-wins (the same
probe it already does per row):
```c
/* one pass, amortized realloc */
for (u32 i = 0; i < s->n_ops; i++)
    if (s->ops[i].op == AWAL_PUT && in_range) { grow; append; }
qsort(...)
```
(or keep the hash pass but track a live in-range count incrementally
in sess_buffer, and do a single fill pass).
