# BUG-18: jit.h's "arrays must have 32 readable bytes past the end ... leaf pages satisfy this" is false — the vals-tail vector load runs past the APage into slot metadata
**Area:** query | **File:** include/jit.h:52-53 vs include/pool.h:33-40 + src/query/jit.c vload sites | **Severity:** low (bounded OOB read; last-slot overread)

## Code
The contract:
```c
(jit.h:52) /* require: arrays must have 32 readable bytes past the end (leaf pages and
53:            * padded benchmark arrays satisfy this); n may be arbitrary */
```
The page layout (pool.h):
```c
(pool.h:33) #define A_MAX_KV 254u
(pool.h:35) typedef struct APage { ANodeHdr h; u8 body[A_PAGE_SIZE - sizeof(ANodeHdr)]; } APage;
(pool.h:39) static inline u64* an_keys(APage* p){ return (u64*)(void*)p->body; }
(pool.h:40) static inline u64* an_vals(APage* p){ return (u64*)(void*)(p->body + (size_t)A_MAX_KV*8); }
```
with A_PAGE_SIZE = 4096 (alecto.h:28): body is 4064 bytes; keys occupy
body[0..2032), vals occupy body[2032..4064) — the vals array ends
EXACTLY at the page end. The vectorized kernels load 4 rows (32 bytes)
at `[rowbase + rowidx*8]` (jit.c:198-206 vload; emit_valid_mask/agg
loads at 929, 946-951, 600), so for a full leaf (to = 254) the last
block loads vals[252..255] — **16 bytes past the APage**.

## Why this is a bug
The overread does not hit an unmapped page in the common case only by
accident of the pool slot layout: `APage pg` is the FIRST member of
ASlot (pool.c:143-151) and the slots array is contiguous, so the stray
16 bytes read the slot's own `block/pins/dirty/...` metadata and, at
the very last slot of the array, bytes past the allocation. The
consumed values are masked off by the validity mask (correct results),
but: (a) the documented contract's claim about leaf pages is factually
wrong — a leaf page provides ZERO readable bytes past the vals array
within the page, let alone 32; (b) under ASAN (the harness the project
runs) the last-slot case is a heap-buffer-overflow report waiting to
fire; (c) any future pool layout change (page not first in slot, or a
page array tail) turns this into a segfault. exec.c's own star buffers
are allocated with a +4 pad for exactly this reason (exec.c:669-670,
"(A_EXEC_BATCH + 4)"), acknowledging the overread everywhere except
the page path.

## Reproduction / trigger
Any AVX2 full-scan (fullvec or hybrid2) over a leaf filled to
A_MAX_KV — i.e. every bulk-loaded table's full-scan query — executes
the past-the-page load once per leaf; observability requires ASAN or
an mmap'd-pool variant.

## Suggested fix
Make the page path honest: either document + enforce "32 bytes past
the page" by over-allocating the slot's pg field (e.g. `u8 pad[32]`
after APage inside ASlot), or bound the vector block so the last full
block is split (scalar tail) when `from + n` reaches the array end.
Cheapest: add the tail pad to ASlot and fix the jit.h comment to name
the real guarantee.
