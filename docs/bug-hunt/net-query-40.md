# BUG-40: JIT LIKE compiler — `1u << 32` is UB; a 32-byte exact pattern/segment gets lmask 0 and matches everything
**Area:** query | **File:** src/query/jit.c:1345 (no-% path), 1363 (split path) | **Severity:** medium

## Code
```c
1345:         segs[0].lmask = plen ? ((1u << plen) - 1u) : 0;
```
```c
1361:         segs[n].len = (u8)cur;
1362:         segs[n].wild = wild;
1363:         segs[n].lmask = cur ? ((1u << cur) - 1u) : 0;
```
Consumer (`emit_seg_cmp`, 1395-1397):
```c
1395:     if (g->wild){ e8(e,0x0D); e32(e, g->wild); }     /* or eax, wildmask  */
1396:     e8(e,0x25); e32(e, g->lmask);                    /* and eax, lenmask */
1397:     e8(e,0x3D); e32(e, g->lmask);                    /* cmp eax, lenmask */
1398:     *jne_site = jcc32(e, CC_NE);
```

## Why this is a bug
`plen`/`cur` may be exactly 32 (the guard is `plen > 32 → return -1`, i.e. 32 is *accepted*; the split path allows `cur` up to 32). `1u << 32` shifts a 32-bit unsigned by its width — undefined behavior (C17 6.5.7p3). On this target the x86 `shl` masks the count to 5 bits, so `1u << 32 == 1` and `lmask` computes to `0`. The emitted matcher then executes `and eax, 0` → eax = 0, `cmp eax, 0` → ZF=1 → the `jne` at 1398 is **not** taken: the segment "matches" unconditionally. A `LIKE` pattern of exactly 32 literal bytes (or any `%`-delimited segment of exactly 32 bytes) matches every row regardless of content — the interpreter (`ev`'s `like_glob`) correctly requires all 32 bytes to compare equal.

## Reproduction / trigger
`WHERE v LIKE 'ABCDEFGHIJKLMNOPQRSTUVWXabcd'` (32 bytes, no wildcards) — JIT: every row passes; reference: only the rows whose 8-byte u64 renders those exact bytes pass. Differential: jit = N, ref = ~0.

## Suggested fix
Compute the mask in 64-bit or special-case the width:
```c
segs[0].lmask = plen ? (u32)((1ull << plen) - 1u) : 0;
```
(and the same at 1363), which also documents the 32-byte full-mask case correctly.
