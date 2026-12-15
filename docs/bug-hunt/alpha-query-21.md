# BUG-21: lea_rip_fix silently emits an UNPATCHED rip-relative operand when the fixup table fills — the compiled kernel reads its segment data from the wrong address
**Area:** query | **File:** src/query/jit.c:1340-1349 | **Severity:** medium-low (silent wrong code, no compile failure)

## Code
```c
1339: /* lea dst, [rip+item] — disp32 patched once the data blob lands */
1340: static void lea_rip_fix(Sx* x, int dst, u32 item){
1341:     Em* e = x->e;
1342:     e8(e, rex(1,HI(dst),0,0)); e8(e,0x8D);
1343:     e8(e,(u8)((LO3(dst)<<3)|5));
1344:     if (x->nrip >= 64){ e32(e,0); return; }        /* <-- silently emits
1345:                                                  * displacement 0 and
1346:                                                  * FORGETS the fixup */
1347:     x->rip[x->nrip].site = e->len;
1348:     x->rip[x->nrip].item = item;
1349:     x->nrip++;
1350:     e32(e,0);
1351: }
```

## Why this is a bug
Every rip fixup past the 64th gets `rel32 = 0` and no patch record, so
the corresponding `lea` points at `rip+0` — into the middle of the
emitted CODE, not the data blob. The consumer of that lea then reads
its LIKE-segment bytes / CASE branch-table entry from garbage. The
compile still returns A_OK (nothing checks nrip overflow), so the
kernel ships wrong. Consumers of lea_rip_fix: `emit_seg_cmp` (one per
LIKE segment, jit.c:1463 — up to 16 segments per LIKE, 16 LIKE
expressions fill the table) and `sx_case`'s branch-table load (one per
CASE, jit.c:1883 — up to 16 per kernel via `x->jt[16]`). A single
predicate with 5 raw LIKEs of ~14 segments each, or 3 LIKEs plus a
dozen CASEs, crosses 64 within the documented per-expression caps —
this is not an exotic input; it is one compound WHERE.

Contrast with the sibling caps, all of which reject loudly:
`jf[48]`/`njf >= 46` (jit.c:1492), `x->jt[16]`/`njt >= 16` (1836),
`call_target`'s `ncall >= 16` (1314), and `sx_data_add`'s
`0xFFFFFFFF` sentinel which every caller checks.

## Reproduction / trigger
Build a resolved WHERE with ≥5 plain LIKE predicates each containing
~14 literal segments (e.g. `a LIKE 'xx%yy%zz...' AND b LIKE ... AND
...`), compile with a_jit_compile_sql on an AVX2 host: compilation
succeeds; the 65th segment's `lea` reads its 32 compare bytes from
code, and the matcher's verdicts for that segment are garbage — the
kernel's row set diverges from ev().

## Suggested fix
Reject instead of silently degrading — thread the failure (the emitter
family already returns -1 everywhere else):
```c
static int lea_rip_fix(Sx* x, int dst, u32 item){   /* returns 0/-1 */
    ...
    if (x->nrip >= 64) return -1;
    ...
    return 0;
}
```
with emit_seg_cmp/sx_case propagating -1 (compilation fails, the caller
falls back to pev — "never a wrong answer"), or raise the rip[] cap to
the product of the documented caps (16 jt + 16 LIKEs × 16 segs = 272)
so the table cannot fill within legal inputs.
