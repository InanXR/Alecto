# BUG-39: the rabitq const pool writes only 16 of the 32 bytes the ymm load reads — the "full ymm is well-defined" comment is false and the upper lanes are uninitialized stack
**Area:** sim/query (vector JIT) | **File:** src/query/jit_vec.c:393-410 | **Severity:** low

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census took the real-code items — see the census table in the plan for each fix and gate.**

## Code
```c
393:     /* const pool: [rsp+0..7] = packed byte pattern {1,2,4,8,16,32,64,128}
394:      * (repeated once more so the full ymm is well-defined), +32=inv_sqrt
395:      * bits, +36=inv_d bits — all 32-bit stores */
396:     mov_r_imm32(e, 0, 0x08040201u);           /* bytes 1,2,4,8 */
397:     mov_mem_r32(e, 4 /*rsp*/, 0, 0);
398:     mov_r_imm32(e, 0, 0x80402010u);           /* bytes 16,32,64,128 */
399:     mov_mem_r32(e, 4, 4, 0);
400:     mov_r_imm32(e, 0, 0x08040201u);
401:     mov_mem_r32(e, 4, 8, 0);
402:     mov_r_imm32(e, 0, 0x80402010u);
403:     mov_mem_r32(e, 4, 12, 0);
...
409:     vloadf_y(e, 12, 4 /*rsp*/, -1, 0);        /* y12 = bit pattern */
```

## Why this is a bug
Four 32-bit stores cover `[rsp+0 .. rsp+15]` — 16 bytes. The comment's "repeated once more" would need stores at `+16` and `+20` (and the pattern is also not what it claims: bytes {1,2,4,8} ∪ {16,32,64,128} repeated would be `01 02 04 08 | 10 20 40 80 | 01 02 04 08 | 10 20 40 80`, which the four stores do produce for the low 128 bits). `vloadf_y` is a 256-bit `vmovups`: it reads **32** bytes, so `[rsp+16 .. rsp+31]` — the sub-allocated red zone area that the prologue reserved but never initialized (`add_r_imm(e,4,-48)`) — flows into the upper 128 bits of y12.

Today the garbage is dead: `vpand_y(10, 10, 12)` smears it into y10's upper bytes, but `vpmovzxbd` (line 420) consumes only the low xmm source, so lanes never see it. That makes the bug invisible to behavior tests — and permanent under MSan/valgrind, which will report the uninit read on every emitted kernel; it also invalidates the comment, which is the only documentation of the pool layout. If anyone "optimizes" vpmovzxbd into the ymm-domain `vpmovzxbd ymm, m128` memory form or reuses y12's upper half (the register map at 351-353 says y13/y14 are "reserved"), the garbage becomes live.

## Reproduction / trigger
`a_jit_vec_rabitq(64, 4, &fn)` on an AVX2 host under valgrind: the first execution of the emitted kernel reads 16 uninitialized bytes at [rsp+16].

## Suggested fix
Two more stores (`mov_r_imm32(e,0,0x08040201u); mov_mem_r32(e,4,16,0); mov_r_imm32(e,0,0x80402010u); mov_mem_r32(e,4,20,0);`) — or load with `vloadf_x` + `vinsertf128` if only 16 bytes are intended.
