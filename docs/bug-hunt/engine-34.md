# BUG-34: wasm JIT budget check only runs between opcodes — a maximal br_table emits ~33 KB past the 128 KB budget into a 160 KB buffer
**STATUS: FIXED — v2.1.2 backlog sweep batch 8 (whole-opcode worst-case accounting; the isolated pre-fix overflow (a 34-byte window) was not externally reproducible in-sweep — the class-refusal + differential gates shipped, see the batch-8 commit).**
**Area:** compute | **File:** src/compute/wasm_jit.c:749 (check) + 849-876 (emission), buffer at 419/1174 | **Severity:** medium

## Code
```c
415: #define A_WJ_CODE_BUDGET  (128u<<10)
419: #define A_WJ_BUF          (160u<<10)
...
748:     while (!done && g->rc == A_OK){
749:         if (e->len > A_WJ_CODE_BUDGET || r.i >= body_end) return A_ERR_BUSY;
```
br_table emission (all inside ONE loop iteration):
```c
851:             if (!wru32(&r,&n) || n > A_WV_MAX_BR_TABLE) return A_ERR_BUSY;
852:             u32 vec[A_WV_MAX_BR_TABLE];
...
863:             for (u32 i = 0; i < n; i++){
864:                 e8(e,0x3D); e32(e,i);                      /* cmp eax, i */
865:                 je[i] = jcc32(e, CC_E);
866:             }
867:             size_t jd = jmp32(e);
868:             for (u32 i = 0; i <= n; i++){
869:                 u32 depth = (i < n) ? vec[i] : dflt;
870:                 wj_patch(e, (i < n) ? je[i] : jd, e->len);
871:                 wj_emit_br(g, depth);
872:                 if (g->rc != A_OK) return g->rc;
873:             }
```
wj_emit_br's per-target cost (lines 700-709): a wj_copy when the label has
arity (two mov_r_slot ≈ 16 bytes) plus jmp32 (5 bytes).

## Why this is a bug
The only bound on Em length is checked at the TOP of each iteration and
allows e->len up to exactly 128 KB (the test is `>`). A single br_table with
the maximum 1024 targets then emits, inside that one iteration:
1024 × (5-byte cmp + 6-byte jcc) + 5 (default jmp) + 1025 × wj_emit_br
(≈21 bytes when the target label has arity 1) ≈ 32.8 KB — for a worst-case
e->len of ~163.9 KB against the 160 KB malloc'd Em buffer (A_WJ_BUF): an
out-of-bounds WRITE past the heap buffer of up to a few hundred bytes, attacker-
steerable because the module's op sequence controls where the budget boundary
sits. wj_emit_br has no per-site budget accounting, and A_WJ_MAX_SITES/
A_WJ_MAX_PATCH do not bound the per-opcode byte count.

## Reproduction / trigger
Pad a function with straight-line ops to sit just below the 128 KB budget,
then a br_table with 1024 value-carrying targets (all labels arity 1):
emission crosses 163,840.

## Suggested fix
Move the budget check into the emit helpers (fail A_ERR_BUSY when
e->len + worst_case_op > A_WJ_BUF), or account br_table as
11*n + 21*(n+1) bytes before emitting and reject, or size A_WJ_BUF with
explicit headroom >= the largest single-op emission and assert it.
