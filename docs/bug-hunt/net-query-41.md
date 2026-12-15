# BUG-41: jit_vec — `vblendvps` encoder swaps reg/rm: both AVX2 vector kernels (RaBitQ estimator, FP16 rerank) compute on garbage
**Area:** query | **File:** src/query/jit_vec.c:230-236 (encoder), 422 (rabitq call), 528 (f16 call) | **Severity:** high

## Code
```c
230: static void vblendvps(Em* e,int d,int s_false,int s_true,int sel){
234:     vex(e,2,1,0,1,s_false,d,s_true);
235:     e8(e,0x4A); modrm_rr(e,d,s_true); e8(e,(u8)((sel&15)<<4));
236: }
```
RabitQ per-level blend:
```c
422:         vblendvps(e, 10, 15, 9, 11);          /* S_k lanes: bit set ? +q : 0 */
423:         vaddps_y(e, Y_S[k], Y_S[k], 10);
```
FP16 decode select:
```c
528:     vblendvps(e, 3, 4, 14, 13);                /* x lanes */
529:     if (metric == A_VEC_L2){
530:         vsubps_y(e, 4, 3, 6);
```

## Why this is a bug
Same encoding family and same quirk as BUG-36: VBLENDVPS/VBLENDVPD/VPBLENDVB put the **destination in the r/m field** (`dst=r/m, src1=VEX.vvvv, src2=reg, sel=imm8[7:4]`). This encoder places `d` in reg and `s_true` in rm, so the emitted instruction is `s_true = sel ? d : s_false` — result written to the wrong register with the wrong source.

- **rabitq (line 422)**: intent is `y10 = mask ? q(y9) : 0`; emitted is `y9 = mask ? (codebyte&bitpattern) : 0`. Consequences: (a) `Y_S[k] += y10` adds the *bit-pattern bytes reinterpreted as f32* (denormal garbage ≈ 0) instead of the q-lane sums, so the estimator's `2·Σ mbar_k·S_k` term is effectively zero; (b) y9 — the current q block — is clobbered mid-block, corrupting the Q accumulation for every level after the first (Q was already folded at 414 for this block, but y9 is re-read implicitly by later blends of the same block: every k>0 blend sees the destroyed y9).
- **f16 (line 528)**: intent `y3 = isnan_inf ? v2 : v1`; emitted `y14 = mask ? y3 : y4` — y3 still holds the *raw fp16 dwords*, so `vsubps/vmulps` at 529-540 compute distances over raw 16-bit patterns instead of decoded floats. Every FP16 rerank distance is garbage on AVX2 hosts.

The C reference kernels (`a_jit_vec_rabitq_c`, `a_jit_vec_f16_c`, lines 651/717) are correct, so any differential that runs on hardware *with* AVX2 diverges; the bug is masked on the simulator/test host because `a_jit_has_avx2()` is false there and the emitters return the C fallback (jit_vec.c:581-582, 599-600).

## Reproduction / trigger
On AVX2 hardware: `a_jit_vec_f16(dim, A_VEC_L2, &fn)` then compare `fn(f16, q, dim, A_VEC_L2)` with `a_jit_vec_f16_c(...)` on any input — results differ (raw-bit-pattern arithmetic vs decoded floats). Same for `a_jit_vec_rabitq` vs `a_jit_vec_rabitq_c`.

## Suggested fix
```c
vex(e,2,1,0,1,s_false,s_true,d);            /* reg field = s_true, rm = dst */
e8(e,0x4A); modrm_rr(e, s_true, d); e8(e,(u8)((sel&15)<<4));
```
