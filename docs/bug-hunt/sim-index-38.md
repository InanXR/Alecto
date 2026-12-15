# BUG-38: vpslld_y/vpsrld_y emit the destination in VEX.vvvv and the source in r/m — the operands are swapped relative to the documented (d, s) convention
**Area:** sim/query (vector JIT) | **File:** src/query/jit_vec.c:216-223 (emitters), call sites 424, 519, 521, 525 | **Severity:** medium

**STATUS: CLOSED — FALSE POSITIVE — v2.1.2 release wave: the VEX.0F72 imm-shift encoding maps dst=ModRM.r/m, src=VEX.vvvv — the code matches the SDM (same operand-table misread class as nq-36/41, closed by 5A with silicon arbitration); all call sites in-place regardless.**

## Code
```c
216: static void vpslld_y(Em* e,int d,int s,u8 sh){
217:     /* VPSLLD ymm1, ymm2, imm8: 0F 72 /6 — modrm.reg is the /6 digit —
218:      * the VEX.R bit must be 1 (no REX.R on a digit field; matches GNU as). */
219:     vex(e,0,1,0,1,s,0,d); e8(e,0x72); e8(e,(u8)(0xC0|(6<<3)|LO3(d))); e8(e,sh);
220: }
221: static void vpsrld_y(Em* e,int d,int s,u8 sh){
222:     vex(e,0,1,0,1,s,0,d); e8(e,0x72); e8(e,(u8)(0xC0|(2<<3)|LO3(d))); e8(e,sh);
223: }
```
`vex(e,map,pp,w,l,vvvv,dst,rm)` puts its 6th argument in VEX.vvvv and its 8th in r/m: here vvvv = **s** (the source parameter) and r/m = **d** (the destination parameter).

## Why this is a bug
For VEX.NDD shift-by-immediate instructions the Intel encoding is `VPSLLD ymm1, ymm2, imm8` with **ymm1 (the destination) in VEX.vvvv** and **ymm2 (the source) in ModRM.r/m** (the /6 occupies the reg digit). The emitter has them backwards. Verified on this host:

```
$ printf '\xC5\xF5\x72\xF0\x03' > v.bin     # vpslld_y(d=ymm0, s=ymm1, sh=3)
$ objdump -D -b binary -m i386:x86-64 v.bin
   vpslld $0x3,%ymm0,%ymm1                  # dst=ymm1(=s), src=ymm0(=d)
```
The emitted instruction is `s = d << sh`, not `d = s << sh`.

It is currently *masked*: every call site passes d == s —
```c
424:         vpsrld_y(e, 11, 11, 31);
519:     vpslld_y(e, 4, 4, 13);
521:     vpslld_y(e, 5, 5, 16);
525:     vpslld_y(e, 14, 14, 13);
```
— so in-place shifts execute correctly by coincidence. But this is the same encoder family that produced the vblendvps reg/rm swap (net-query-41): any future or patched call site that intends `d = s << sh` with d != s (the obvious reading of the parameter names and of every other emitter in this file, e.g. `vaddps_y(e,d,a,b)`) silently computes into the wrong register and clobbers the source. The f16 kernel's FP16 bit-shift pipeline (lines 519-525) is exactly where a register-allocation change would trip it.

## Reproduction / trigger
Emit `vpslld_y(e, 4, 14, 13)` and disassemble: the result lands in ymm14, ymm4 is read. (The C reference and every differential pass today because all four sites are in-place.)

## Suggested fix
Swap the vex arguments: `vex(e,0,1,0,1,d,0,s); ... LO3(s) ...` — i.e. destination in VEX.vvvv, source in r/m, matching the SDM's NDD operand map.
