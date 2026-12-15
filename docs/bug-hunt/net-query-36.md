# BUG-36: JIT — `vblendvpd` encoder swaps the reg/rm operand fields; the AVX2 MIN/MAX aggregate fold never updates the accumulator
**Area:** query | **File:** src/query/jit.c:181-185 (encoder), 875-882 and 884-891 (broken call sites) | **Severity:** high

## Code
```c
181: static void vblendvpd(Em* e,int d,int s1,int s2,int sel){
182:     /* NDS: vvvv=src1; selector register in imm high nibble */
183:     vex_prefix(e,2,1,0,1,s1,d,s2);
184:     e8(e,0x4B); modrm_rr(e,d,s2); e8(e,(u8)((sel&15)<<4));
185: }
```
Broken site (AGG_MIN fold in `emit_fullvec_kernel`):
```c
875:                 vblendvpd(e, ys1, yones, ys1, mask);   /* (A) sel = mask ? val : ~0 */
...
881:                 vblendvpd(e, acc, acc, ys1, ys2);      /* (B) acc = acc>sel ? sel : acc */
```
(Site (C), lines 890-891 for AGG_MAX, is identical to (B).)

## Why this is a bug
VBLENDVPD is one of the quirky 4-operand VEX instructions whose **destination is the r/m operand** (Intel SDM operand encoding: `dst = r/m, src1 = VEX.vvvv, src2 = reg, selector = imm8[7:4]`). The encoder does the opposite: it puts `d` in the **reg** field and `s2` in **rm** (line 184 `modrm_rr(e, d, s2)`), so the machine instruction computes `s2 = sel ? d : s1` — the result lands in `s2`, and `d` is used as a *source*.

- Site (A) survives by coincidence (`d == s2 == ys1`).
- Sites (B) and (C) are broken: `vblendvpd(e, acc, acc, ys1, ys2)` emits `ys1 = ys2 ? acc : acc`, i.e. it copies `acc` into `ys1` and **leaves `acc` untouched**. The intended `acc = (acc > sel) ? sel : acc` never happens, so in the full-vector AVX2 kernel:
  - MIN aggregates always return the initializer `0xFFFFFFFFFFFFFFFF` (for non-empty input),
  - MAX aggregates always return `0`,
  regardless of the data.

The v1 kernel is the qlang aggregation path (`SELECT MIN(v)/MAX(v) WHERE …` with a vectorizable predicate and no star), so every MIN/MAX aggregate on an AVX2 host via the JIT produces constant garbage while the C reference is correct.

## Reproduction / trigger
On AVX2 hardware: `a_jit_compile` a query `{where: k<100, aggs: [MIN(v)]}` and run against a table of positive `v`s — the kernel returns `0xFFFFFFFFFFFFFFFF`; the reference `a_jit_vec…/interp` returns the true minimum.

## Suggested fix
Encode per the SDM layout:
```c
vex_prefix(e,2,1,0,1,s1,s2,d);        /* reg field = src2(s2), rm = dst(d) */
e8(e,0x4B); modrm_rr(e, s2, d); e8(e,(u8)((sel&15)<<4));
```
(or swap the call-site argument convention and fix all three calls).
