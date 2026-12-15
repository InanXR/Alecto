# BUG-35: JIT — `IR_MODC` mask emitted with `AND r64, imm32` sign-extension: `x % 2^k` (k ≥ 32) compiles to a no-op
**Area:** query | **File:** src/query/jit.c:397-400 (emit), 108 (and_imm), 301 (mask imm) | **Severity:** high

## Code
```c
108: static void and_imm(Em* e, int r, u32 m){ op_rm_imm(e,0x81,4,r,(i32)m); }
...
301:                     return ir_emit(c, IR_MODC, a, 0, d-1, d, 0);   /* mask = d-1 */
...
397:             case IR_MODC:
398:                 mov_rr(e,d,a);
399:                 and_imm(e, d, (u32)in->imm);   /* mask = d-1; AND 0 handles %1 */
400:                 break;
```
`op_rm_imm` (55-58) emits `REX.W 81 /4 id` — on x86-64 that is `AND r/m64, imm32` with the immediate **sign-extended to 64 bits**.

## Why this is a bug
For a power-of-two modulus `d ≥ 2^32`, `mask = d-1` has bit 32+ set and does not fit in imm32. `(u32)mask` truncates to the low 32 bits, which for e.g. `d = 2^32` is `0xFFFFFFFF`; sign-extended, `AND` applies `0xFFFFFFFFFFFFFFFF` — an identity. The JIT kernel therefore returns `x` unchanged for `x % 4294967296` (and for every pow-2 modulus from 2^32 through 2^63 the mask is wrong: sign-extension turns the high mask bits into all-ones). The interpreter (`a_interp_eval`, interp.c:26 `b ? a%b`) and `ev()` (exec.c:203) compute the true remainder, so JIT and reference disagree — precisely what the differentials exist to prevent.

Exec-side reachability: `sx_to_v1` (exec.c:331-336) explicitly *admits* constant power-of-two divisors ≥ 2^32 ("Only constant power-of-two divisors lower … to shift/mask (IR_DIVC/IR_MODC)"), so `WHERE v % 4294967296 = 0` routes into this exact kernel on AVX2 hosts.

## Reproduction / trigger
qlang/SQL predicate `v % 4294967296 = 12345` on any row: JIT matches every row whose `v` equals 12345+anything (identity mask), the interpreter matches nothing unless `v & 0xFFFFFFFF == 12345`; differential `jit vs ref` diverges.

## Suggested fix
For masks ≥ 2^31 emit `mov_r_imm64` into a scratch register and `and_rr`; or restrict `sx_to_v1` to `d < 2^32` (fall back to interpreted `IR_MOD` for big pow-2 divisors) — with a comment that `81 /4` sign-extends.
